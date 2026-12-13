"""Slack / GitHub: sign-in (OAuth), choose channels/repos, token lease, ingest."""
from fastapi import APIRouter, Depends, Header, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from ..config import get_settings
from ..db import Jsonb, conn
from ..errors import err
from ..security import current_user, require_project
from ..services import knowledge as K
from ..services import oauth as O
from ..services import pipeline
from ..services.extraction import extract_rules, looks_like_a_rule
from ..llm import LLMError

router = APIRouter(tags=["integrations"])
PROVIDERS = ("slack", "github")
LABEL = {"slack": "Slack", "github": "GitHub"}


def _provider(p: str) -> str:
    if p not in PROVIDERS:
        raise err(404, "Unknown provider.")
    return p


def _empty():
    return {"connected": False, "account": "", "sources": [], "lastSync": None}


def _integration_json(c, row) -> dict:
    if not row or row["status"] != "active":
        return _empty()
    srcs = c.execute("select * from source where integration_id=%s order by name", (row["id"],)).fetchall()
    return {"connected": True, "account": row["account_name"] or row["external_account_id"], "lastSync": K.iso(row["last_synced_at"]),
            "sources": [{"id": s["external_id"], "name": s["name"], "active": s["is_active"], "cursor": s["sync_cursor"]} for s in srcs]}


@router.get("/projects/{pid}/integrations")
def get_integrations(project: dict = Depends(require_project)):
    with conn() as c:
        rows = {r["platform"]: r for r in c.execute("select * from integration where project_id=%s", (project["id"],)).fetchall()}
        return {p: _integration_json(c, rows.get(p)) for p in PROVIDERS}


# ------------------------------------------------------------------ OAuth
@router.get("/projects/{pid}/integrations/{provider}/authorize")
def authorize(provider: str, request: Request, origin: str | None = Header(default=None),
              project: dict = Depends(require_project), user: dict = Depends(current_user)):
    provider = _provider(provider)
    if not O.is_configured(provider):
        raise err(501, f"{LABEL[provider]} is not set up on the server yet. Add its client ID and secret.")
    if not origin or origin not in get_settings().cors_origins:
        raise err(403, "Not allowed.")                          # the popup will postMessage ONLY to an origin we trust
    state = O.new_state()
    with conn() as c:
        c.execute("delete from oauth_attempt where expires_at < now()")
        c.execute("insert into oauth_attempt (state, project_id, user_id, provider, origin, expires_at) values (%s,%s,%s,%s,%s,%s)",
                  (state, project["id"], user["id"], provider, origin, O.utcnow() + O.STATE_TTL))
    return {"url": O.authorize_url(provider, state)}


@router.get("/oauth/callback/{provider}", response_class=HTMLResponse)
def callback(provider: str, state: str = "", code: str | None = None, error: str | None = None):
    """The provider sends the user's browser here. No login header exists on this request: `state` is the protection."""
    provider = _provider(provider)

    def page(ok: bool, msg: str | None = None, origin: str | None = None):
        html, nonce = O.result_page(ok, provider, msg, origin)
        return HTMLResponse(html, headers={
            "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'"})

    with conn() as c:
        a = c.execute("delete from oauth_attempt where state=%s and provider=%s and not completed and expires_at > now() returning *", (state, provider)).fetchone()
    if not a:                                       # one use only (we deleted it) and it must be fresh
        return page(False, "This sign-in link has expired. Close this window and try connecting again.")
    if error:
        return page(False, "Authorization was denied.", a["origin"])
    if not code:
        return page(False, "The provider did not return an authorization code.", a["origin"])
    try:
        got = O.exchange(provider, code)
    except O.ProviderError:
        return page(False, "The connection could not be completed. Please try again.", a["origin"])
    with conn() as c:
        sid = O.store_secret(c, a["project_id"], provider, got)
        # keep the finished attempt so /status can answer "did THIS attempt work?"
        c.execute("""insert into oauth_attempt (state, project_id, user_id, provider, origin, secret_id, account, completed, expires_at)
                     values (%s,%s,%s,%s,%s,%s,%s,true,%s)""",
                  (state, a["project_id"], a["user_id"], provider, a["origin"], sid, got.get("account"), O.utcnow() + O.STATE_TTL))
    return page(True, None, a["origin"])


@router.get("/projects/{pid}/integrations/{provider}/status")
def status(provider: str, state: str = "", project: dict = Depends(require_project), user: dict = Depends(current_user)):
    provider = _provider(provider)
    with conn() as c:
        row = c.execute("select 1 from oauth_attempt where state=%s and project_id=%s and user_id=%s and provider=%s and completed and expires_at > now()",
                        (state, project["id"], user["id"], provider)).fetchone()
    return {"completed": bool(row)}


def _active_secret_id(c, project_id, provider):
    row = c.execute("select token_reference from integration where project_id=%s and platform=%s and status='active'", (project_id, provider)).fetchone()
    if row and row["token_reference"]:
        return row["token_reference"]
    row = c.execute("select id from integration_secret where project_id=%s and provider=%s order by created_at desc limit 1", (project_id, provider)).fetchone()
    return row["id"] if row else None


@router.post("/projects/{pid}/integrations/{provider}/token-lease")
def token_lease(provider: str, project: dict = Depends(require_project), user: dict = Depends(current_user)):
    """A short-lived provider token for the browser to pull Slack/GitHub itself. Not stored by the app."""
    provider = _provider(provider)
    with conn() as c:
        sid = _active_secret_id(c, project["id"], provider)
        sec = O.load_secret(c, sid) if sid else None
    if not sec:
        raise err(404, "Not connected.")
    return {"token": sec["token"], "account": sec.get("account"), "expiresAt": (O.utcnow() + O.LEASE_TTL).isoformat()}


class SourceOpt(BaseModel):
    id: str
    name: str


class ConnectIn(BaseModel):
    account: str
    sources: list[SourceOpt]


@router.put("/projects/{pid}/integrations/{provider}")
def connect(provider: str, body: ConnectIn, project: dict = Depends(require_project), user: dict = Depends(current_user)):
    provider = _provider(provider)
    with conn() as c:
        sid = _active_secret_id(c, project["id"], provider)
        if not sid:
            raise err(409, "Sign in to the provider first.")
        integ = c.execute(
            """insert into integration (project_id, platform, external_account_id, account_name, token_reference, status, connected_by)
               values (%s,%s,%s,%s,%s,'active',%s)
               on conflict (project_id, platform) do update set external_account_id=excluded.external_account_id,
                    account_name=excluded.account_name, token_reference=excluded.token_reference, status='active', connected_by=excluded.connected_by
               returning *""",
            (project["id"], provider, body.account[:255], body.account[:255], str(sid), user["id"]),
        ).fetchone()
        keep = [s.id for s in body.sources]
        c.execute("delete from source where integration_id=%s and not (external_id = any(%s))", (integ["id"], keep))
        stype = "slack_channel" if provider == "slack" else "github_repo"
        for s in body.sources:       # kept sources keep their cursor; new ones start empty
            c.execute("""insert into source (project_id, integration_id, source_type, external_id, name, status) values (%s,%s,%s,%s,%s,'done')
                         on conflict (integration_id, external_id) do update set name=excluded.name, is_active=true""",
                      (project["id"], integ["id"], stype, s.id, s.name[:255]))
        K.touch_project(c, project["id"])
        return _integration_json(c, integ)


class ActiveIn(BaseModel):
    active: bool


@router.patch("/projects/{pid}/integrations/{provider}/sources/{source_id}", status_code=204)
def set_source_active(provider: str, source_id: str, body: ActiveIn, project: dict = Depends(require_project)):
    provider = _provider(provider)
    with conn() as c:
        r = c.execute(
            """update source s set is_active=%s from integration i
               where s.integration_id=i.id and i.project_id=%s and i.platform=%s and s.external_id=%s returning s.id""",
            (body.active, project["id"], provider, source_id)).fetchone()
        if not r:
            raise err(404, "Source not found.")
    return Response(status_code=204)


@router.delete("/projects/{pid}/integrations/{provider}", status_code=204)
def disconnect(provider: str, project: dict = Depends(require_project)):
    provider = _provider(provider)
    with conn() as c:
        secrets_ = c.execute("select id from integration_secret where project_id=%s and provider=%s", (project["id"], provider)).fetchall()
        for s in secrets_:
            sec = O.load_secret(c, s["id"])
            if sec:
                O.revoke(provider, sec["token"])                  # best effort at the provider
        c.execute("delete from integration_secret where project_id=%s and provider=%s", (project["id"], provider))
        # keep the rows (and the evidence that hangs off them) but switch the integration off
        c.execute("update integration set status='disconnected', token_reference=null where project_id=%s and platform=%s", (project["id"], provider))
        c.execute("update source s set is_active=false from integration i where s.integration_id=i.id and i.project_id=%s and i.platform=%s",
                  (project["id"], provider))
    return Response(status_code=204)


# ------------------------------------------------------------------ ingest
class Author(BaseModel):
    externalId: str
    name: str
    handle: str | None = None


class Item(BaseModel):
    provider: str
    sourceExternalId: str
    externalId: str
    evidenceType: str
    author: Author | None = None
    content: str
    url: str | None = None
    itemStatus: str = "active"
    parentExternalId: str | None = None
    createdAt: str
    updatedAt: str | None = None
    meta: dict = {}


class BatchSource(BaseModel):
    provider: str
    externalId: str
    kind: str
    name: str
    isActive: bool = True
    lastSyncedAt: str | None = None


class Batch(BaseModel):
    provider: str
    source: BatchSource
    items: list[Item]
    cursor: str | None = None
    fetchedAt: str


@router.post("/projects/{pid}/ingest")
def ingest(body: Batch, project: dict = Depends(require_project)):
    provider = _provider(body.provider)
    if len(body.items) > 500:
        raise err(413, "Send at most 500 items per batch.")
    with conn() as c:
        integ = c.execute("select * from integration where project_id=%s and platform=%s and status='active'", (project["id"], provider)).fetchone()
        if not integ:
            raise err(409, "This integration is not connected.")
        src = c.execute("select * from source where integration_id=%s and external_id=%s", (integ["id"], body.source.externalId)).fetchone()
        if not src:
            raise err(404, "Source not found.")

        # 1) upsert evidence, idempotent on (source, externalId). Evidence is text only: nothing here is embedded.
        duplicates, todo = 0, []
        for item in body.items:
            old = c.execute("select id, content from evidence where source_id=%s and external_id=%s", (src["id"], item.externalId)).fetchone()
            if old and old["content"] == item.content:
                duplicates += 1
                continue
            meta = {**item.meta, "author_handle": item.author.handle if item.author else None, "source_state": item.itemStatus}
            if old:
                c.execute("update evidence set content=%s, metadata=%s, edited_at=%s, item_status='received' where id=%s",
                          (item.content, Jsonb(meta), item.updatedAt, old["id"]))
                ev_id = old["id"]
            else:
                ev_id = c.execute(
                    """insert into evidence (project_id, source_id, evidence_type, external_id, thread_key, author, content, url,
                                             metadata, occurred_at, edited_at)
                       values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) returning id""",
                    (project["id"], src["id"], item.evidenceType, item.externalId, item.parentExternalId, item.author.name if item.author else None,
                     item.content, item.url, Jsonb(meta), item.createdAt, item.updatedAt)).fetchone()["id"]
            todo.append((item, ev_id))

        # 2) cheap drift check on new pull requests (drift alerts come from pr_check, with the file path and line)
        if provider == "github":
            for item, _ in todo:
                if item.evidenceType == "pull_request" and item.itemStatus != "deleted":
                    pipeline.check_pull_request(c, project["id"], src["id"], item.externalId, item.meta, item.content)

        # 3) rule extraction only where the text looks like a rule
        cand_items = [(i, e) for i, e in todo if i.itemStatus != "deleted" and looks_like_a_rule(i.content, i.evidenceType)]
        created_titles: list[str] = []
        failed: set = set()
        for start in range(0, len(cand_items), 10):
            batch = cand_items[start:start + 10]
            try:
                cands = extract_rules([i.content for i, _ in batch])
            except LLMError:
                failed.update(e for _, e in batch)
                continue
            for cand in cands:
                item, ev_id = batch[cand.source_index]
                detail = (f"@{item.author.handle} · " if item.author and item.author.handle else "") + item.evidenceType.replace("_", " ")
                outcome, node = pipeline.consolidate(c, project["id"], cand, source={"type": provider, "label": body.source.name, "detail": detail},
                                                     evidence_id=ev_id)
                if outcome != "duplicate":
                    created_titles.append(node["title"])
        looked_at = {e for _, e in cand_items}
        for item, ev_id in todo:
            if ev_id in failed:                                   # failed processing counts an attempt (at most 3)
                c.execute("update evidence set item_status='failed', attempts=least(attempts+1, 3) where id=%s", (ev_id,))
            else:                                                 # general chat is kept, marked filtered_out
                c.execute("update evidence set item_status=%s where id=%s", ("extracted" if ev_id in looked_at else "filtered_out", ev_id))

        c.execute("update source set sync_cursor=%s, last_synced_at=%s where id=%s", (body.cursor, body.fetchedAt, src["id"]))
        c.execute("update integration set last_synced_at=%s where id=%s", (body.fetchedAt, integ["id"]))
        if created_titles:
            K.touch_project(c, project["id"])
    return {"accepted": len(body.items) - duplicates, "duplicates": duplicates, "newRules": created_titles}
