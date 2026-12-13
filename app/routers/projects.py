"""Projects, canvases, rules, API keys, audit feed."""
from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel

from ..config import get_settings
from ..db import Jsonb, conn
from ..errors import err
from ..security import current_user, new_api_key, require_project
from ..services import canvas as CV
from ..services import knowledge as K

router = APIRouter(tags=["projects"])


def _project(r: dict) -> dict:
    return {"id": str(r["id"]), "name": r["name"], "description": r["description"] or "", "updatedAt": K.iso(r["updated_at"])}


class ProjectIn(BaseModel):
    name: str
    description: str = ""


class ProjectPatch(BaseModel):
    name: str | None = None
    description: str | None = None


@router.get("/projects")
def list_projects(user: dict = Depends(current_user)):
    with conn() as c:
        rows = c.execute("select * from project where organization_id=%s order by updated_at desc", (user["organization_id"],)).fetchall()
    return [_project(r) for r in rows]


@router.post("/projects", status_code=201)
def create_project(body: ProjectIn, user: dict = Depends(current_user)):
    name = body.name.strip()
    if not name:
        raise err(422, "Project name is required.")
    with conn() as c:
        if c.execute("select 1 from project where organization_id=%s and lower(name)=lower(%s)", (user["organization_id"], name)).fetchone():
            raise err(409, "A project with this name already exists.")
        p = c.execute("insert into project (organization_id, name, description) values (%s,%s,%s) returning *",
                      (user["organization_id"], name, body.description.strip())).fetchone()
        c.execute("insert into project_member (project_id, profile_id, role) values (%s,%s,%s)", (p["id"], user["id"], user["role"]))
    return _project(p)


@router.patch("/projects/{pid}")
def update_project(body: ProjectPatch, project: dict = Depends(require_project)):
    name = body.name.strip() if body.name is not None else project["name"]
    if not name:
        raise err(422, "Project name is required.")
    with conn() as c:
        if body.name is not None and c.execute(
            "select 1 from project where organization_id=%s and lower(name)=lower(%s) and id<>%s", (project["organization_id"], name, project["id"])
        ).fetchone():
            raise err(409, "Another project already uses this name.")
        desc = body.description.strip() if body.description is not None else project["description"]
        p = c.execute("update project set name=%s, description=%s where id=%s returning *", (name, desc, project["id"])).fetchone()
    return _project(p)


@router.delete("/projects/{pid}", status_code=204)
def delete_project(project: dict = Depends(require_project)):
    with conn() as c:
        c.execute("delete from project where id=%s", (project["id"],))
    return Response(status_code=204)


# ------------------------------------------------------------------ canvases
def _latest(c, pid, kind):
    return c.execute("select * from canvas_version where project_id=%s and kind=%s order by version desc limit 1", (pid, kind)).fetchone()


@router.get("/projects/{pid}/structural")
def get_structural(project: dict = Depends(require_project)):
    with conn() as c:
        cur = _latest(c, project["id"], "structural")
        hist = c.execute("select version, created_at, snapshot->>'summary' as summary from canvas_version where project_id=%s and kind='structural' order by version desc",
                         (project["id"],)).fetchall()
    snap = cur["snapshot"] if cur else {}
    return {"nodes": snap.get("nodes", []), "edges": snap.get("edges", []), "version": cur["version"] if cur else 0,
            "history": [{"version": h["version"], "at": K.iso(h["created_at"]), "summary": h["summary"] or ""} for h in hist]}


class CanvasIn(BaseModel):
    nodes: list[dict]
    edges: list[dict] = []


@router.put("/projects/{pid}/structural")
def save_structural(body: CanvasIn, project: dict = Depends(require_project), user: dict = Depends(current_user)):
    msg = CV.validate_structural(body.nodes)
    if msg:
        raise err(422, msg)
    nodes, edges = CV.clean_nodes(body.nodes), CV.clean_edges(body.edges)
    with conn() as c:                                       # one transaction: canvas version + rules + audit, all or nothing
        c.execute("select pg_advisory_xact_lock(hashtext(%s))", (f"canvas:{project['id']}",))  # two saves cannot both become v5
        cur = _latest(c, project["id"], "structural")
        version = (cur["version"] if cur else 0) + 1
        added, superseded = CV.sync_structural_rules(c, project["id"], CV.constraints_from_canvas(nodes, edges, version))
        summary = f"{len(nodes)} nodes, {len(edges)} links — {added} new / {superseded} superseded rules"
        c.execute("insert into canvas_version (project_id, kind, version, snapshot, created_by) values (%s,'structural',%s,%s,%s)",
                  (project["id"], version, Jsonb({"nodes": nodes, "edges": edges, "summary": summary}), user["id"]))
        K.touch_project(c, project["id"])
    return {"version": version, "added": added, "superseded": superseded}


@router.get("/projects/{pid}/dev")
def get_dev(project: dict = Depends(require_project)):
    with conn() as c:
        cur = _latest(c, project["id"], "dev")
    snap = cur["snapshot"] if cur else {}
    return {"nodes": snap.get("nodes", []), "edges": snap.get("edges", [])}


@router.put("/projects/{pid}/dev", status_code=204)
def save_dev(body: CanvasIn, project: dict = Depends(require_project), user: dict = Depends(current_user)):
    msg = CV.validate_dev(body.nodes, body.edges)
    if msg:
        raise err(422, msg)
    nodes, edges = CV.clean_nodes(body.nodes), CV.clean_edges(body.edges)
    with conn() as c:
        c.execute("select pg_advisory_xact_lock(hashtext(%s))", (f"dev:{project['id']}",))
        cur = _latest(c, project["id"], "dev")
        c.execute("insert into canvas_version (project_id, kind, version, snapshot, created_by) values (%s,'dev',%s,%s,%s)",
                  (project["id"], (cur["version"] if cur else 0) + 1,
                   Jsonb({"nodes": nodes, "edges": edges, "summary": f"{len(nodes)} stages, {len(edges)} dependencies"}), user["id"]))
        K.touch_project(c, project["id"])
    return Response(status_code=204)


# ------------------------------------------------------------------ rules
@router.get("/projects/{pid}/rules")
def list_rules(project: dict = Depends(require_project)):
    with conn() as c:
        return K.list_rules(c, project["id"])


# ------------------------------------------------------------------ API keys
def _key(r: dict) -> dict:
    return {"id": str(r["id"]), "label": r["label"], "prefix": r["prefix"], "last4": r["last4"], "lastUsed": K.iso(r["last_used_at"]),
            "createdAt": K.iso(r["created_at"]), "status": r["status"]}


@router.get("/projects/{pid}/keys")
def list_keys(project: dict = Depends(require_project)):
    with conn() as c:
        return [_key(r) for r in c.execute("select * from api_key where project_id=%s order by created_at desc", (project["id"],)).fetchall()]


class KeyIn(BaseModel):
    label: str


@router.post("/projects/{pid}/keys", status_code=201)
def create_key(body: KeyIn, project: dict = Depends(require_project), user: dict = Depends(current_user)):
    label = body.label.strip()
    if not label:
        raise err(422, "Enter a label for this key.")
    secret, key_hash, last4 = new_api_key()
    with conn() as c:
        c.execute("select pg_advisory_xact_lock(hashtext(%s))", (f"keys:{project['id']}",))
        n = c.execute("select count(*) as n from api_key where project_id=%s and status='active'", (project["id"],)).fetchone()["n"]
        if n >= get_settings().max_active_keys:
            raise err(422, "Revoke an existing key before generating a new one.")
        row = c.execute("insert into api_key (project_id, created_by, label, key_hash, last4) values (%s,%s,%s,%s,%s) returning *",
                        (project["id"], user["id"], label[:255], key_hash, last4)).fetchone()
    return {"key": _key(row), "secret": secret}      # the ONLY time the secret is ever returned


@router.post("/projects/{pid}/keys/{key_id}/revoke", status_code=204)
def revoke_key(key_id: str, project: dict = Depends(require_project)):
    with conn() as c:
        row = c.execute("update api_key set status='revoked', revoked_at=now() where id=%s and project_id=%s and status='active' returning id",
                        (key_id, project["id"])).fetchone()
        if not row:
            raise err(404, "Key not found.")
    return Response(status_code=204)


# ------------------------------------------------------------------ audit feed (all projects of the organization)
# There is no audit table. The feed is built from check_log, hitl_decision, drift_alert, canvas_version and api_key.
_AUDIT_SQL = """
select a.*, p.name as project_name from (
  select l.id, l.created_at as at, 'context' as kind, coalesce(l.agent, 'agent') as agent, left(l.prompt, 500) as request,
         l.project_id, null::text as constraint_ref, null::boolean as approved,
         case when l.event = 'query' then 'Returned ' || coalesce(cardinality(l.retrieved_node_ids), 0) || ' rules.'
              when l.status = 'degraded' then 'Allowed without a full check (degraded).'
              when l.status = 'conflict' then 'Conflict found, developer asked.' else 'No conflict found.' end as note
    from check_log l
  union all
  select h.id, h.created_at, 'hitl', coalesce(h.agent, 'agent'), left(l.prompt, 500), h.project_id, n.ref, h.approved, null
    from hitl_decision h join check_log l on l.id = h.check_id join knowledge_node n on n.id = h.node_id
  union all
  select d.id, d.created_at, 'drift', 'A.X.I.S.', 'Possible drift' || coalesce(' in ' || d.path, ' in a pull request'), d.project_id, n.ref, null, d.details
    from drift_alert d join knowledge_node n on n.id = d.node_id
  union all
  select v.id, v.created_at, 'system', 'A.X.I.S.',
         case v.kind when 'structural' then 'Structural canvas saved as v' || v.version else 'Development flow saved' end,
         v.project_id, null, null, v.snapshot->>'summary'
    from canvas_version v
  union all
  select k.id, k.created_at, 'system', 'A.X.I.S.', 'API key created for ' || k.label, k.project_id, null, null, 'Key ending ' || k.last4
    from api_key k
  union all
  select k.id, k.revoked_at, 'system', 'A.X.I.S.', 'API key revoked for ' || k.label, k.project_id, null, null, null
    from api_key k where k.revoked_at is not null
) a join project p on p.id = a.project_id
where p.organization_id = %s order by a.at desc limit 200
"""


@router.get("/audit")
def audit_feed(user: dict = Depends(current_user)):
    with conn() as c:
        rows = c.execute(_AUDIT_SQL, (user["organization_id"],)).fetchall()
    out = []
    for r in rows:
        d = {"id": str(r["id"]), "at": K.iso(r["at"]), "kind": r["kind"], "agent": r["agent"], "request": r["request"],
             "projectId": str(r["project_id"]), "projectName": r["project_name"]}
        if r["constraint_ref"]:
            d["constraintRef"] = r["constraint_ref"]
        if r["approved"] is not None:
            d["approved"] = r["approved"]
        if r["note"]:
            d["note"] = r["note"]
        out.append(d)
    return out
