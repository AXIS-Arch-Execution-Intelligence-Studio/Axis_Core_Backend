"""End to end: real Core (uvicorn) + real Postgres/pgvector, fake Supabase Auth / Gemini / Slack (tests/stubs.py).
One ordered scenario - each test builds on the previous one, like a real user session."""
import re
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
import requests

ORIGIN = "http://localhost:5173"
S: dict = {}   # shared state between steps


@pytest.fixture(scope="module")
def api(server, stubs):
    mod, _ = stubs

    class A:
        base = server
        stub = mod

        def call(self, method, path, token=None, **kw):
            h = kw.pop("headers", {})
            if token:
                h["Authorization"] = f"Bearer {token}"
            return requests.request(method, server + path, headers=h, timeout=60, **kw)

    return A()


def ok(r, code=200):
    assert r.status_code == code, f"{r.request.method} {r.request.url} -> {r.status_code} {r.text[:300]}"
    return r.json() if r.content else None


# ---------------------------------------------------------------- accounts
def test_signup_validation_and_success(api):
    r = api.call("POST", "/auth/signup", json={"name": "Ash", "email": "ash@acme.ai", "password": "short"})
    assert r.status_code == 422 and r.json()["detail"] == "Password must be at least 8 characters long."
    assert api.call("POST", "/auth/signup", json={"name": "Ash"}).json()["detail"].startswith("Invalid value")  # string, not a list
    s = ok(api.call("POST", "/auth/signup", json={"name": "Ash", "email": "Ash@Acme.ai", "password": "axis-demo-1"}))
    assert s["accessToken"] and s["refreshToken"]
    S["tok"], S["refresh"] = s["accessToken"], s["refreshToken"]
    # the admin call used the secret key as apikey; an sb_secret_ key must NOT be sent as a bearer token
    admin = [h for m, p, h in api.stub.CALLS if p == "/auth/v1/admin/users"][-1]
    assert admin["apikey"] == api.stub.SECRET_KEY and "Authorization" not in admin
    r = api.call("POST", "/auth/signup", json={"name": "Ash2", "email": "ash@acme.ai", "password": "axis-demo-1"})
    assert r.status_code == 409 and r.json()["detail"] == "An account with this email already exists."


def test_login_me_and_bad_tokens(api):
    r = api.call("POST", "/auth/login", json={"email": "ash@acme.ai", "password": "wrong-pass"})
    assert r.status_code == 401 and r.json()["detail"] == "Incorrect email or password entered."
    s = ok(api.call("POST", "/auth/login", json={"email": "ash@acme.ai", "password": "axis-demo-1"}))
    me = ok(api.call("GET", "/auth/me", s["accessToken"]))
    assert me == {"name": "Ash", "email": "ash@acme.ai", "role": "Technical Lead"}
    assert api.call("GET", "/auth/me").status_code == 401
    assert api.call("GET", "/auth/me", "garbage").status_code == 401
    expired = api.stub.make_token(api.stub.USERS["ash@acme.ai"]["id"], exp=int(time.time()) - 10)
    assert api.call("GET", "/auth/me", expired).status_code == 401
    wrong_aud = api.stub.make_token(api.stub.USERS["ash@acme.ai"]["id"], aud="anon")
    assert api.call("GET", "/auth/me", wrong_aud).status_code == 401
    wrong_iss = api.stub.make_token(api.stub.USERS["ash@acme.ai"]["id"], iss="http://evil/auth/v1")
    assert api.call("GET", "/auth/me", wrong_iss).status_code == 401
    # a valid Supabase user that is NOT a lead/manager (e.g. created by hand in the dashboard) is refused
    ghost = str(uuid.uuid4())
    assert api.call("GET", "/auth/me", api.stub.make_token(ghost)).status_code == 401
    # forged: signed with a different key
    import jwt
    from cryptography.hazmat.primitives.asymmetric import ec
    forged = jwt.encode({"sub": api.stub.USERS["ash@acme.ai"]["id"], "aud": "authenticated", "iss": f"{api.stub.BASE['url']}/auth/v1",
                         "exp": int(time.time()) + 600}, ec.generate_private_key(ec.SECP256R1()), algorithm="ES256", headers={"kid": api.stub.KID})
    assert api.call("GET", "/auth/me", forged).status_code == 401
    # alg=none must never work
    none_tok = jwt.encode({"sub": api.stub.USERS["ash@acme.ai"]["id"], "aud": "authenticated"}, None, algorithm="none")
    assert api.call("GET", "/auth/me", none_tok).status_code == 401


def test_refresh_rotates(api):
    s = ok(api.call("POST", "/auth/refresh", json={"refreshToken": S["refresh"]}))
    assert ok(api.call("GET", "/auth/me", s["accessToken"]))["name"] == "Ash"
    assert api.call("POST", "/auth/refresh", json={"refreshToken": S["refresh"]}).status_code == 401     # old one is spent
    S["tok"] = s["accessToken"]
    assert api.call("POST", "/auth/logout", S["tok"]).status_code == 204


def test_team_member_shares_the_organization(api):
    ok(api.call("POST", "/auth/members", S["tok"], json={"name": "Mina", "email": "mina@acme.ai", "password": "axis-demo-2", "role": "Project Manager"}), 201)
    mina = ok(api.call("POST", "/auth/login", json={"email": "mina@acme.ai", "password": "axis-demo-2"}))
    S["mina"] = mina["accessToken"]
    assert ok(api.call("GET", "/auth/me", S["mina"]))["role"] == "Project Manager"
    # an outsider in a different organization
    o = ok(api.call("POST", "/auth/signup", json={"name": "Zed", "email": "zed@other.io", "password": "axis-demo-3"}))
    S["zed"] = o["accessToken"]


# ---------------------------------------------------------------- projects + canvases
def test_projects_crud_and_isolation(api):
    assert api.call("POST", "/projects", S["tok"], json={"name": "  ", "description": ""}).status_code == 422
    p = ok(api.call("POST", "/projects", S["tok"], json={"name": "Payments", "description": "Checkout"}), 201)
    S["pid"] = p["id"]
    assert api.call("POST", "/projects", S["tok"], json={"name": "payments", "description": ""}).status_code == 409
    assert ok(api.call("PATCH", f"/projects/{S['pid']}", S["tok"], json={"description": "Checkout v2"}))["description"] == "Checkout v2"
    assert [x["name"] for x in ok(api.call("GET", "/projects", S["mina"]))] == ["Payments"]       # same org sees it
    assert ok(api.call("GET", "/projects", S["zed"])) == []                                          # other org does not
    for path, m in [("", "GET"), ("/rules", "GET"), ("/keys", "GET"), ("/structural", "GET")]:
        r = api.call(m, f"/projects/{S['pid']}{path}", S["zed"]) if path else api.call("PATCH", f"/projects/{S['pid']}", S["zed"], json={"name": "x"})
        assert r.status_code == 404, path
    assert api.call("GET", "/projects/not-a-uuid/rules", S["tok"]).status_code == 404


STRUCT = {
    "nodes": [
        {"id": "g", "type": "structural", "position": {"x": 0, "y": 0}, "data": {"label": "API Gateway", "kind": "gateway"}, "selected": True},
        {"id": "a", "type": "structural", "position": {"x": 1, "y": 0}, "data": {"label": "Auth Service", "kind": "service"}},
        {"id": "b", "type": "structural", "position": {"x": 2, "y": 0}, "data": {"label": "Billing", "kind": "service"}},
        {"id": "d", "type": "structural", "position": {"x": 3, "y": 0}, "data": {"label": "Main DB", "kind": "database"}},
    ],
    "edges": [{"id": "e1", "source": "a", "target": "d", "animated": True}],
}


def test_structural_canvas_generates_rules(api):
    pid, t = S["pid"], S["tok"]
    assert ok(api.call("GET", f"/projects/{pid}/structural", t)) == {"nodes": [], "edges": [], "version": 0, "history": []}
    bad = {"nodes": [{"id": "x", "data": {"label": "A"}}, {"id": "y", "data": {"label": " a"}}], "edges": []}
    assert api.call("PUT", f"/projects/{pid}/structural", t, json=bad).json()["detail"] == "Component names must be unique."
    r = ok(api.call("PUT", f"/projects/{pid}/structural", t, json=STRUCT))
    assert r == {"version": 1, "added": 2, "superseded": 0}
    rules = ok(api.call("GET", f"/projects/{pid}/rules", t))
    assert {x["ref"] for x in rules} == {"CV-MAINDB", "CV-GATEWAY"}
    db = next(x for x in rules if x["ref"] == "CV-MAINDB")
    assert db["source"] == {"type": "canvas", "label": "Structural canvas v1", "detail": "Generated from the architecture canvas"}
    assert db["status"] == "active" and db["severity"] == "high" and db["kind"] == "constraint"
    got = ok(api.call("GET", f"/projects/{pid}/structural", t))
    assert got["version"] == 1 and "selected" not in got["nodes"][0] and "animated" not in got["edges"][0]     # UI-only fields are dropped
    # re-save unchanged -> nothing new; remove the gateway -> its rule is superseded
    assert ok(api.call("PUT", f"/projects/{pid}/structural", t, json=STRUCT)) == {"version": 2, "added": 0, "superseded": 0}
    no_gw = {"nodes": [n for n in STRUCT["nodes"] if n["id"] != "g"], "edges": STRUCT["edges"]}
    assert ok(api.call("PUT", f"/projects/{pid}/structural", t, json=no_gw)) == {"version": 3, "added": 0, "superseded": 1}
    st = {x["ref"]: x["status"] for x in ok(api.call("GET", f"/projects/{pid}/rules", t))}
    assert st == {"CV-MAINDB": "active", "CV-GATEWAY": "superseded"}
    assert [h["version"] for h in ok(api.call("GET", f"/projects/{pid}/structural", t))["history"]] == [3, 2, 1]
    # two saves at the same moment must produce two different versions, never a duplicate
    with ThreadPoolExecutor(2) as ex:
        res = list(ex.map(lambda _: api.call("PUT", f"/projects/{pid}/structural", t, json=STRUCT), range(2)))
    assert sorted(r.json()["version"] for r in res if r.status_code == 200) == [4, 5]


def test_dev_canvas(api):
    pid, t = S["pid"], S["tok"]
    n = lambda i, title: {"id": i, "type": "stage", "position": {"x": 0, "y": 0}, "data": {"title": title}}  # noqa: E731
    cyc = {"nodes": [n("1", "Build"), n("2", "Test")], "edges": [{"id": "a", "source": "1", "target": "2"}, {"id": "b", "source": "2", "target": "1"}]}
    assert api.call("PUT", f"/projects/{pid}/dev", t, json=cyc).json()["detail"] == "The development order cannot contain a cycle."
    assert api.call("PUT", f"/projects/{pid}/dev", t, json={"nodes": [n("1", " ")], "edges": []}).json()["detail"] == "Every stage must have a name."
    good = {"nodes": cyc["nodes"], "edges": cyc["edges"][:1]}
    assert api.call("PUT", f"/projects/{pid}/dev", t, json=good).status_code == 204
    assert [x["id"] for x in ok(api.call("GET", f"/projects/{pid}/dev", t))["nodes"]] == ["1", "2"]


# ---------------------------------------------------------------- API keys
def test_api_keys(api):
    pid, t = S["pid"], S["tok"]
    r = ok(api.call("POST", f"/projects/{pid}/keys", t, json={"label": "Ali's Cursor"}), 201)
    secret = r["secret"]
    assert secret.startswith("axis_live_") and r["key"]["prefix"] == "axis_live_" and r["key"]["last4"] == secret[-4:] and r["key"]["status"] == "active"
    S["key"], S["key_id"] = secret, r["key"]["id"]
    listed = ok(api.call("GET", f"/projects/{pid}/keys", t))
    assert secret not in str(listed) and listed[0]["lastUsed"] is None
    # what is stored is the hash
    from app.db import conn
    with conn() as c:
        row = c.execute("select key_hash from api_key where id=%s", (S["key_id"],)).fetchone()
    assert row["key_hash"] != secret and len(row["key_hash"]) == 64
    assert api.call("POST", "/rag/context", None, json={"query": "x"}).status_code == 401
    assert api.call("POST", "/rag/context", "axis_live_nope", json={"query": "x"}).status_code == 401
    assert api.call("POST", "/rag/context", t, json={"query": "x"}).status_code == 401       # a login token is not an API key
    ok(api.call("POST", "/rag/context", secret, json={"query": "database access"}))
    assert ok(api.call("GET", f"/projects/{pid}/keys", t))[0]["lastUsed"] is not None
    # revoke -> instantly useless
    assert api.call("POST", f"/projects/{pid}/keys/{S['key_id']}/revoke", t).status_code == 204
    assert api.call("POST", "/rag/context", secret, json={"query": "x"}).status_code == 401
    assert api.call("POST", f"/projects/{pid}/keys/{S['key_id']}/revoke", t).status_code == 404
    # limit of 10 active keys
    for i in range(10):
        ok(api.call("POST", f"/projects/{pid}/keys", t, json={"label": f"k{i}"}), 201)
    r = api.call("POST", f"/projects/{pid}/keys", t, json={"label": "eleventh"})
    assert r.status_code == 422 and r.json()["detail"] == "Revoke an existing key before generating a new one."
    first = [k for k in ok(api.call("GET", f"/projects/{pid}/keys", t)) if k["status"] == "active"][-1]
    api.call("POST", f"/projects/{pid}/keys/{first['id']}/revoke", t)
    S["key"] = ok(api.call("POST", f"/projects/{pid}/keys", t, json={"label": "agent"}), 201)["secret"]


# ---------------------------------------------------------------- documents
DOC = b"""# Caching

All session caching must go through Redis with a one hour ttl. This is a hard requirement for every service in the platform.

# Data access

Services must never call the main database directly; they go through the Auth Service so access is audited.
"""


def test_document_upload_pipeline(api):
    pid, t = S["pid"], S["tok"]
    assert api.call("POST", f"/projects/{pid}/docs", t, files={"file": ("notes.txt", b"hello")}).status_code == 415
    d = ok(api.call("POST", f"/projects/{pid}/docs", t, files={"file": ("arch.md", DOC)}), 201)
    assert d["name"] == "arch.md" and d["sizeLabel"] == "1 KB" and d["status"] == "Indexed" and d["extracted"] >= 1   # the RAG stub finishes at once
    docs = ok(api.call("GET", f"/projects/{pid}/docs", t))
    assert docs[0]["status"] == "Indexed" and docs[0]["extracted"] >= 1
    # Core forwarded the file to the RAG service with the shared token and the uploader's profile id
    from tests import stubs as ST
    sent = [h for m, p, h in ST.CALLS if m == "POST" and p == f"/v1/projects/{pid}/documents"]
    assert sent and sent[-1]["Authorization"] == f"Bearer {ST.RAG['token']}"
    rules = [r for r in ok(api.call("GET", f"/projects/{pid}/rules", t)) if r["source"]["type"] == "document"]
    assert rules and rules[0]["source"]["label"] == "arch.md" and re.match(r"^[RCD]-1\d\d$", rules[0]["ref"])
    assert any("Redis" in r["title"] for r in rules)
    S["doc_id"] = d["id"]
    # the upload is a `source` of type document with no integration, and its chunks hang off it
    from app.db import conn
    with conn() as c:
        src = c.execute("select * from source where project_id=%s and id=%s", (pid, d["id"])).fetchone()
        n = c.execute("select count(*) as n from evidence where source_id=%s and evidence_type='document_section'", (src["id"],)).fetchone()["n"]
        sec = c.execute("select metadata, thread_key from evidence where source_id=%s limit 1", (src["id"],)).fetchone()
        q = c.execute("select l.quote from evidence_link l join evidence e on e.id=l.evidence_id where e.source_id=%s", (src["id"],)).fetchall()
    assert src["source_type"] == "document" and src["integration_id"] is None and src["name"] == "arch.md"
    assert src["status"] == "done" and src["error"] is None and n >= 1
    assert q and all(x["quote"] and x["quote"].lower() in DOC.decode().lower() for x in q)   # exact source sentence, stored with the link
    assert set(d) == {"id", "name", "sizeLabel", "uploadedAt", "status", "extracted"}        # the upload response did not change
    # a file the RAG service rejects is passed on with its message; nothing is left behind
    bad = api.call("POST", f"/projects/{pid}/docs", t, files={"file": ("broken.pdf", b"%PDF-not-really")})
    assert bad.status_code == 422 and bad.json()["detail"] == "The file cannot be read as a PDF."
    with conn() as c:
        assert c.execute("select count(*) as n from source where project_id=%s and name='broken.pdf'", (pid,)).fetchone()["n"] == 0
    # RAG down or refusing the token: a clear 503, not a crash
    ST.RAG["down"] = True
    try:
        assert api.call("POST", f"/projects/{pid}/docs", t, files={"file": ("again.md", DOC)}).status_code == 503
    finally:
        ST.RAG["down"] = False


# ---------------------------------------------------------------- integrations + ingest
def test_oauth_flow_and_token_vault(api):
    pid, t = S["pid"], S["tok"]
    assert ok(api.call("GET", f"/projects/{pid}/integrations", t))["slack"] == {"connected": False, "account": "", "sources": [], "lastSync": None}
    assert api.call("GET", f"/projects/{pid}/integrations/github/authorize", t, headers={"Origin": ORIGIN}).status_code == 501   # not configured
    assert api.call("GET", f"/projects/{pid}/integrations/slack/authorize", t).status_code == 403                       # no Origin
    assert api.call("GET", f"/projects/{pid}/integrations/slack/authorize", t, headers={"Origin": "http://evil.example"}).status_code == 403
    url = ok(api.call("GET", f"/projects/{pid}/integrations/slack/authorize", t, headers={"Origin": ORIGIN}))["url"]
    assert url.startswith("https://slack.com/oauth/v2/authorize?") and "user_scope=channels%3Aread" in url and "client_secret" not in url
    state = re.search(r"state=([^&]+)", url).group(1)
    assert ok(api.call("GET", f"/projects/{pid}/integrations/slack/status?state={state}", t)) == {"completed": False}
    assert api.call("POST", f"/projects/{pid}/integrations/slack/token-lease", t).status_code == 404
    # the provider sends the browser back (no login header on this request)
    r = api.call("GET", f"/oauth/callback/slack?state={state}&code=good-code")
    assert r.status_code == 200 and "axis:oauth" in r.text and '"ok": true' in r.text and ORIGIN in r.text
    nonce = re.search(r"nonce-([^']+)'", r.headers["Content-Security-Policy"]).group(1)
    assert f'nonce="{nonce}"' in r.text and r.headers["Cache-Control"] == "no-store"
    assert ok(api.call("GET", f"/projects/{pid}/integrations/slack/status?state={state}", t)) == {"completed": True}
    assert ok(api.call("GET", f"/projects/{pid}/integrations/slack/status?state={state}", S["mina"])) == {"completed": False}   # another user cannot claim my attempt
    # replaying the callback does nothing: the attempt was single-use
    assert "expired" in api.call("GET", f"/oauth/callback/slack?state={state}&code=good-code").text
    assert "expired" in api.call("GET", "/oauth/callback/slack?state=forged&code=good-code").text
    # a denied / failed attempt reports ok=false
    u2 = ok(api.call("GET", f"/projects/{pid}/integrations/slack/authorize", t, headers={"Origin": ORIGIN}))["url"]
    bad = api.call("GET", f"/oauth/callback/slack?state={re.search('state=([^&]+)', u2).group(1)}&code=bad-code")
    assert '"ok": false' in bad.text and "could not be completed" in bad.text
    # the token is leased in clear to the owner, but only ENCRYPTED at rest
    lease = ok(api.call("POST", f"/projects/{pid}/integrations/slack/token-lease", t, json={}))
    assert lease["token"] == "xoxp-test-token" and lease["account"] == "Acme Workspace" and lease["expiresAt"]
    from app.db import conn
    with conn() as c:
        row = c.execute("select ciphertext, nonce from integration_secret where project_id=%s", (pid,)).fetchone()
    assert b"xoxp" not in bytes(row["ciphertext"]) and len(bytes(row["nonce"])) == 12
    assert api.call("POST", f"/projects/{pid}/integrations/slack/token-lease", S["zed"]).status_code == 404   # other org: no such project


def batch(items, cursor="c1", ext="C01ENG", name="#engineering"):
    return {"provider": "slack", "source": {"provider": "slack", "externalId": ext, "kind": "slack_channel", "name": name, "isActive": True, "lastSyncedAt": None},
            "items": items, "cursor": cursor, "fetchedAt": "2026-11-09T10:00:00Z"}


def item(ext_id, text, **kw):
    return {"provider": "slack", "sourceExternalId": "C01ENG", "externalId": ext_id, "evidenceType": kw.pop("etype", "message"),
            "author": {"externalId": "U1", "name": "Ali Khan", "handle": "ali"}, "content": text, "url": None, "itemStatus": "active",
            "parentExternalId": None, "createdAt": "2026-11-09T09:00:00Z", "updatedAt": None, "meta": {}}


def test_connect_sources_and_ingest(api):
    pid, t = S["pid"], S["tok"]
    assert api.call("POST", f"/projects/{pid}/ingest", t, json=batch([])).status_code == 409                   # not connected yet
    r = ok(api.call("PUT", f"/projects/{pid}/integrations/slack", t, json={"account": "Acme Workspace", "sources": [{"id": "C01ENG", "name": "#engineering"}, {"id": "C02OPS", "name": "#ops"}]}))
    assert r["connected"] and r["account"] == "Acme Workspace" and {s["id"] for s in r["sources"]} == {"C01ENG", "C02OPS"}
    assert api.call("PATCH", f"/projects/{pid}/integrations/slack/sources/C02OPS", t, json={"active": False}).status_code == 204
    assert api.call("PATCH", f"/projects/{pid}/integrations/slack/sources/NOPE", t, json={"active": False}).status_code == 404
    assert api.call("POST", f"/projects/{pid}/ingest", t, json=batch([], ext="NOPE")).status_code == 404

    items = [item("1.001", "lol lunch at 1pm anyone? bringing snacks for everybody today"),
             item("1.002", "Decision: we must never send raw card numbers to the logging service, ever."),
             item("1.003", "ok")]
    r1 = ok(api.call("POST", f"/projects/{pid}/ingest", t, json=batch(items)))
    assert r1["accepted"] == 3 and r1["duplicates"] == 0 and len(r1["newRules"]) == 1       # only the real rule became a rule
    r2 = ok(api.call("POST", f"/projects/{pid}/ingest", t, json=batch(items, cursor="c2")))
    assert r2 == {"accepted": 0, "duplicates": 3, "newRules": []}                         # idempotent on (source, externalId)
    edited = [item("1.001", "lol lunch moved to 2pm, still bringing snacks for everybody")]
    assert ok(api.call("POST", f"/projects/{pid}/ingest", t, json=batch(edited)))["accepted"] == 1       # changed content is re-processed
    integ = ok(api.call("GET", f"/projects/{pid}/integrations", t))["slack"]
    assert next(s for s in integ["sources"] if s["id"] == "C01ENG")["cursor"] == "c1"                       # last batch (edited) sent cursor c1
    assert next(s for s in integ["sources"] if s["id"] == "C02OPS")["active"] is False and integ["lastSync"]
    rules = [r for r in ok(api.call("GET", f"/projects/{pid}/rules", t)) if r["source"]["type"] == "slack"]
    assert len(rules) == 1 and rules[0]["source"] == {"type": "slack", "label": "#engineering", "detail": "@ali · message"}
    assert api.call("POST", f"/projects/{pid}/ingest", S["zed"], json=batch(items)).status_code == 404


# ---------------------------------------------------------------- agent endpoints (RAG)
def test_rag_context_check_decision(api):
    pid, t, key = S["pid"], S["tok"], S["key"]
    ctx = ok(api.call("POST", "/rag/context", key, json={"query": "how do we cache sessions with redis", "agent": "Cursor"}))["rules"]
    assert ctx and "Redis" in ctx[0]["title"] and "_patterns" not in ctx[0] and ctx[0]["source"]["type"] == "document"
    # fast path: the rule extracted from the document forbids "mongodb"
    c1 = ok(api.call("POST", "/rag/check", key, json={"request": "store the redis session data in MongoDB instead", "agent": "Claude Code"}))
    assert c1["decision"] == "confirm" and c1["constraint"]["ref"] and "mongodb" in c1["reason"].lower() and not c1["degraded"] and "Proceed anyway?" in c1["question"]
    S["con_ref"] = c1["constraint"]["ref"]
    # slow path: the model flags SQLite for a rule shown to it
    c2 = ok(api.call("POST", "/rag/check", key, json={"request": "cache redis sessions in sqlite"}))
    assert c2["decision"] == "confirm" and "SQLite" in c2["reason"]
    # harmless request
    assert ok(api.call("POST", "/rag/check", key, json={"request": "add a redis session cache"}))["decision"] == "allow"
    # model down: never block the developer, just say we could not check
    api.stub.LLM_FAIL["on"] = True
    try:
        c3 = ok(api.call("POST", "/rag/check", key, json={"request": "cache redis sessions in sqlite"}))
    finally:
        api.stub.LLM_FAIL["on"] = False
    assert c3["decision"] == "allow" and c3["degraded"] is True
    # the developer answers the yes/no question
    ok(api.call("POST", "/rag/decision", key, json={"constraint_ref": S["con_ref"], "request": "store sessions in mongodb", "approved": False, "agent": "Claude Code"}), 201)
    assert api.call("POST", "/rag/decision", key, json={"constraint_ref": "NOPE-1", "request": "x", "approved": True}).status_code == 404
    from app.db import conn
    with conn() as c:
        h = c.execute("select h.approved, h.channel, k.label, h.check_id, l.event from hitl_decision h join api_key k on k.id=h.api_key_id "
                      "join check_log l on l.id=h.check_id").fetchone()
        logs = c.execute("select event, status from check_log where project_id=%s", (pid,)).fetchall()
    assert {k: h[k] for k in ("approved", "channel", "label")} == {"approved": False, "channel": "elicitation", "label": "agent"}   # recorded against the developer's key
    assert h["event"] == "prompt"                                                       # no check id given and the prompt differed: a new log row
    assert {"event": "query", "status": "ok"} in logs and {"event": "prompt", "status": "conflict"} in logs and {"event": "prompt", "status": "degraded"} in logs
    chk = ok(api.call("POST", "/rag/check", key, json={"request": "store the redis session data in MongoDB instead", "agent": "Claude Code"}))
    ok(api.call("POST", "/rag/decision", key, json={"constraint_ref": S["con_ref"], "request": "anything", "approved": True, "check_id": chk["checkId"]}), 201)
    with conn() as c:
        assert c.execute("select count(*) as n from hitl_decision where check_id=%s", (chk["checkId"],)).fetchone()["n"] == 1
    feed = ok(api.call("GET", "/audit", t))
    kinds = {r["kind"] for r in feed}
    assert {"hitl", "context", "system"} <= kinds
    hitl = next(r for r in feed if r["kind"] == "hitl" and r["approved"] is False)
    assert hitl["approved"] is False and hitl["constraintRef"] == S["con_ref"] and hitl["agent"] == "Claude Code" and hitl["projectName"] == "Payments"
    assert ok(api.call("GET", "/audit", S["zed"])) == []                                      # audit is per organization


def mcp_client(api, key=None, on_ask=None, mode="auto"):
    """A real MCP client (FastMCP's) talking to the running server over streamable HTTP. `on_ask` answers elicitation."""
    from fastmcp import Client
    from fastmcp.client.transports import StreamableHttpTransport

    headers = {"Authorization": f"Bearer {key}"} if key else {}
    return Client(StreamableHttpTransport(api.base + "/mcp", headers=headers), elicitation_handler=on_ask, mode=mode)


@pytest.mark.parametrize("mode", ["legacy", "auto"])   # older clients are asked with ctx.elicit, 2026-07-28 clients through input-required rounds
def test_mcp_server(api, mode):
    import asyncio

    from fastmcp.exceptions import ToolError

    from app.db import conn

    ask = {"answer": "Yes, proceed anyway", "n": 0}

    async def on_ask(message, response_type, params, context):
        ask["n"] += 1
        ask["message"] = message
        return ask["answer"]

    def decisions():
        with conn() as c:
            return c.execute("select approved, channel from hitl_decision where project_id=%s order by created_at", (S["pid"],)).fetchall()

    async def run():
        async with mcp_client(api, S["key"], on_ask, mode) as c:
            assert {t.name for t in await c.list_tools()} == {"axis_get_context", "axis_check_request", "axis_record_decision", "axis_check_file_change"}
            ctx = (await c.call_tool("axis_get_context", {"query": "caching"})).data
            assert "rules" in ctx
            ok_ = (await c.call_tool("axis_check_request", {"request": "add a health endpoint"})).data
            assert ok_["status"] == "ok" and ok_["decision"] == "allow" and ask["n"] == 0
            before = decisions()
            bad = "store the redis session data in MongoDB instead"
            yes = (await c.call_tool("axis_check_request", {"request": bad})).data           # the developer says yes in their agent
            assert yes["status"] == "override_approved" and "Proceed anyway?" in ask["message"] and ask["n"] == 1
            ask["answer"] = "No, cancel the request"
            no = (await c.call_tool("axis_check_request", {"request": bad})).data
            assert no["status"] == "cancelled"
            rows = decisions()[len(before):]
            assert [(r["approved"], r["channel"]) for r in rows] == [(True, "elicitation"), (False, "elicitation")]
            # argument checks
            for args in ({"request": ""}, {"request": "x" * 4001}):
                with pytest.raises(ToolError):
                    await c.call_tool("axis_check_request", args)
            with pytest.raises(ToolError):
                await c.call_tool("axis_record_decision", {"constraint_ref": "NOPE-1", "request": "x", "approved": True})

    asyncio.run(run())

    async def no_elicitation():                       # a client that cannot show the prompt: the agent asks in chat
        async with mcp_client(api, S["key"], mode=mode) as c:
            r = (await c.call_tool("axis_check_request", {"request": "store the redis session data in MongoDB instead"})).data
            assert r["status"] == "needs_confirmation" and r["checkId"] and "Proceed anyway?" in r["question"]
            await c.call_tool("axis_record_decision", {"constraint_ref": r["constraint"]["ref"], "request": "x", "approved": False, "check_id": r["checkId"]})

    asyncio.run(no_elicitation())
    assert decisions()[-1]["channel"] == "chat" and decisions()[-1]["approved"] is False


def test_structural_file_check(api):
    """A file change is checked against the structural canvas; the answer is recorded without a rule (node_id empty)."""
    import asyncio

    from app.db import conn

    pid, t = S["pid"], S["tok"]
    snap = {"nodes": [{"id": "u", "data": {"label": "Web UI", "codePaths": ["src/ui"]}}, {"id": "d", "data": {"label": "Main DB", "codePaths": ["src/db/**"]}},
                      {"id": "a", "data": {"label": "API", "codePaths": ["src/api"]}}],
            "edges": [{"id": "e1", "source": "u", "target": "a"}, {"id": "e2", "source": "a", "target": "d"}], "summary": "test"}
    from app.db import Jsonb
    with conn() as c:
        v = c.execute("select coalesce(max(version),0)+1 as v from canvas_version where project_id=%s and kind='structural'", (pid,)).fetchone()["v"]
        c.execute("insert into canvas_version (project_id, kind, version, snapshot) values (%s,'structural',%s,%s)", (pid, v, Jsonb(snap)))
    try:
        r = ok(api.call("POST", "/rag/file-check", S["key"], json={"file_path": "src/ui/page.ts", "code": "import x from '../db/conn'\nimport y from '../api/c'\n"}))
        assert r["decision"] == "confirm" and r["component"] == "Web UI" and r["violations"][0]["to"] == "Main DB" and r["checkId"]
        assert ok(api.call("POST", "/rag/file-check", S["key"], json={"file_path": "src/ui/page.ts", "imports": ["../api/c"]}))["decision"] == "allow"
        assert api.call("POST", "/rag/file-check", None, json={"file_path": "x"}).status_code == 401

        async def via_mcp():
            async with mcp_client(api, S["key"]) as c:
                out = (await c.call_tool("axis_check_file_change", {"file_path": "src/ui/page.ts", "imports": ["../db/conn"]})).data
                assert out["decision"] == "confirm"
                await c.call_tool("axis_record_decision", {"request": "edit src/ui/page.ts", "approved": False, "check_id": out["checkId"]})
                try:
                    await c.call_tool("axis_record_decision", {"request": "x", "approved": True})        # neither a rule nor a check
                except Exception:  # noqa: BLE001
                    return out["checkId"]
                raise AssertionError("an answer with no rule and no check must be refused")

        check_id = asyncio.run(via_mcp())
        with conn() as c:
            h = c.execute("select node_id, approved from hitl_decision where check_id=%s", (check_id,)).fetchone()
            log = c.execute("select file_paths, status from check_log where id=%s", (check_id,)).fetchone()
        assert h["node_id"] is None and h["approved"] is False and log["file_paths"] == ["src/ui/page.ts"] and log["status"] == "conflict"
    finally:
        with conn() as c:
            c.execute("delete from canvas_version where project_id=%s and kind='structural' and version=%s", (pid, v))


def test_mcp_needs_a_valid_key(api):
    import asyncio

    from fastmcp.exceptions import ToolError

    async def run(key):
        async with mcp_client(api, key) as c:
            await c.call_tool("axis_get_context", {"query": "x"})

    for key in (None, "axis_live_wrong", "not-a-key"):
        with pytest.raises(ToolError):
            asyncio.run(run(key))


def test_mcp_rejects_non_boolean_approval(api):
    """"false" as text is truthy in Python: it must be refused, not logged as an approval."""
    import asyncio

    from fastmcp.exceptions import ToolError

    from app.db import conn

    def count():
        with conn() as c:
            return c.execute("select count(*) as n from hitl_decision where project_id=%s", (S["pid"],)).fetchone()["n"]

    async def run(approved):
        async with mcp_client(api, S["key"]) as c:
            await c.call_tool("axis_record_decision", {"constraint_ref": S["con_ref"], "request": "x", "approved": approved})

    before = count()
    for approved in ("false", "true", 0, 1, None):
        with pytest.raises(ToolError):
            asyncio.run(run(approved))
    assert count() == before


def test_mcp_slow_tool_does_not_stall_the_server(api, monkeypatch):
    import asyncio

    from app.services import agent_tools

    started, release = threading.Event(), threading.Event()

    def slow(key, request, agent=None):
        started.set()
        release.wait(5)
        return {"decision": "allow", "reason": "", "degraded": False, "constraint": None, "question": None, "checkId": "x"}

    monkeypatch.setattr(agent_tools, "check_request", slow)

    async def call():
        async with mcp_client(api, S["key"]) as c:
            return (await c.call_tool("axis_check_request", {"request": "x"})).data

    with ThreadPoolExecutor(1) as pool:
        fut = pool.submit(asyncio.run, call())
        assert started.wait(5)
        try:
            assert requests.get(api.base + "/health", timeout=2).status_code == 200
        finally:
            release.set()
        assert fut.result()["status"] == "ok"


def test_claude_hook_end_to_end(api):
    """The real hook script, run as Claude Code runs it: prompt on stdin, JSON on stdout, against the running server."""
    import json
    import os
    import pathlib
    import subprocess
    import sys

    script = pathlib.Path(__file__).resolve().parents[1] / "scripts/hooks/axis_claude_hook.py"

    def run(prompt, key=S["key"], url=api.base):
        p = subprocess.run([sys.executable, str(script)], input=json.dumps({"prompt": prompt}), capture_output=True, text=True, timeout=30,
                           env={**os.environ, "AXIS_URL": url, "AXIS_KEY": key})
        assert p.returncode == 0, p.stderr
        return json.loads(p.stdout) if p.stdout.strip() else None

    bad = run("store the redis session data in MongoDB instead")
    ctx = bad["hookSpecificOutput"]["additionalContext"]
    assert "conflicts" in ctx or "conflict" in ctx.lower()
    assert "Proceed anyway?" in ctx and "axis_record_decision" in ctx
    assert run("add a redis session cache") is None                         # harmless prompt: silent
    assert run("store sessions in mongodb", key="axis_live_wrong") is None  # bad key: fail open, never block
    assert run("store sessions in mongodb", url="http://127.0.0.1:9") is None  # server down: fail open


def test_pretool_hooks_end_to_end(api):
    """Claude Code PreToolUse/PostToolUse and Antigravity hooks, run as the agents run them, against the running server."""
    import json
    import os
    import pathlib
    import subprocess
    import sys

    from app.db import Jsonb, conn

    pid = S["pid"]
    hooks = pathlib.Path(__file__).resolve().parents[1] / "scripts/hooks"
    snap = {"nodes": [{"id": "u", "data": {"label": "Web UI", "codePaths": ["src/ui"]}}, {"id": "d", "data": {"label": "Main DB", "codePaths": ["src/db"]}}],
            "edges": [], "summary": "test"}
    with conn() as c:
        v = c.execute("select coalesce(max(version),0)+1 as v from canvas_version where project_id=%s and kind='structural'", (pid,)).fetchone()["v"]
        c.execute("insert into canvas_version (project_id, kind, version, snapshot) values (%s,'structural',%s,%s)", (pid, v, Jsonb(snap)))

    def run(script, payload, key=S["key"], url=api.base):
        p = subprocess.run([sys.executable, str(hooks / script)], input=json.dumps(payload), capture_output=True, text=True, timeout=30,
                           env={**os.environ, "AXIS_URL": url, "AXIS_KEY": key})
        assert p.returncode == 0, p.stderr
        return json.loads(p.stdout) if p.stdout.strip() else None

    root = "/work/proj"
    bad = {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_use_id": "toolu_test_1", "cwd": root,
           "tool_input": {"file_path": f"{root}/src/ui/page.ts", "content": "import db from '../db/conn'\n"}}
    try:
        out = run("axis_claude_pretool_hook.py", bad)["hookSpecificOutput"]
        assert out["hookEventName"] == "PreToolUse" and out["permissionDecision"] == "ask" and "Proceed anyway?" in out["permissionDecisionReason"]
        fine = {**bad, "tool_use_id": "toolu_test_2", "tool_input": {"file_path": f"{root}/src/ui/page.ts", "content": "import React from 'react'\n"}}
        assert run("axis_claude_pretool_hook.py", fine) is None                                                   # harmless edit: silent
        assert run("axis_claude_pretool_hook.py", {**bad, "tool_name": "Read"}) is None                           # not a write tool
        assert run("axis_claude_pretool_hook.py", bad, key="axis_live_wrong") is None                              # bad key: fail open
        assert run("axis_claude_pretool_hook.py", bad, url="http://127.0.0.1:9") is None                          # server down: fail open
        # the tool ran after the question = the developer said yes: PostToolUse records it, without a rule
        assert run("axis_claude_pretool_hook.py", {**bad, "hook_event_name": "PostToolUse"}) is None
        with conn() as c:
            h = c.execute("select h.node_id, h.approved, h.channel from hitl_decision h join check_log l on l.id=h.check_id "
                          "where l.project_id=%s and l.file_paths=%s::jsonb", (pid, json.dumps(["src/ui/page.ts"]))).fetchall()
        assert any(r["node_id"] is None and r["approved"] is True and r["channel"] == "elicitation" for r in h)

        ag_bad = {"hookEventName": "PreToolUse", "workspacePaths": [root], "toolCall": {"name": "write_file", "args": {"Path": f"{root}/src/ui/page.ts", "Content": "import db from '../db/conn'\n"}}}
        out = run("axis_antigravity_hook.py", ag_bad)
        assert out["decision"] == "ask" and "A.X.I.S." in out["reason"]
        assert run("axis_antigravity_hook.py", {**ag_bad, "toolCall": {"name": "read_file", "args": {"Path": f"{root}/src/ui/page.ts"}}}) is None
        pi = {"hookEventName": "PreInvocation", "conversationId": "conv-" + os.urandom(4).hex(), "lastUserInput": "store the redis session data in MongoDB instead"}
        step = run("axis_antigravity_hook.py", pi)["injectSteps"][0]["systemMessage"]["systemMessage"]
        assert "Proceed anyway?" in step and "axis_record_decision" in step
        assert run("axis_antigravity_hook.py", pi) is None                                                         # same message, later model call: not checked again
        assert run("axis_antigravity_hook.py", {**pi, "conversationId": "c2" + os.urandom(3).hex(), "lastUserInput": "add a redis session cache"}) is None
    finally:
        with conn() as c:
            c.execute("delete from canvas_version where project_id=%s and kind='structural' and version=%s", (pid, v))


def test_supersession_and_drift(api):
    pid, t = S["pid"], S["tok"]
    # a Slack message that replaces the Redis decision
    r = ok(api.call("POST", f"/projects/{pid}/ingest", t, json=batch([item("2.001", "Decision: use Memcached for session caching instead of Redis, we switched session caching from Redis to Memcached.")])))
    rules = ok(api.call("GET", f"/projects/{pid}/rules", t))
    print("NEW", r)
    new = [x for x in rules if "Memcached" in x["title"]]
    assert new, rules
    assert new[0].get("supersedes"), "the replacing rule must point at the rule it replaced"
    old = next(x for x in rules if x["ref"] == new[0]["supersedes"])
    assert old["status"] == "superseded" and "Redis" in old["title"]
    # a Slack message never raises drift: alerts come from pull request checks only
    ok(api.call("POST", f"/projects/{pid}/ingest", t, json=batch([item("3.001", "I just added a Redis client to the checkout service for session storage.")])))
    assert [a for a in ok(api.call("GET", "/audit", t)) if a["kind"] == "drift"] == []
    # a GitHub pull request that contains a term a constraint forbids ("redis" is forbidden by the new Memcached rule)
    from app.db import conn
    with conn() as c:
        integ = c.execute("insert into integration (project_id, platform, external_account_id, status) values (%s,'github','acme','active') returning id", (pid,)).fetchone()["id"]
        c.execute("insert into source (project_id, integration_id, source_type, external_id, name, status) values (%s,%s,'github_repo','acme/shop','acme/shop','done')", (pid, integ))
    pr = {**item("pr-42", "Add a Redis client to checkout", etype="pull_request"), "provider": "github", "sourceExternalId": "acme/shop",
          "meta": {"headSha": "abc123", "path": "src/checkout/session.py", "line": 17}}
    gh = {"provider": "github", "source": {"provider": "github", "externalId": "acme/shop", "kind": "github_repo", "name": "acme/shop", "isActive": True, "lastSyncedAt": None},
          "items": [pr], "cursor": "g1", "fetchedAt": "2026-11-09T10:00:00Z"}
    ok(api.call("POST", f"/projects/{pid}/ingest", t, json=gh))
    drift = [a for a in ok(api.call("GET", "/audit", t)) if a["kind"] == "drift"]
    assert drift and drift[0]["constraintRef"] == new[0]["ref"] and "src/checkout/session.py" in drift[0]["request"]
    with conn() as c:
        row = c.execute("select p.pr_number, p.head_sha, p.status, p.finished_at, d.path, d.line, d.severity, d.confirmed, d.status as dstatus "
                        "from drift_alert d join pr_check p on p.id=d.pr_check_id where d.project_id=%s", (pid,)).fetchone()
        ev = c.execute("select item_status, attempts from evidence where external_id in ('1.001','1.003') and project_id=%s order by external_id", (pid,)).fetchall()
    assert (row["pr_number"], row["head_sha"], row["status"], row["path"], row["line"]) == (42, "abc123", "done", "src/checkout/session.py", 17)
    assert row["finished_at"] is not None and row["confirmed"] is False and row["dstatus"] == "open" and row["severity"] in ("high", "medium", "low")
    assert [e["item_status"] for e in ev] == ["filtered_out", "filtered_out"]            # chit-chat is kept but not processed


def test_disconnect_and_cleanup(api):
    pid, t = S["pid"], S["tok"]
    assert api.call("DELETE", f"/projects/{pid}/integrations/slack", t).status_code == 204
    assert ok(api.call("GET", f"/projects/{pid}/integrations", t))["slack"]["connected"] is False
    assert api.call("POST", f"/projects/{pid}/integrations/slack/token-lease", t).status_code == 404         # token is gone
    assert api.call("POST", f"/projects/{pid}/ingest", t, json=batch([])).status_code == 409
    # deleting a document removes the rules it produced
    before = [r for r in ok(api.call("GET", f"/projects/{pid}/rules", t)) if r["source"]["label"] == "arch.md"]
    assert before
    assert api.call("DELETE", f"/projects/{pid}/docs/{S['doc_id']}", t).status_code == 204
    assert [r for r in ok(api.call("GET", f"/projects/{pid}/rules", t)) if r["source"]["label"] == "arch.md"] == []
    from app.db import conn
    with conn() as c:
        assert c.execute("select 1 from source where project_id=%s and id=%s", (pid, S["doc_id"])).fetchone() is None
        # Slack sources carry their project; the integrations screen never lists document sources
        assert c.execute("select count(*) as n from source where project_id=%s and source_type='slack_channel'", (pid,)).fetchone()["n"] == 2
    assert api.call("DELETE", f"/projects/{pid}", t).status_code == 204
    assert ok(api.call("GET", "/projects", t)) == []


# ---------------------------------------------------------------- password reset and account deletion
def _signup(api, name, email, org=None):
    s = ok(api.call("POST", "/auth/signup", json={"name": name, "email": email, "password": "axis-demo-1", **({"organization": org} if org else {})}))
    return s["accessToken"]


def test_password_reset(api):
    from tests import stubs as ST

    _signup(api, "Rita", "rita@reset.io")
    # always the same answer, whether or not the email has an account; only the app's own addresses are accepted as the link target
    for email in ("rita@reset.io", "nobody@reset.io"):
        assert api.call("POST", "/auth/forgot-password", json={"email": email}).status_code == 204
    assert [x["email"] for x in ST.RECOVER[-2:]] == ["rita@reset.io", "nobody@reset.io"]
    assert ST.RECOVER[-1]["redirect_to"] == "http://localhost:5173/reset-password"
    api.call("POST", "/auth/forgot-password", json={"email": "rita@reset.io", "redirectTo": "https://evil.example/steal"})
    assert ST.RECOVER[-1]["redirect_to"] == "http://localhost:5173/reset-password"
    api.call("POST", "/auth/forgot-password", json={"email": "rita@reset.io", "redirectTo": "http://localhost:5173/new-password"})
    assert ST.RECOVER[-1]["redirect_to"] == "http://localhost:5173/new-password"
    assert api.call("POST", "/auth/forgot-password", json={"email": "not-an-email"}).status_code == 422
    # the emailed link carries a token; the app sends it back with the new password
    token = ST.issue("rita@reset.io")["access_token"]
    assert api.call("POST", "/auth/reset-password", json={"accessToken": token, "password": "short"}).status_code == 422
    assert api.call("POST", "/auth/reset-password", json={"accessToken": "garbage", "password": "brand-new-pass"}).status_code == 401
    assert api.call("POST", "/auth/reset-password", json={"accessToken": token, "password": "axis-demo-1"}).json()["detail"] == "Choose a password you have not used before."
    assert api.call("POST", "/auth/reset-password", json={"accessToken": token, "password": "brand-new-pass"}).status_code == 204
    assert api.call("POST", "/auth/login", json={"email": "rita@reset.io", "password": "axis-demo-1"}).status_code == 401      # old password is gone
    ok(api.call("POST", "/auth/login", json={"email": "rita@reset.io", "password": "brand-new-pass"}))
    assert ST.LOGOUTS[-1] == "global"                                          # every other session of Rita was ended
    # a login that has no profile in Core (not a lead or manager) cannot use the reset
    ST.USERS["ghost@reset.io"] = {"id": "00000000-0000-0000-0000-00000000dead", "password": "x-x-x-x-x"}
    assert api.call("POST", "/auth/reset-password", json={"accessToken": ST.issue("ghost@reset.io")["access_token"], "password": "brand-new-pass"}).status_code == 401


def test_delete_account(api):
    from app.db import conn

    # 1) a colleague stays: the data stays, keys move to the colleague, the leaver cannot sign in any more
    a = _signup(api, "Ann", "ann@del.io", org="Del Org")
    ok(api.call("POST", "/auth/members", a, json={"name": "Bo", "email": "bo@del.io", "password": "axis-demo-2", "role": "Technical Lead"}), 201)
    bo = ok(api.call("POST", "/auth/login", json={"email": "bo@del.io", "password": "axis-demo-2"}))["accessToken"]
    p = ok(api.call("POST", "/projects", a, json={"name": "Kept", "description": ""}), 201)
    ok(api.call("POST", f"/projects/{p['id']}/keys", a, json={"label": "ann-key"}), 201)
    assert api.call("DELETE", "/auth/me", a, json={"password": "wrong-pass"}).status_code == 403
    assert api.call("DELETE", "/auth/me", None, json={"password": "axis-demo-1"}).status_code == 401
    assert api.call("GET", "/auth/me", a).status_code == 200                                      # a wrong password deleted nothing
    assert api.call("DELETE", "/auth/me", a, json={"password": "axis-demo-1"}).status_code == 204
    assert api.call("POST", "/auth/login", json={"email": "ann@del.io", "password": "axis-demo-1"}).status_code == 401
    assert api.call("GET", "/auth/me", a).status_code == 401                                      # her old token no longer works
    assert [x["name"] for x in ok(api.call("GET", "/projects", bo))] == ["Kept"]                  # the organization kept its project
    keys = ok(api.call("GET", f"/projects/{p['id']}/keys", bo))
    assert [k["label"] for k in keys] == ["ann-key"] and keys[0]["status"] == "active"
    with conn() as c:
        assert c.execute("select created_by from api_key where label='ann-key'").fetchone()["created_by"] == c.execute("select id from profile where name='Bo'").fetchone()["id"]
        assert c.execute("select count(*) as n from profile where name='Ann'").fetchone()["n"] == 0

    # 2) the last member leaves: the whole organization goes with them
    z = _signup(api, "Cy", "cy@del.io", org="Solo Org")
    q = ok(api.call("POST", "/projects", z, json={"name": "Gone", "description": ""}), 201)
    assert api.call("DELETE", "/auth/me", z, json={"password": "axis-demo-1"}).status_code == 204
    with conn() as c:
        assert c.execute("select count(*) as n from organization where name='Solo Org'").fetchone()["n"] == 0
        assert c.execute("select count(*) as n from project where id=%s", (q["id"],)).fetchone()["n"] == 0
