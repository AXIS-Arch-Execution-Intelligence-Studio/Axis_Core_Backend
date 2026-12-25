"""Fake Supabase Auth + fake Gemini + fake Slack token endpoint, served from one local HTTP server.
They let us run the REAL Core code end to end without internet access or real accounts."""
import json
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import jwt
import psycopg
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

PRIV = ec.generate_private_key(ec.SECP256R1())
KID = "test-kid-1"
USERS: dict[str, dict] = {}       # email -> {id, password}
REFRESH: dict[str, str] = {}      # refresh token -> email
CALLS: list[tuple[str, str, dict]] = []   # (method, path, headers) so tests can assert on what Core sent
LLM_FAIL = {"on": False}
SECRET_KEY = "sb_secret_test"
BASE = {"url": ""}
DB_URL = {"url": ""}


def issue(email: str, ttl: int = 3600, **over) -> dict:
    u = USERS[email]
    now = int(time.time())
    claims = {"sub": u["id"], "email": email, "aud": "authenticated", "iss": f"{BASE['url']}/auth/v1", "iat": now, "exp": now + ttl, **over}
    tok = jwt.encode(claims, PRIV, algorithm="ES256", headers={"kid": KID})
    rt = uuid.uuid4().hex
    REFRESH[rt] = email
    return {"access_token": tok, "refresh_token": rt, "token_type": "bearer", "expires_in": ttl}


def make_token(sub: str, **over) -> str:
    now = int(time.time())
    claims = {"sub": sub, "aud": "authenticated", "iss": f"{BASE['url']}/auth/v1", "iat": now, "exp": now + 3600, **over}
    return jwt.encode(claims, PRIV, algorithm="ES256", headers={"kid": KID})


def _gemini_reply(prompt: str) -> dict:
    if LLM_FAIL["on"]:
        raise RuntimeError("down")
    if "TEXTS:" in prompt:
        items = []
        for m in re.finditer(r"\[(\d+)\] (.+?)(?=\n\n\[\d+\]|\Z)", prompt.split("TEXTS:", 1)[1], re.S):
            i, raw = int(m.group(1)), m.group(2)
            txt, quote = raw.lower(), raw.strip()[:150]
            if "redis" in txt and "instead" in txt:
                items.append({"source_index": i, "kind": "decision", "title": "Use Memcached for caching instead of Redis",
                              "body": "We switched session caching from Redis to Memcached.", "severity": "medium", "confidence": 0.9, "forbidden_terms": ["redis"], "quote": quote})
            elif "redis" in txt:
                items.append({"source_index": i, "kind": "decision", "title": "Use Redis for session caching",
                              "body": "All session caching goes through Redis.", "severity": "high", "confidence": 0.9, "forbidden_terms": ["mongodb"], "quote": quote})
            elif "must" in txt or "never" in txt:
                items.append({"source_index": i, "kind": "constraint", "title": "Rule from text " + str(i), "body": txt[:120], "severity": "low", "confidence": 0.7, "quote": quote})
        return {"items": items}
    if "EXISTING RULE" in prompt:
        return {"relation": "replaces" if "memcached" in prompt.lower() else "unrelated"}
    if "REQUEST:" in prompt:
        req = prompt.split("REQUEST:", 1)[1].split("\n\n", 1)[0].lower()
        m = re.search(r"- ([A-Z]+-[0-9A-Z-]+) \[", prompt)
        return {"violates": "sqlite" in req and bool(m), "constraint_ref": m.group(1) if m else None, "reason": "It introduces SQLite."}
    return {}


LOGOUTS: list[str] = []    # scope of each logout call ("global" after a password reset)
RECOVER: list[dict] = []   # password-reset emails Core asked for
RAG = {"token": "rag-test-token", "down": False}


def _rag_upload(project_id: str, filename: str, data: bytes, uploaded_by: str | None) -> tuple[int, dict]:
    """Stands in for the RAG back-end's POST /v1/projects/{id}/documents: stores the `source`, its sections as evidence and
    one rule per matching section, all in the shared database, writing only the columns the real RAG service knows."""
    if filename.endswith(".pdf") and not data.startswith(b"%PDF-1"):
        return 422, {"error": {"code": "invalid_document", "message": "The file cannot be read as a PDF."}}
    from app.db import vec                                   # the real RAG service embeds the rules in a job; the stub does it at once
    from app.embeddings import MODEL_NAME, embed_one
    text = data.decode("utf-8", "replace")
    sections = [x.strip() for x in re.split(r"\n\s*\n", text) if x.strip() and not x.strip().startswith("#")]
    with psycopg.connect(DB_URL["url"], autocommit=True) as c:
        src = c.execute(
            """insert into source (project_id, integration_id, source_type, external_id, name, status, size_bytes, file_format, uploaded_at, created_by)
               values (%s,null,'document',%s,%s,'done',%s,%s,now(),%s) returning id, name, size_bytes, status, uploaded_at, created_at""",
            (project_id, str(uuid.uuid4()), filename, len(data), filename.rsplit(".", 1)[-1], uploaded_by)).fetchone()
        for i, sec in enumerate(sections):
            ev = c.execute("""insert into evidence (project_id, source_id, evidence_type, external_id, content, item_status, metadata)
                              values (%s,%s,'document_section',%s,%s,'extracted','{}') returning id""", (project_id, src[0], f"v1:{i}", sec)).fetchone()
            for it in _gemini_reply("TEXTS:\n[0] " + sec)["items"]:       # like the RAG worker: no ref, no source_* (migration 0008 fills them)
                n = c.execute("""insert into knowledge_node (project_id, kind, title, body, severity, confidence, rule_patterns, embedding, embedding_model)
                                 values (%s,%s,%s,%s,%s,%s,%s,%s::vector,%s) returning id""",
                              (project_id, it["kind"], it["title"], it["body"], it["severity"], it["confidence"],
                               json.dumps({"forbidden_terms": it["forbidden_terms"]}) if it.get("forbidden_terms") else None,
                               vec(embed_one(f"{it['title']}. {it['body']}")), MODEL_NAME)).fetchone()
                c.execute("insert into evidence_link (node_id, evidence_id, project_id, quote) values (%s,%s,%s,%s)", (n[0], ev[0], project_id, it["quote"]))
    return 202, {"id": str(src[0]), "project_id": project_id, "name": src[1], "size_bytes": src[2], "version": 1, "status": src[3]}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def _send(self, code, body=None, ctype="application/json"):
        data = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        ct = self.headers.get("Content-Type", "")
        if "json" in ct:
            return json.loads(raw or b"{}")
        return {k: v[0] for k, v in parse_qs(raw.decode()).items()}

    def do_GET(self):
        u = urlparse(self.path)
        CALLS.append(("GET", u.path, dict(self.headers)))
        if u.path == "/auth/v1/.well-known/jwks.json":
            jwk = json.loads(ECAlgorithm.to_jwk(PRIV.public_key()))
            jwk.update({"kid": KID, "alg": "ES256", "use": "sig"})
            return self._send(200, {"keys": [jwk]})
        self._send(404, {"error": "nf"})

    def do_DELETE(self):
        CALLS.append(("DELETE", self.path, dict(self.headers)))
        m = re.match(r"/auth/v1/admin/users/(.+)", self.path)
        if m:
            for e, u in list(USERS.items()):
                if u["id"] == m.group(1):
                    USERS.pop(e)
            with psycopg.connect(DB_URL["url"], autocommit=True) as c:        # same as Supabase: the profile goes with the login
                c.execute("delete from auth.users where id=%s", (m.group(1),))
            return self._send(200, {})
        self._send(404, {})

    def do_PUT(self):
        """PUT /auth/v1/user: change the password of the token's owner (the reset link's token)."""
        u = urlparse(self.path)
        body = self._body()
        CALLS.append(("PUT", u.path, dict(self.headers)))
        if u.path == "/auth/v1/user":
            try:
                claims = jwt.decode((self.headers.get("Authorization") or "")[7:], PRIV.public_key(), algorithms=["ES256"], audience="authenticated",
                                    options={"verify_iss": False})
            except jwt.PyJWTError:
                return self._send(401, {"msg": "invalid JWT"})
            usr = next((x for x in USERS.values() if x["id"] == claims["sub"]), None)
            if not usr:
                return self._send(401, {"msg": "user not found"})
            if body.get("password") == usr["password"]:
                return self._send(422, {"msg": "New password should be different from the old password.", "error_code": "same_password"})
            if len(body.get("password", "")) < 6:
                return self._send(422, {"msg": "Password should be at least 6 characters", "error_code": "weak_password"})
            usr["password"] = body["password"]
            return self._send(200, {"id": usr["id"]})
        self._send(404, {})

    def _rag(self, project_id: str):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        CALLS.append(("POST", self.path, dict(self.headers)))
        if RAG["down"]:
            return self._send(500, {"error": {"code": "boom", "message": "internal"}})
        if self.headers.get("Authorization") != f"Bearer {RAG['token']}":
            return self._send(401, {"error": {"code": "http_401", "message": "Invalid or missing service token."}})
        m = re.search(rb'name="file"; filename="([^"]*)"\r\n(?:[^\r\n]+\r\n)*\r\n(.*?)\r\n--', raw, re.S)
        by = re.search(rb'name="uploaded_by"\r\n\r\n([^\r]*)', raw)
        code, out = _rag_upload(project_id, m.group(1).decode(), m.group(2), by.group(1).decode() if by else None) if m else (422, {"error": {"message": "no file"}})
        self._send(code, out)

    def do_POST(self):
        u = urlparse(self.path)
        rm = re.fullmatch(r"/v1/projects/([0-9a-f-]+)/documents", u.path)
        if rm:
            return self._rag(rm.group(1))
        q = parse_qs(u.query)
        body = self._body()
        CALLS.append(("POST", u.path, dict(self.headers)))
        if u.path == "/auth/v1/admin/users":
            if self.headers.get("apikey") != SECRET_KEY:
                return self._send(401, {"msg": "bad key"})
            email = body["email"].lower()
            if email in USERS:
                return self._send(422, {"msg": "A user with this email address has already been registered", "error_code": "email_exists"})
            if len(body.get("password", "")) < 6:
                return self._send(422, {"msg": "Password should be at least 6 characters", "error_code": "weak_password"})
            uid = str(uuid.uuid4())
            USERS[email] = {"id": uid, "password": body["password"]}
            with psycopg.connect(DB_URL["url"], autocommit=True) as c:        # same as Supabase: user row lives in auth.users
                c.execute("insert into auth.users (id, email) values (%s,%s)", (uid, email))
            return self._send(200, {"id": uid, "email": email, "user_metadata": body.get("user_metadata")})
        if u.path == "/auth/v1/token":
            grant = q.get("grant_type", [""])[0]
            if grant == "password":
                usr = USERS.get(body.get("email", "").lower())
                if not usr or usr["password"] != body.get("password"):
                    return self._send(400, {"error": "invalid_grant", "error_description": "Invalid login credentials"})
                return self._send(200, issue(body["email"].lower()))
            if grant == "refresh_token":
                email = REFRESH.pop(body.get("refresh_token", ""), None)
                if not email:
                    return self._send(400, {"error": "invalid_grant"})
                return self._send(200, issue(email))
        if u.path == "/auth/v1/recover":      # "send the reset email": nothing is sent, the call is recorded for the tests
            RECOVER.append({"email": body.get("email"), "redirect_to": q.get("redirect_to", [""])[0]})
            return self._send(200, {})
        if u.path == "/auth/v1/logout":
            LOGOUTS.append(q.get("scope", ["local"])[0])
            return self._send(204)
        if u.path == "/slack/token":     # fake oauth.v2.access
            return self._send(200, {"ok": body.get("code") == "good-code", "error": "invalid_code", "authed_user": {"access_token": "xoxp-test-token", "scope": "channels:read"},
                                    "team": {"name": "Acme Workspace"}})
        m = re.match(r"/v1beta/models/[^:]+:generateContent", u.path)
        if m:
            try:
                prompt = body["contents"][0]["parts"][0]["text"]
                out = _gemini_reply(prompt)
            except Exception:
                return self._send(500, {"error": "down"})
            return self._send(200, {"candidates": [{"content": {"parts": [{"text": json.dumps(out)}]}}]})
        self._send(404, {})


def start() -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    BASE["url"] = url
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, url
