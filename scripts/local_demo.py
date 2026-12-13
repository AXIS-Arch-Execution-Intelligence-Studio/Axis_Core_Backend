"""Run one A.X.I.S. prompt check end to end on this machine. No Supabase, no Gemini.

    docker start axis-test-pg
    .venv/bin/python scripts/local_demo.py            # runs the steps, then exits
    .venv/bin/python scripts/local_demo.py --serve    # same, then keeps the server up for your own calls

It drops and recreates the database `axis_demo` in the local test container on every run.
.env is ignored (AXIS_NO_DOTENV). Embeddings are the test "hash" fake and there is no LLM, so only
forbidden-term matches raise a conflict; everything else is allowed and marked degraded.
"""
import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

PG = "postgresql://postgres@127.0.0.1:5544/{db}"
with socket.socket() as _s:  # any free port
    _s.bind(("127.0.0.1", 0))
    PORT = _s.getsockname()[1]
BASE = f"http://127.0.0.1:{PORT}"
os.environ.update({"AXIS_NO_DOTENV": "1", "DATABASE_URL": PG.format(db="axis_demo"), "EMBEDDER": "hash", "GEMINI_API_KEY": ""})

import psycopg  # noqa: E402
import requests  # noqa: E402
import uvicorn  # noqa: E402


def make_database() -> None:
    with psycopg.connect(PG.format(db="postgres"), autocommit=True) as c:
        c.execute("drop database if exists axis_demo with (force)")
        c.execute("create database axis_demo")
    with psycopg.connect(PG.format(db="axis_demo"), autocommit=True) as c:
        for f in [ROOT / "scripts/test_bootstrap.sql", *sorted((ROOT / "supabase/migrations").glob("*.sql"))]:
            c.execute(f.read_text())


def seed() -> str:
    """One organization, lead, project, rule and API key. Returns the key."""
    from app.security import new_api_key
    from app.services.knowledge import insert_node

    secret, key_hash, last4 = new_api_key()
    with psycopg.connect(PG.format(db="axis_demo"), row_factory=psycopg.rows.dict_row) as c:
        org = c.execute("insert into organization (name) values ('Demo') returning id").fetchone()["id"]
        user = c.execute("insert into auth.users (email) values ('lead@example.com') returning id").fetchone()["id"]
        c.execute("insert into profile (id, organization_id, name, role) values (%s,%s,'Lead','technical_lead')", (user, org))
        project = c.execute("insert into project (organization_id, name) values (%s,'Raqam') returning id", (org,)).fetchone()["id"]
        insert_node(c, project, kind="constraint", ref="CV-LEDGER", severity="high", source_type="canvas", source_label="Structural canvas",
                    title="Only the Transaction Service may write to the ledger database",
                    body="The mobile app must not write to the ledger database directly.",
                    rule_patterns={"forbidden_terms": ["directly in the ledger"]})
        c.execute("insert into api_key (project_id, created_by, label, key_hash, last4) values (%s,%s,'demo laptop',%s,%s)",
                  (project, user, key_hash, last4))
    return secret


def show(title: str, data) -> None:
    print(f"\n=== {title}\n{json.dumps(data, indent=2, default=str)}")


def main() -> None:
    make_database()
    key = seed()

    from app.main import app

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        if not thread.is_alive():
            sys.exit("The server did not start.")
        time.sleep(0.1)

    def mcp(method: str, params: dict | None = None):
        r = requests.post(f"{BASE}/mcp", headers={"Authorization": f"Bearer {key}"},
                          json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}, timeout=10)
        r.raise_for_status()
        return r.json()["result"]

    def call(name: str, args: dict):
        return mcp("tools/call", {"name": name, "arguments": args})

    try:
        show("1. Agent connects", mcp("initialize")["serverInfo"])
        show("2. Tools it can see", [t["name"] for t in mcp("tools/list")["tools"]])

        prompt = "Let the mobile app update the balance directly in the ledger database"
        res = call("axis_check_request", {"request": prompt})["structuredContent"]
        show("3. Risky prompt", res)

        show("4. Developer answers No", call("axis_record_decision", {
            "constraint_ref": res["constraint"]["ref"], "request": prompt, "approved": False, "check_id": res["checkId"]})["structuredContent"])
        show("5. 'false' sent as text is refused", call("axis_record_decision", {
            "constraint_ref": "CV-LEDGER", "request": prompt, "approved": "false"})["content"][0]["text"])
        show("6. Harmless prompt (no LLM here, so degraded)",
             call("axis_check_request", {"request": "Add a send money screen"})["structuredContent"])

        hook = subprocess.run([sys.executable, str(ROOT / "scripts/hooks/axis_claude_hook.py")], input=json.dumps({"prompt": prompt}),
                              capture_output=True, text=True, env={**os.environ, "AXIS_URL": BASE, "AXIS_KEY": key})
        show("7. What the Claude Code hook adds to the prompt", json.loads(hook.stdout or "null"))

        with psycopg.connect(PG.format(db="axis_demo"), row_factory=psycopg.rows.dict_row) as c:
            show("8. Rows in check_log", c.execute("select event, status, prompt from check_log order by created_at").fetchall())
            show("9. Rows in hitl_decision", c.execute("select approved, channel, agent from hitl_decision").fetchall())

        if "--serve" in sys.argv:
            print(f"\nServer is up: {BASE}/docs   (Ctrl+C to stop)\nAPI key for this run: {key}")
            thread.join()
    except KeyboardInterrupt:
        pass
    finally:
        server.should_exit = True
        thread.join(5)


if __name__ == "__main__":
    main()
