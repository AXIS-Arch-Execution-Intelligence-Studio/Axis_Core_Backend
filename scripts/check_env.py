"""Check .env without printing any secret: python3 scripts/check_env.py

Reports which settings are set, then tests DNS, Supabase Auth, the database and the migrations.
"""
import pathlib
import re
import socket
import sys

import psycopg
import requests

ROOT = pathlib.Path(__file__).resolve().parents[1]
REQUIRED = ["SUPABASE_URL", "SUPABASE_SECRET_KEY", "DATABASE_URL", "TOKEN_VAULT_KEY", "CORS_ORIGINS", "PUBLIC_BASE_URL"]
OPTIONAL = ["SUPABASE_ANON_KEY", "GEMINI_API_KEY", "RAG_SERVICE_TOKEN", "SLACK_CLIENT_ID", "SLACK_CLIENT_SECRET", "GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET"]
TABLES = ["organization", "profile", "project", "knowledge_node", "api_key", "hitl_decision", "source", "check_log", "pr_check"]


def load() -> dict:
    env = {}
    for line in (ROOT / ".env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, _, v = line.partition("=")
            env[k.strip()] = v.split("  #")[0].strip()
    return env


def is_set(v: str) -> bool:
    return bool(v) and not any(x in v for x in ("YOUR-", "REGION", "PASSWORD"))


def main() -> int:
    env, bad = load(), 0
    for k in REQUIRED + OPTIONAL:
        ok = is_set(env.get(k, ""))
        if not ok and k in REQUIRED:
            bad += 1
        print(f"{'ok ' if ok else ('MISSING' if k in REQUIRED else 'empty  ')} {k}")
    key = env.get("TOKEN_VAULT_KEY", "")
    if key:
        import base64
        try:
            assert len(base64.b64decode(key, validate=True)) == 32
        except Exception:
            print("BAD TOKEN_VAULT_KEY: must be 32 random bytes, base64"); bad += 1
    base = env.get("PUBLIC_BASE_URL", "")
    if is_set(base):
        if not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d+)?", base):
            print("BAD PUBLIC_BASE_URL: expected scheme://host[:port], no spaces, path or trailing slash"); bad += 1
        else:
            print(f"slack redirect URL to register: {base}/oauth/callback/slack" + ("" if base.startswith("https") else "   (Slack needs https)"))
            print(f"github redirect URL to register: {base}/oauth/callback/github")
    url = env.get("SUPABASE_URL", "")
    if is_set(url):
        host = url.split("//")[-1]
        try:
            socket.gethostbyname(host)
            r = requests.get(url + "/auth/v1/.well-known/jwks.json", timeout=8)
            print(f"supabase auth: HTTP {r.status_code}" + ("  (project paused or still waking up?)" if r.status_code >= 500 else ""))
        except Exception as e:
            print(f"supabase url: cannot reach {host} ({type(e).__name__}); project paused or deleted?"); bad += 1
    dburl = env.get("DATABASE_URL", "")
    if is_set(dburl):
        try:
            with psycopg.connect(dburl, connect_timeout=10, prepare_threshold=None) as c:
                tables = {r[0] for r in c.execute("select table_name from information_schema.tables where table_schema='public'")}
                print("database: connected")
                for t in TABLES:
                    print(f"  {'ok ' if t in tables else 'MISSING'} table {t}")
                    bad += t not in tables
                if "source" in tables and not c.execute(
                        "select 1 from information_schema.columns where table_name='source' and column_name='project_id'").fetchone():
                    print("  MISSING migration 0005 (source.project_id)"); bad += 1
                if not c.execute("select 1 from pg_extension where extname='vector'").fetchone():
                    print("  MISSING extension vector"); bad += 1
        except Exception as e:
            print("database: FAILED", type(e).__name__, re.sub(re.escape(dburl), "<url>", str(e).splitlines()[0])[:160]); bad += 1
    print("\nAll good." if not bad else f"\n{bad} problem(s).")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
