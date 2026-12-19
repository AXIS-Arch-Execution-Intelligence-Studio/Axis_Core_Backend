import base64
import os

os.environ.setdefault("AXIS_NO_DOTENV", "1")  # tests must never read the developer's real .env
import pathlib
import socket
import threading
import time

import psycopg
import pytest
import requests
import uvicorn

ROOT = pathlib.Path(__file__).resolve().parents[1]
PG = os.environ.get("TEST_PG", "postgresql://postgres@/{db}?host=/tmp&port=5544")


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture(scope="session")
def dburl():
    admin = PG.format(db="postgres")
    with psycopg.connect(admin, autocommit=True) as c:
        c.execute("drop database if exists axis_pytest")
        c.execute("create database axis_pytest encoding 'UTF8' template template0 lc_collate 'C' lc_ctype 'C'")
    url = PG.format(db="axis_pytest")
    with psycopg.connect(url, autocommit=True) as c:
        for f in [ROOT / "scripts/test_bootstrap.sql", *sorted((ROOT / "supabase/migrations").glob("*.sql"))]:
            c.execute(f.read_text())
    return url


@pytest.fixture(scope="session")
def stubs(dburl):
    from tests import stubs as S

    S.DB_URL["url"] = dburl
    srv, url = S.start()
    yield S, url
    srv.shutdown()


@pytest.fixture(scope="session")
def server(dburl, stubs):
    S, stub_url = stubs
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    os.environ.update({
        "DATABASE_URL": dburl, "SUPABASE_URL": stub_url, "SUPABASE_SECRET_KEY": S.SECRET_KEY, "SUPABASE_ANON_KEY": "sb_publishable_test",
        "TOKEN_VAULT_KEY": base64.b64encode(os.urandom(32)).decode(), "EMBEDDER": "hash", "GEMINI_API_KEY": "test",
        "GEMINI_BASE_URL": stub_url, "CORS_ORIGINS": "http://localhost:5173", "PUBLIC_BASE_URL": base,
        "RAG_URL": stub_url, "RAG_SERVICE_TOKEN": S.RAG["token"], "SLACK_CLIENT_ID": "cid", "SLACK_CLIENT_SECRET": "csecret", "SLACK_TOKEN_URL": f"{stub_url}/slack/token",
        "SLACK_REVOKE_URL": f"{stub_url}/slack/revoke",
    })
    from app.config import reset_settings

    reset_settings()
    from app.main import app

    cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    srv = uvicorn.Server(cfg)
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        try:
            if requests.get(base + "/health", timeout=1).status_code == 200:
                break
        except requests.RequestException:
            time.sleep(0.1)
    else:
        raise RuntimeError("server did not start")
    yield base
    srv.should_exit = True
    t.join(5)
