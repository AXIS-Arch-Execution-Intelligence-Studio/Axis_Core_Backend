"""Logic that needs no database and no network."""
import base64
import os

import pytest

from app.services import canvas as CV
from app.services.extraction import looks_like_a_rule
from app.services.linter import deterministic_hits
from app.services.retrieval import tsquery_from_text
from app.security import hash_key, new_api_key


def test_tsquery_is_safe_and_or_joined():
    assert tsquery_from_text("Use Redis for sessions!") == "redis | sessions"
    q = tsquery_from_text("'; drop table x; -- & | ! ( ) :*")
    assert all(ch not in q.replace(" | ", "") for ch in "&!():*;'-"), q
    assert tsquery_from_text("the and of") == ""


def test_rule_filter():
    assert looks_like_a_rule("We decided to never call the database directly from the UI service")
    assert not looks_like_a_rule("lol see you at lunch everyone, bringing snacks today")
    assert looks_like_a_rule("Add retry to payment client", "pull_request")
    assert not looks_like_a_rule("ok")


NODES = [
    {"id": "g", "data": {"label": "API Gateway", "kind": "gateway"}},
    {"id": "a", "data": {"label": "Auth Service", "kind": "service"}},
    {"id": "b", "data": {"label": "Billing", "kind": "service"}},
    {"id": "d", "data": {"label": "Main DB", "kind": "database"}},
]


def test_canvas_constraints_match_frontend_rules():
    rules = CV.constraints_from_canvas(NODES, [{"id": "e", "source": "a", "target": "d"}], 3)
    by = {r["origin_key"]: r for r in rules}
    db = by["cv-db-d"]
    assert db["ref"] == "CV-MAINDB" and db["severity"] == "high"
    assert db["title"] == "Only Auth Service may access Main DB"
    assert db["body"].startswith("API Gateway, Billing must not connect to Main DB directly.")
    assert by["cv-gw-g"]["title"] == "Public traffic must enter through API Gateway" and by["cv-gw-g"]["severity"] == "medium"
    assert db["source"]["label"] == "Structural canvas v3"
    # a database wired to everything yields no rule
    all_edges = [{"id": str(i), "source": s, "target": "d"} for i, s in enumerate("gab")]
    assert "cv-db-d" not in {r["origin_key"] for r in CV.constraints_from_canvas(NODES, all_edges, 1)}


def test_canvas_validation_messages():
    assert CV.validate_structural([{"id": "x", "data": {"label": "  "}}]) == "Every component must have a name."
    assert CV.validate_structural([{"id": "x", "data": {"label": "A"}}, {"id": "y", "data": {"label": "a "}}]) == "Component names must be unique."
    assert CV.validate_structural(NODES) is None
    st = [{"id": "1", "data": {"title": "Build"}}, {"id": "2", "data": {"title": "Test"}}]
    assert CV.validate_dev(st, [{"source": "1", "target": "2"}]) is None
    assert CV.validate_dev(st, [{"source": "1", "target": "2"}, {"source": "2", "target": "1"}]) == "The development order cannot contain a cycle."
    assert CV.validate_dev([{"id": "1", "data": {"title": ""}}], []) == "Every stage must have a name."


def test_api_key_scheme():
    secret, h, last4 = new_api_key()
    assert secret.startswith("axis_live_") and len(secret) > 40 and secret.endswith(last4)
    assert h == hash_key(secret) and len(h) == 64 and secret not in h
    assert new_api_key()[0] != secret


def test_vault_roundtrip_and_aad(monkeypatch):
    monkeypatch.setenv("TOKEN_VAULT_KEY", base64.b64encode(os.urandom(32)).decode())
    from app.config import reset_settings
    from app import crypto

    reset_settings()
    n, ct = crypto.encrypt("xoxp-secret", "row-1")
    assert b"xoxp" not in ct
    assert crypto.decrypt(n, ct, "row-1") == "xoxp-secret"
    with pytest.raises(Exception):
        crypto.decrypt(n, ct, "row-2")          # copied to another row -> refuses
    monkeypatch.setenv("TOKEN_VAULT_KEY", base64.b64encode(b"short").decode())
    reset_settings()
    with pytest.raises(RuntimeError):
        crypto.encrypt("x", "a")


def test_forbidden_terms_fast_path():
    rules = [{"ref": "D-1", "severity": "high", "_patterns": {"forbidden_terms": ["direct sql"]}},
             {"ref": "D-2", "severity": "low", "_patterns": None}]
    assert [h["ref"] for h in deterministic_hits("please use Direct SQL here", rules)] == ["D-1"]
    assert deterministic_hits("use the repository layer", rules) == []
    assert deterministic_hits("indirect sqlite", [{"ref": "x", "severity": "low", "_patterns": {"forbidden_terms": ["direct sql"]}}]) == []


def test_oauth_result_page_is_escaped():
    from app.services.oauth import result_page

    page, nonce = result_page(False, "slack", "<script>alert(1)</script>", "http://localhost:5173")
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
    assert nonce in page and '"axis:oauth"' in page


def test_conn_without_pool_is_a_clear_503():
    import pytest
    from fastapi import HTTPException

    from app import db

    saved, db._pool = db._pool, None
    try:
        with pytest.raises(HTTPException) as e, db.conn():
            pass
        assert e.value.status_code == 503 and "DATABASE_URL" in e.value.detail
    finally:
        db._pool = saved


def test_env_file_is_loaded_but_real_env_wins(tmp_path, monkeypatch):
    from app.config import load_env_file

    f = tmp_path / ".env"
    f.write_text('# c\nAXIS_T_A=one  # note\nAXIS_T_B="two"\nAXIS_T_C=from-file\n\nbad line\n')
    monkeypatch.delenv("AXIS_NO_DOTENV", raising=False)
    monkeypatch.setenv("AXIS_T_C", "from-env")
    monkeypatch.delenv("AXIS_T_A", raising=False)
    monkeypatch.delenv("AXIS_T_B", raising=False)
    load_env_file(f)
    import os
    assert (os.environ["AXIS_T_A"], os.environ["AXIS_T_B"], os.environ["AXIS_T_C"]) == ("one", "two", "from-env")
    for k in ("AXIS_T_A", "AXIS_T_B"):
        os.environ.pop(k, None)


def test_claude_hook_asks_on_conflict_and_fails_open():
    import importlib.util
    import pathlib

    spec = importlib.util.spec_from_file_location("hook", pathlib.Path(__file__).resolve().parents[1] / "scripts/hooks/axis_claude_hook.py")
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)
    conflict = {"decision": "confirm", "reason": "It forbids mongodb.", "question": "Proceed anyway?",
                "constraint": {"ref": "R-1", "title": "Use Redis", "body": "No MongoDB.", "severity": "high"}}
    out = hook.build_output("use mongodb", lambda p, b: conflict)["hookSpecificOutput"]
    assert out["hookEventName"] == "UserPromptSubmit" and "R-1" in out["additionalContext"] and "Proceed anyway?" in out["additionalContext"]
    assert hook.build_output("hi", lambda p, b: {"decision": "allow", "constraint": None}) is None

    def down(p, b):
        raise OSError("offline")
    assert hook.build_output("hi", down) is None


# ---------------------------------------------------------------- structural check (services/structure.py)
from app.services.structure import evaluate, imports_in  # noqa: E402

COMPS = {
    "ui": {"label": "Web UI", "prefixes": ["src/ui"]},
    "api": {"label": "API", "prefixes": ["src/api", "app/routers"]},
    "db": {"label": "Main DB", "prefixes": ["src/db"]},
}
ARROWS = {("ui", "api"), ("api", "db")}


def test_imports_are_read_from_python_and_js():
    code = "import os\nfrom app.db import conn\nimport {a} from './x'\nimport b from '@/lib/y'\nconst z = require('../db/z')\n  import json, sys\n"
    assert imports_in(code) == ["os", "app.db", "./x", "@/lib/y", "../db/z", "json"]
    assert imports_in("") == [] and imports_in(None) == []


def test_structure_allows_arrows_and_flags_missing_ones():
    ok_ = evaluate(COMPS, ARROWS, "src/ui/page.ts", ["react", "../api/client"])
    assert ok_["decision"] == "allow" and ok_["component"] == "Web UI" and ok_["violations"] == []
    bad = evaluate(COMPS, ARROWS, "src/ui/page.ts", ["../db/conn", "../api/client"])           # UI -> DB has no arrow
    assert bad["decision"] == "confirm" and bad["violations"] == [{"import": "../db/conn", "from": "Web UI", "to": "Main DB"}]
    assert "Proceed anyway?" in bad["question"] and "src/ui/page.ts" in bad["question"]
    py = evaluate(COMPS, ARROWS, "app/routers/x.py", ["src.db.conn", ".sibling", "fastapi"])    # API -> DB is allowed
    assert py["decision"] == "allow"
    assert evaluate(COMPS, ARROWS, "src/db/q.py", ["src.api.main"])["decision"] == "confirm"   # DB -> API has no arrow
    assert evaluate(COMPS, ARROWS, "src/ui/a.ts", ["./b"])["decision"] == "allow"              # same component


def test_structure_is_silent_when_it_cannot_be_sure():
    assert evaluate({}, set(), "src/ui/a.ts", ["../db/x"]) == {"configured": False, "component": None, "violations": [], "decision": "allow", "reason": "", "question": None}
    out = evaluate(COMPS, ARROWS, "docs/readme.md", ["../src/db/x"])                            # a file no component owns
    assert out["decision"] == "allow" and out["component"] is None
