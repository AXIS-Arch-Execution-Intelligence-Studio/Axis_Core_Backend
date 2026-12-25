"""The three things a coding agent can do, as plain functions.

Both front doors call these: the HTTP endpoints in `routers/rag.py` and the MCP endpoint in `routers/mcp.py`.
When the real FastMCP server is built, register these same functions as its tools; no logic has to move.
`key` is the dict returned by `security.require_api_key` (api_key_id, project_id, label).
"""
import time

from ..db import conn
from ..errors import err
from . import knowledge as K
from . import linter, retrieval, structure


def _public(n: dict) -> dict:
    return {k: v for k, v in n.items() if not k.startswith("_")}


def get_context(key: dict, query: str, limit: int = 8, agent: str | None = None) -> dict:
    """'Give me the rules that matter for this task.'"""
    t0 = time.monotonic()
    with conn() as c:
        nodes = retrieval.search(c, key["project_id"], query, limit)
        K.log_check(c, key["project_id"], event="context", prompt=query, api_key_id=key["api_key_id"], agent=agent or key["label"],
                    status="ok", retrieved_node_ids=[n["id"] for n in nodes], timings_ms={"total": round((time.monotonic() - t0) * 1000)})
    return {"rules": [_public(n) for n in nodes]}


def check_request(key: dict, request: str, agent: str | None = None) -> dict:
    """'Does this request break a rule?' -> allow, or confirm (the agent then asks the developer yes/no)."""
    t0 = time.monotonic()
    with conn() as c:
        cands = retrieval.search(c, key["project_id"], request, 8)
    res = linter.check(request, cands)
    out = {"decision": res["decision"], "reason": res["reason"], "degraded": res["degraded"], "constraint": None, "question": None}
    if res["constraint"]:
        con = _public(res["constraint"])
        out["constraint"] = {"ref": con["ref"], "title": con["title"], "body": con["body"], "severity": con["severity"], "source": con["source"]}
        out["question"] = f"This conflicts with {con['ref']}: {con['title']}. {res['reason']} Proceed anyway?".replace("  ", " ")
    status = "degraded" if res["degraded"] else res["decision"]        # slow/down model: the request is allowed and marked degraded
    with conn() as c:
        out["checkId"] = str(K.log_check(
            c, key["project_id"], event="check", prompt=request, api_key_id=key["api_key_id"], agent=agent or key["label"], status=status,
            retrieved_node_ids=[n["id"] for n in cands],
            llm_output={"decision": res["decision"], "reason": res["reason"], "constraint_ref": con["ref"] if res["constraint"] else None},
            timings_ms={"total": round((time.monotonic() - t0) * 1000)}))
    return out


def record_decision(key: dict, constraint_ref: str | None, request: str, approved: bool, agent: str | None = None, channel: str = "mcp",
                    check_id: str | None = None) -> dict:
    """The developer answered the yes/no question. Recorded against THEIR api key and linked to the check that asked it.
    `constraint_ref` is the rule that was broken; for a structural (file change) conflict there is no rule: leave it empty and pass `check_id`."""
    with conn() as c:
        node = None
        if constraint_ref:
            node = c.execute("select id from knowledge_node where project_id=%s and ref=%s", (key["project_id"], constraint_ref)).fetchone()
            if not node:
                raise err(404, "Constraint not found.")
        elif not check_id:
            raise err(422, "Give constraint_ref (a rule conflict) or check_id (a structural conflict).")
        check = None
        if check_id:
            try:
                check = c.execute("select id from check_log where id=%s and project_id=%s", (check_id, key["project_id"])).fetchone()
            except Exception:  # noqa: BLE001 - malformed uuid
                check = None
            if not node and not check:
                raise err(404, "Check not found.")
        if not check and node:    # the agent did not pass the id: the latest check of this key with the same prompt, else a new row
            check = c.execute(
                "select id from check_log where project_id=%s and api_key_id=%s and event='prompt' and prompt=%s order by created_at desc limit 1",
                (key["project_id"], key["api_key_id"], request)).fetchone()
        cid = check["id"] if check else K.log_check(c, key["project_id"], event="decision", prompt=request, api_key_id=key["api_key_id"],
                                                    agent=agent or key["label"], status="confirm")
        c.execute(
            """insert into hitl_decision (project_id, check_id, node_id, api_key_id, question_type, approved, channel, agent)
               values (%s,%s,%s,%s,'conflict',%s,%s,%s)""",
            (key["project_id"], cid, node["id"] if node else None, key["api_key_id"], approved,
             "elicitation" if channel in ("mcp", "elicitation") else "chat", (agent or key["label"])[:255]))
    return {"recorded": True}


def check_file_change(key: dict, file_path: str, imports: list[str] | None = None, code: str | None = None, agent: str | None = None) -> dict:
    """'May the agent change this file like this?' Structural check against the architecture canvas (no LLM).
    Imports come from `imports`, or are read from `code` (the new text of the file or edit). -> allow, or confirm with a yes/no question."""
    t0 = time.monotonic()
    found = list(dict.fromkeys([*(imports or []), *structure.imports_in(code or "")]))
    with conn() as c:
        res = structure.check_file_change(c, key["project_id"], file_path, found)
        res["checkId"] = str(K.log_check(
            c, key["project_id"], event="check", prompt=f"File change: {file_path}", api_key_id=key["api_key_id"], agent=agent or key["label"],
            status=res["decision"], file_paths=[file_path], llm_output={"decision": res["decision"], "reason": res["reason"], "violations": res["violations"]},
            timings_ms={"total": round((time.monotonic() - t0) * 1000)}))
    return res
