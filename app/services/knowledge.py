"""Knowledge nodes (the company brain): create, list, supersede, link evidence, check log."""
from psycopg import Connection
from psycopg.types.json import Jsonb

from ..db import vec
from ..embeddings import MODEL_NAME, embed_one

PREFIX = {"requirement": "R-", "constraint": "C-", "decision": "D-", "component": "N-"}


def iso(dt) -> str | None:
    return dt.isoformat() if dt else None


def _unique_ref(c: Connection, project_id, ref: str) -> str:
    cand, i = ref, 1
    while c.execute("select 1 from knowledge_node where project_id=%s and ref=%s", (project_id, cand)).fetchone():
        i += 1
        cand = f"{ref}-{i}"
    return cand


def insert_node(
    c: Connection,
    project_id,
    *,
    kind: str,
    title: str,
    body: str,
    severity: str | None,
    source_type: str,
    source_label: str,
    source_detail: str = "",
    ref: str | None = None,
    origin_key: str | None = None,
    confidence: float | None = None,
    rule_patterns: dict | None = None,
    created_by=None,
    embedding: list[float] | None = None,
) -> dict:
    seq = None
    if ref is None:
        seq = c.execute("select next_node_seq(%s) as s", (project_id,)).fetchone()["s"]
        ref = f"{PREFIX[kind]}{seq}"
    else:
        ref = _unique_ref(c, project_id, ref)
    emb = embedding or embed_one(f"{title}. {body}")
    return c.execute(
        """insert into knowledge_node (project_id, ref, kind, title, body, severity, source_type, source_label, source_detail,
                                       origin_key, confidence, rule_patterns, created_by, decision_number, embedding, embedding_model)
           values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::vector,%s)
           returning id, ref, title, body, kind""",
        (project_id, ref, kind, title, body, severity, source_type, source_label, source_detail, origin_key, confidence,
         Jsonb(rule_patterns) if rule_patterns else None, created_by, seq, vec(emb), MODEL_NAME),
    ).fetchone()


def supersede(c: Connection, old_id, new_id) -> None:
    """The old node stays in the graph as 'superseded'; the new one is valid from now on; a `supersedes` link records it."""
    c.execute("update knowledge_node set status='superseded', superseded_at=now() where id=%s", (old_id,))
    c.execute("update knowledge_node set valid_from=now() where id=%s", (new_id,))
    c.execute(
        """insert into trace_link (project_id, source_node_id, target_node_id, link_type)
           select project_id, %s, %s, 'supersedes' from knowledge_node where id=%s on conflict do nothing""",
        (new_id, old_id, new_id),
    )


def link_evidence(c: Connection, node_id, evidence_id, quote: str | None = None) -> None:
    """Connects a rule to the evidence it came from, with the exact source sentence in `quote`."""
    if evidence_id:
        c.execute(
            """insert into evidence_link (node_id, evidence_id, project_id, quote)
               select id, %s, project_id, %s from knowledge_node where id=%s on conflict do nothing""",
            (evidence_id, quote, node_id),
        )


_LIST_SQL = """
select n.id, n.ref, n.kind, n.title, n.body, n.status, coalesce(n.severity,'medium') as severity,
       n.source_type, n.source_label, n.source_detail, n.created_at,
       (select o.ref from trace_link t join knowledge_node o on o.id = t.target_node_id
         where t.source_node_id = n.id and t.link_type = 'supersedes' limit 1) as supersedes
from knowledge_node n where n.project_id = %s order by n.created_at desc, n.ref desc
"""


def list_rules(c: Connection, project_id) -> list[dict]:
    out = []
    for r in c.execute(_LIST_SQL, (project_id,)).fetchall():
        d = {
            "id": str(r["id"]), "ref": r["ref"], "kind": r["kind"], "title": r["title"], "body": r["body"],
            "status": r["status"], "severity": r["severity"],
            "source": {"type": r["source_type"], "label": r["source_label"], "detail": r["source_detail"]},
            "createdAt": iso(r["created_at"]),
        }
        if r["supersedes"]:
            d["supersedes"] = r["supersedes"]
        out.append(d)
    return out


def log_check(c: Connection, project_id, *, event: str, prompt: str, api_key_id=None, agent: str | None = None, status: str = "ok",
              retrieved_node_ids: list | None = None, llm_output: dict | None = None, timings_ms: dict | None = None,
              file_paths: list[str] | None = None) -> str:
    """Every context request / prompt check writes one check_log row. Returns its id (a developer's answer links to it).
    The callers say context/check/decision and allow/confirm/failed; the table holds the RAG words (query/prompt, ok/conflict/degraded)."""
    event = "query" if event == "context" else "prompt"
    status = {"allow": "ok", "confirm": "conflict", "failed": "degraded"}.get(status, status)
    return c.execute(
        """insert into check_log (project_id, api_key_id, agent, event, prompt, status, retrieved_node_ids, llm_output, timings_ms, file_paths)
           values (%s,%s,%s,%s,%s,%s,%s::uuid[],%s,%s,%s) returning id""",
        (project_id, api_key_id, agent[:100] if agent else None, event, prompt, status, retrieved_node_ids or None,
         Jsonb(llm_output) if llm_output is not None else None, Jsonb(timings_ms) if timings_ms is not None else None,
         Jsonb(file_paths or [])),
    ).fetchone()["id"]


def touch_project(c: Connection, project_id) -> None:
    c.execute("update project set updated_at = now() where id = %s", (project_id,))


def embed_literal(text: str) -> str:
    return vec(embed_one(text))
