"""Canvas -> constraints. Direct port of the frontend's lib/constraints.ts and lib/graph.ts
(the real backend must produce the same rules the mock showed)."""
import re
from collections import defaultdict, deque

from psycopg import Connection

from ..embeddings import MODEL_NAME, embed_many
from . import knowledge as K


# ---------------------------------------------------------------- pure graph helpers
def topo_order(node_ids: list[str], edges: list[dict]) -> list[str]:
    """Kahn's algorithm. Result shorter than node_ids => the graph has a cycle."""
    ids = set(node_ids)
    indeg = {n: 0 for n in node_ids}
    out: dict[str, list[str]] = defaultdict(list)
    for e in edges:
        s, t = e.get("source"), e.get("target")
        if s in ids and t in ids:
            out[s].append(t)
            indeg[t] += 1
    q = deque(n for n in node_ids if indeg[n] == 0)
    order = []
    while q:
        n = q.popleft()
        order.append(n)
        for m in out[n]:
            indeg[m] -= 1
            if indeg[m] == 0:
                q.append(m)
    return order


def validate_structural(nodes: list[dict]) -> str | None:
    names = [str((n.get("data") or {}).get("label", "")).strip().lower() for n in nodes]
    if any(not n for n in names):
        return "Every component must have a name."
    if len(set(names)) != len(names):
        return "Component names must be unique."
    return None


def validate_dev(nodes: list[dict], edges: list[dict]) -> str | None:
    if any(not str((n.get("data") or {}).get("title", "")).strip() for n in nodes):
        return "Every stage must have a name."
    if len(topo_order([n["id"] for n in nodes], edges)) < len(nodes):
        return "The development order cannot contain a cycle."
    return None


def clean_nodes(nodes: list[dict]) -> list[dict]:
    return [{k: n.get(k) for k in ("id", "type", "position", "data")} for n in nodes]


def clean_edges(edges: list[dict]) -> list[dict]:
    return [{k: e.get(k) for k in ("id", "source", "target")} for e in edges]


# ---------------------------------------------------------------- rules from the canvas
def constraints_from_canvas(nodes: list[dict], edges: list[dict], version: int) -> list[dict]:
    """- every database may only be reached from the services wired to it
       - if a gateway exists, nothing may bypass it.   Ids are stable, so a re-save changes only what changed."""
    out: list[dict] = []
    by_id = {n["id"]: n for n in nodes}
    kind = lambda n: (n.get("data") or {}).get("kind")  # noqa: E731
    label = lambda n: (n.get("data") or {}).get("label", "")  # noqa: E731
    src = {"type": "canvas", "label": f"Structural canvas v{version}", "detail": "Generated from the architecture canvas"}

    for db in (n for n in nodes if kind(n) == "database"):
        allowed_ids = {e["source"] for e in edges if e.get("target") == db["id"]}
        allowed = [label(by_id[i]) for i in allowed_ids if i in by_id and label(by_id[i])]
        blocked = [n for n in nodes if n["id"] != db["id"] and kind(n) != "database" and n["id"] not in allowed_ids]
        if not blocked:
            continue
        out.append({
            "origin_key": f"cv-db-{db['id']}",
            "ref": "CV-" + re.sub(r"\s+", "", label(db))[:6].upper(),
            "kind": "constraint",
            "title": f"Only {', '.join(allowed) or 'declared services'} may access {label(db)}",
            "body": f"{', '.join(label(b) for b in blocked)} must not connect to {label(db)} directly. "
                    "Route data access through the permitted service.",
            "severity": "high", "source": src,
        })
    gw = next((n for n in nodes if kind(n) == "gateway"), None)
    if gw:
        out.append({
            "origin_key": f"cv-gw-{gw['id']}", "ref": "CV-GATEWAY", "kind": "constraint",
            "title": f"Public traffic must enter through {label(gw)}",
            "body": f"No service may expose an endpoint that bypasses {label(gw)}.",
            "severity": "medium", "source": src,
        })
    return out


def sync_structural_rules(c: Connection, project_id, generated: list[dict]) -> tuple[int, int]:
    """Writes the generated rules. Returns (added, superseded) - same meaning as the mock's merge."""
    gen_keys = {g["origin_key"] for g in generated}
    existing = {
        r["origin_key"]: r
        for r in c.execute(
            """select id, origin_key, status from knowledge_node
               where project_id=%s and source_type='canvas' and source_label like 'Structural canvas%%' and origin_key is not null""",
            (project_id,),
        ).fetchall()
    }
    superseded = 0
    for key, row in existing.items():
        if row["status"] == "active" and key not in gen_keys:
            c.execute("update knowledge_node set status='superseded', superseded_at=now() where id=%s", (row["id"],))
            superseded += 1

    added = 0
    embs = embed_many([f"{g['title']}. {g['body']}" for g in generated])
    for g, e in zip(generated, embs):
        prev = existing.get(g["origin_key"])
        if prev is None:
            K.insert_node(c, project_id, kind=g["kind"], title=g["title"], body=g["body"], severity=g["severity"],
                          source_type="canvas", source_label=g["source"]["label"], source_detail=g["source"]["detail"],
                          ref=g["ref"], origin_key=g["origin_key"], embedding=e)
            added += 1
        else:
            c.execute(
                """update knowledge_node set title=%s, body=%s, severity=%s, status='active', superseded_at=null, source_label=%s,
                          embedding=%s::vector, embedding_model=%s where id=%s""",
                (g["title"], g["body"], g["severity"], g["source"]["label"], K.vec(e), MODEL_NAME, prev["id"]),
            )
    return added, superseded
