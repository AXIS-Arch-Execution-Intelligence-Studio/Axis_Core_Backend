"""Structural check for file changes (what a `PreToolUse` hook asks before an agent edits a file). No LLM, pure lookup.

The structural canvas is a set of components with arrows; an arrow A -> B means "A may depend on B". A component can say
which files belong to it with `data.codePaths` (a list such as ["app/db", "src/api/**"]; the canvas saves `data` as is).
For a change to FILE that imports X:
  1. FILE belongs to component A (longest matching code path), X resolves to component B;
  2. if A and B are different components and there is no arrow A -> B, the import is a violation.
Anything that cannot be resolved (no code paths set, unknown file, library import) is ignored: the check only speaks up
when it is sure, so an unconfigured project is never bothered.
"""
import posixpath
import re

from psycopg import Connection

IMPORT_RE = re.compile(                      # JS/TS forms first: "import x from 'p'" must not be read as the Python "import x"
    r"""^\s*(?:import\s+(?:[\w*{}\s,]+\s+from\s+)?['"]([^'"]+)['"]"""
    r"""|(?:const|let|var)\s+[^=\n]+=\s*require\(\s*['"]([^'"]+)['"]\s*\)"""
    r"""|from\s+([\w.]+)\s+import\b"""
    r"""|import\s+([\w.]+)(?=\s*(?:,|;|#|$)))""", re.M)


def imports_in(code: str) -> list[str]:
    """Import specifiers found in Python / JavaScript / TypeScript source text."""
    return list(dict.fromkeys(next(g for g in m.groups() if g) for m in IMPORT_RE.finditer(code or "")))[:200]


def _norm(p: str) -> str:
    return posixpath.normpath(p.replace("\\", "/").strip()).lstrip("./") if p.strip() else ""


def _prefix(pattern: str) -> str:
    return _norm(re.sub(r"(/\*\*?|/)$", "", pattern.strip()))


def components(c: Connection, project_id) -> tuple[dict[str, dict], set[tuple[str, str]]]:
    """-> ({node id: {label, prefixes}} for components that have code paths, {(from id, to id)} arrows) from the latest structural canvas."""
    row = c.execute("select snapshot from canvas_version where project_id=%s and kind='structural' order by version desc limit 1", (project_id,)).fetchone()
    snap = (row or {}).get("snapshot") or {}
    comps = {}
    for n in snap.get("nodes", []):
        d = n.get("data") or {}
        pre = [x for x in (_prefix(str(p)) for p in (d.get("codePaths") or []) if isinstance(p, str)) if x]
        if pre:
            comps[n["id"]] = {"label": str(d.get("label", n["id"])), "prefixes": pre}
    return comps, {(e.get("source"), e.get("target")) for e in snap.get("edges", [])}


def _owner(comps: dict, path: str) -> str | None:
    """Component whose longest code-path prefix covers `path` (a repo-relative file path)."""
    best, best_len = None, -1
    for cid, comp in comps.items():
        for pre in comp["prefixes"]:
            if (path == pre or path.startswith(pre + "/")) and len(pre) > best_len:
                best, best_len = cid, len(pre)
    return best


def _resolve(comps: dict, file_path: str, spec: str) -> str | None:
    """Which component does an import specifier point at? Relative imports are resolved against the importing file."""
    if spec.startswith("."):
        if "/" in spec or spec.startswith("./") or spec.startswith("../"):          # JS style: ./x, ../x
            cand = _norm(posixpath.join(posixpath.dirname(file_path), spec))
        else:                                                                           # Python style: .x, ..x
            dots = len(spec) - len(spec.lstrip("."))
            base = posixpath.dirname(file_path)
            for _ in range(dots - 1):
                base = posixpath.dirname(base)
            cand = _norm(posixpath.join(base, spec.lstrip(".").replace(".", "/")))
    else:
        cand = _norm(spec.replace(".", "/") if re.fullmatch(r"[\w.]+", spec) else spec)
    parts = cand.split("/")
    for i in range(len(parts)):                                                  # also try without leading segments: "@/lib/x", "src.lib.x"
        hit = _owner(comps, "/".join(parts[i:]))
        if hit:
            return hit
    return None


def evaluate(comps: dict, arrows: set, file_path: str, imports: list[str]) -> dict:
    """-> {configured, component, violations: [{import, from, to}], decision: allow|confirm, reason, question}"""
    path = _norm(file_path)
    out = {"configured": bool(comps), "component": None, "violations": [], "decision": "allow", "reason": "", "question": None}
    mine = _owner(comps, path) if comps else None
    if not mine:
        return out
    out["component"] = comps[mine]["label"]
    for spec in imports:
        other = _resolve(comps, path, spec)
        if other and other != mine and (mine, other) not in arrows:
            out["violations"].append({"import": spec, "from": comps[mine]["label"], "to": comps[other]["label"]})
    if out["violations"]:
        names = "; ".join(f"{x['from']} must not depend on {x['to']} (import {x['import']})" for x in out["violations"][:5])
        out["decision"] = "confirm"
        out["reason"] = f"The structural canvas has no arrow for this: {names}."
        out["question"] = f"This change to {path} breaks the architecture: {names}. Proceed anyway?"
    return out


def check_file_change(c: Connection, project_id, file_path: str, imports: list[str]) -> dict:
    comps, arrows = components(c, project_id)
    return evaluate(comps, arrows, file_path, imports)
