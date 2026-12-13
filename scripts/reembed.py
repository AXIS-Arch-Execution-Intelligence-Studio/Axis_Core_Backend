"""Embed every knowledge node that has no vector with the current model (app/embeddings.py MODEL_NAME).

Run after migration 0007 (it clears the vectors of the old model) or after changing the model:
    .venv/bin/python scripts/reembed.py
Uses DATABASE_URL from .env. Text embedded: "title. body", the same as when a rule is created.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.db import conn, init_pool  # noqa: E402
from app.embeddings import MODEL_NAME, embed_many  # noqa: E402
from app.services.knowledge import vec  # noqa: E402


def main() -> int:
    init_pool()
    done = 0
    while True:
        with conn() as c:
            rows = c.execute("select id, title, body from knowledge_node where embedding is null order by created_at limit 64").fetchall()
            if not rows:
                break
            for r, e in zip(rows, embed_many([f"{r['title']}. {r['body']}" for r in rows])):
                c.execute("update knowledge_node set embedding=%s::vector, embedding_model=%s where id=%s", (vec(e), MODEL_NAME, r["id"]))
        done += len(rows)
    print(f"embedded {done} rules with {MODEL_NAME}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
