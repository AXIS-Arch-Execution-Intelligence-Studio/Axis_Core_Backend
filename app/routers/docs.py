"""Document upload. The request returns at once with status 'Processing'; a background task does
extract text -> chunk -> embed -> extract rules -> de-duplicate. The UI polls GET /docs until 'Indexed' / 'Failed'.

Each upload is also a `source` row with source_type 'document' and no integration (external_id = the document id).
Its status moves queued -> processing -> done | failed. Each section of the text is an `evidence` row of type
'document_section' (heading in metadata). The `document` row keeps what the upload screen shows."""
from fastapi import APIRouter, BackgroundTasks, Depends, File, Response, UploadFile

from ..config import get_settings
from ..db import Jsonb, conn
from ..errors import err
from ..security import current_user, require_project
from ..services import knowledge as K
from ..services import pipeline
from ..services.chunking import chunk_text, extract_text
from ..services.extraction import extract_rules
from ..llm import LLMError

router = APIRouter(tags=["documents"])


def size_label(n: int) -> str:
    return f"{n / 1024 / 1024:.1f} MB" if n > 1024 * 1024 else f"{max(1, round(n / 1024))} KB"


def _doc(r: dict) -> dict:
    return {"id": str(r["id"]), "name": r["name"], "sizeLabel": size_label(r["size_bytes"]), "uploadedAt": K.iso(r["uploaded_at"]),
            "status": r["status"], "extracted": r["extracted"]}


@router.get("/projects/{pid}/docs")
def list_docs(project: dict = Depends(require_project)):
    with conn() as c:
        return [_doc(r) for r in c.execute("select * from document where project_id=%s order by uploaded_at desc", (project["id"],)).fetchall()]


@router.post("/projects/{pid}/docs", status_code=201)
def upload_doc(background: BackgroundTasks, file: UploadFile = File(...), project: dict = Depends(require_project), user: dict = Depends(current_user)):
    name = (file.filename or "document").strip()
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ("pdf", "docx", "md"):
        raise err(415, "Only PDF, DOCX and MD files are supported.")
    limit = get_settings().max_upload_bytes
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise err(413, "The document exceeds the maximum allowed size.")
    with conn() as c:
        row = c.execute("insert into document (project_id, name, size_bytes, uploaded_by) values (%s,%s,%s,%s) returning *",
                        (project["id"], name[:500], len(data), user["id"])).fetchone()
        c.execute("insert into source (project_id, integration_id, source_type, external_id, name, status) values (%s,null,'document',%s,%s,'queued')",
                  (project["id"], str(row["id"]), name[:255]))
        K.touch_project(c, project["id"])
    background.add_task(process_document, row["id"], project["id"], name, data)
    return _doc(row)


def process_document(doc_id, project_id, name: str, data: bytes) -> None:
    """Runs after the response was sent. Any failure -> status 'Failed' (never leaves 'Processing' forever)."""
    try:
        with conn() as c:
            src_id = _set_source_status(c, project_id, doc_id, "parsing")
        chunks = chunk_text(extract_text(name, data))
        if not chunks:
            raise ValueError("No readable text found in this document.")
        ev_ids = []
        with conn() as c:                                           # evidence is stored as text only; only rules are embedded
            for i, ch in enumerate(chunks):
                ev = c.execute(
                    """insert into evidence (project_id, source_id, evidence_type, external_id, content, item_status, metadata)
                       values (%s,%s,'document_section',%s,%s,'extracted',%s) returning id""",
                    (project_id, src_id, f"{doc_id}:{i}", ch["text"], Jsonb({"section": ch["section"]})),
                ).fetchone()
                ev_ids.append(ev["id"])
        created = 0
        for start in range(0, len(chunks), 5):                      # 5 chunks per LLM call keeps the bill small
            batch = chunks[start:start + 5]
            cands = extract_rules([b["text"] for b in batch])
            with conn() as c:
                for cand in cands:
                    ch = batch[cand.source_index]
                    src = {"type": "document", "label": name, "detail": f"§ {ch['section']}" if ch["section"] else f"part {start + cand.source_index + 1}"}
                    outcome, node = pipeline.consolidate(c, project_id, cand, source=src, evidence_id=ev_ids[start + cand.source_index])
                    if outcome != "duplicate":
                        created += 1
        with conn() as c:
            c.execute("update document set status='Indexed', extracted=%s where id=%s", (created, doc_id))
            _set_source_status(c, project_id, doc_id, "done")
    except Exception as e:  # noqa: BLE001 - a background task must never die silently
        msg = str(e)[:300] if isinstance(e, (ValueError, LLMError)) else "Processing failed."
        with conn() as c:
            c.execute("update document set status='Failed', error=%s where id=%s", (msg, doc_id))
            _set_source_status(c, project_id, doc_id, "failed", msg)


def _set_source_status(c, project_id, doc_id, status: str, error: str | None = None):
    """Moves the document's `source` row to `status` and returns its id (None if the row is gone)."""
    row = c.execute(
        """update source set status=%s, error=%s, last_synced_at=now()
           where project_id=%s and source_type='document' and integration_id is null and external_id=%s returning id""",
        (status, error, project_id, str(doc_id))).fetchone()
    return row["id"] if row else None


@router.delete("/projects/{pid}/docs/{doc_id}", status_code=204)
def delete_doc(doc_id: str, project: dict = Depends(require_project)):
    with conn() as c:
        d = c.execute("select name from document where id=%s and project_id=%s", (doc_id, project["id"])).fetchone()
        if d:
            c.execute("delete from knowledge_node where project_id=%s and source_type='document' and source_label=%s", (project["id"], d["name"]))
            c.execute("delete from source where project_id=%s and source_type='document' and integration_id is null and external_id=%s",
                      (project["id"], str(doc_id)))
            c.execute("delete from document where id=%s", (doc_id,))   # its evidence goes with the source (on delete cascade)
    return Response(status_code=204)
