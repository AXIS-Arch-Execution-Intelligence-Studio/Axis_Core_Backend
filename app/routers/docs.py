"""Documents. Core only forwards an upload to the RAG back-end (`POST /v1/projects/{id}/documents`); the RAG service
stores the file, parses it, extracts rules and embeds them. Core and RAG share one database, so the list reads the
`source` row the RAG service created (source_type 'document', no integration) instead of calling RAG again.

Status shown to the UI: queued / parsing / extracting -> 'Processing', done -> 'Indexed', failed -> 'Failed'.
If the RAG service is down or not configured the upload answers 503 (an upload is not an agent request, so nothing
is silently lost); agent checks are not affected."""
import requests
from fastapi import APIRouter, Depends, File, Response, UploadFile

from ..config import get_settings
from ..db import conn
from ..errors import err
from ..security import current_user, require_project
from ..services import knowledge as K

router = APIRouter(tags=["documents"])

UI_STATUS = {"queued": "Processing", "parsing": "Processing", "extracting": "Processing", "done": "Indexed", "failed": "Failed"}

# One row per uploaded document. A document made before the RAG hand-over has no file columns, so size comes from the old
# `document` row (matched by external_id) and the upload time falls back to created_at.
LIST_SQL = """
select s.id, s.name, s.status, s.error,
       coalesce(s.size_bytes, d.size_bytes, 0) as size_bytes,
       coalesce(s.uploaded_at, s.created_at) as uploaded_at,
       (select count(distinct l.node_id) from evidence_link l join evidence e on e.id = l.evidence_id
         where e.source_id = s.id) as extracted
from source s left join document d on d.id::text = s.external_id and d.project_id = s.project_id
where s.project_id = %s and s.source_type = 'document' and s.integration_id is null
"""


def size_label(n: int) -> str:
    return f"{n / 1024 / 1024:.1f} MB" if n > 1024 * 1024 else f"{max(1, round(n / 1024))} KB"


def _doc(r: dict) -> dict:
    return {"id": str(r["id"]), "name": r["name"], "sizeLabel": size_label(r["size_bytes"]), "uploadedAt": K.iso(r["uploaded_at"]),
            "status": UI_STATUS.get(r["status"], "Processing"), "extracted": r["extracted"]}


@router.get("/projects/{pid}/docs")
def list_docs(project: dict = Depends(require_project)):
    with conn() as c:
        return [_doc(r) for r in c.execute(LIST_SQL + " order by uploaded_at desc", (project["id"],)).fetchall()]


@router.post("/projects/{pid}/docs", status_code=201)
def upload_doc(file: UploadFile = File(...), project: dict = Depends(require_project), user: dict = Depends(current_user)):
    s = get_settings()
    name = (file.filename or "document").strip()
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ("pdf", "docx", "md"):
        raise err(415, "Only PDF, DOCX and MD files are supported.")
    data = file.file.read(s.max_upload_bytes + 1)
    if len(data) > s.max_upload_bytes:
        raise err(413, "The document exceeds the maximum allowed size.")
    if not s.rag_service_token:
        raise err(503, "Document processing is not configured (RAG_SERVICE_TOKEN is not set).")
    try:
        r = requests.post(f"{s.rag_url}/v1/projects/{project['id']}/documents", files={"file": (name, data)},
                          data={"uploaded_by": str(user["id"])}, headers={"Authorization": f"Bearer {s.rag_service_token}"},
                          timeout=s.rag_timeout_s)
    except requests.RequestException:
        raise err(503, "The document service is not reachable. Try again in a moment.")
    if r.status_code not in (200, 202):
        raise err(r.status_code if r.status_code in (409, 413, 415, 422) else 503, _rag_message(r))
    with conn() as c:
        row = c.execute(LIST_SQL + " and s.id = %s", (project["id"], r.json()["id"])).fetchone()
        K.touch_project(c, project["id"])
    if row is None:                                    # RAG answered but wrote to another database: a set-up mistake
        raise err(503, "The document service did not store the document in this project's database.")
    return _doc(row)


def _rag_message(r: requests.Response) -> str:
    """The RAG service answers {"error": {"message": ...}}; its message can be shown to the user as is."""
    try:
        return str(r.json()["error"]["message"])[:300]
    except (ValueError, KeyError, TypeError):
        return "The document service could not process this file."


@router.delete("/projects/{pid}/docs/{doc_id}", status_code=204)
def delete_doc(doc_id: str, project: dict = Depends(require_project)):
    """Removes the document, the rules that came only from it, and its evidence. The stored file stays in the RAG bucket
    (the RAG service has no delete route yet)."""
    with conn() as c:
        s = c.execute("select id from source where project_id=%s and source_type='document' and integration_id is null and (id::text=%s or external_id=%s)",
                      (project["id"], doc_id, doc_id)).fetchone()
        if s:
            c.execute("""delete from knowledge_node n where n.project_id=%s
                           and exists (select 1 from evidence_link l join evidence e on e.id=l.evidence_id where l.node_id=n.id and e.source_id=%s)
                           and not exists (select 1 from evidence_link l join evidence e on e.id=l.evidence_id where l.node_id=n.id and e.source_id<>%s)""",
                      (project["id"], s["id"], s["id"]))
            c.execute("delete from source where id=%s", (s["id"],))          # its evidence goes with it (on delete cascade)
            c.execute("delete from document where project_id=%s and id::text=%s", (project["id"], doc_id))
    return Response(status_code=204)
