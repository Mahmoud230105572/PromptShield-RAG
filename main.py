import json
from datetime import datetime
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from pydantic import BaseModel

from direct_agent.direct import analyze_prompt
from integrity_agent.integrity import ingest_document_provenance, list_provenance_records
from integration.engine import evaluate_security

app = FastAPI(
    title="PromptShield-RAG API",
    description="Prompt Injection & Knowledge Base Provenance Security API",
    version="0.2.0",
)


class PromptRequest(BaseModel):
    prompt: str


@app.get("/")
def home():
    return {"message": "RAGGuard API is running"}


@app.post("/analyze")
def analyze(request: PromptRequest):
    finding = analyze_prompt(request.prompt)
    return evaluate_security(finding)


@app.post("/knowledge-base/ingest")
async def knowledge_base_ingest(
    file: UploadFile = File(...),
    user_id: str = Form(...),
    username: str = Form(...),
    role: str = Form(...),
    department: str = Form(...),
    source_type: str = Form(...),
    source_reference: str = Form(...),
    document_version: str = Form("1.0"),
    approval_status: str = Form("APPROVED"),
    uploaded_at: Optional[str] = Form(None),
    extra_metadata_json: str = Form("{}"),
):
    file_bytes = await file.read()
    if not file_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    try:
        parsed_meta = json.loads(extra_metadata_json) if extra_metadata_json.strip() else {}
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid metadata JSON: {exc}") from exc

    parsed_time = datetime.fromisoformat(uploaded_at) if uploaded_at else None

    finding = ingest_document_provenance(
        file_name=file.filename or "uploaded_document",
        file_bytes=file_bytes,
        uploader={
            "user_id": user_id,
            "username": username,
            "role": role,
            "department": department,
        },
        source_type=source_type,
        source_reference=source_reference,
        document_version=document_version,
        approval_status=approval_status,
        uploaded_at=parsed_time,
        extra_metadata=parsed_meta,
    )
    return evaluate_security(finding)


@app.get("/knowledge-base/documents")
def knowledge_base_documents(limit: int = 50):
    return {"documents": list_provenance_records(limit=limit)}