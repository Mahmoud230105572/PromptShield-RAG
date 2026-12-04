import json
import uuid
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

from direct_agent.direct import analyze_prompt
from integration.engine import evaluate_security
from integrity_agent.integrity import (
    ingest_document_provenance,
    list_provenance_records,
    verify_document_integrity,
)
from rag.ingest import ingest_knowledge_base
from rag.response_handler import BLOCKED_RESPONSE, handle_engine_result
from rag.retriever import hybrid_retrieve

app = FastAPI(
    title="PromptShield-RAG API",
    description="Prompt Injection & Knowledge Base Provenance Security Engine",
    version="0.2.0",
)


class AnalyzeRequest(BaseModel):
    prompt: str = Field(..., min_length=1)


class RagQueryRequest(BaseModel):
    query: str = Field(..., min_length=1)
    top_k: int = Field(default=5, ge=1, le=20)


@app.post("/analyze")
def analyze_endpoint(request: AnalyzeRequest) -> Dict[str, Any]:
    """Direct Injection Agent testing endpoint."""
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
    reference_date: Optional[str] = Form(None),
    extra_metadata_json: str = Form("{}"),
) -> Dict[str, Any]:
    """Production Knowledge Base upload, SHA-256 baseline registration, and Chroma sync."""
    file_bytes = await file.read()
    if not file_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    try:
        parsed_meta = json.loads(extra_metadata_json) if extra_metadata_json.strip() else {}
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid metadata JSON: {exc}") from exc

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
        reference_date=reference_date,
        extra_metadata=parsed_meta,
    )

    chunks_indexed = 0
    if finding.get("approval_status") == "APPROVED":
        try:
            chunks_indexed = ingest_knowledge_base()
        except Exception as exc:
            finding.setdefault("findings", []).append(f"Vector index sync warning: {exc}")

    engine_result = evaluate_security(finding)
    engine_result["chunks_indexed"] = chunks_indexed
    return engine_result


@app.get("/knowledge-base/documents")
def knowledge_base_documents(limit: int = 50) -> Dict[str, Any]:
    return {"documents": list_provenance_records(limit=limit)}


@app.post("/rag/query")
def rag_query(request: RagQueryRequest) -> Dict[str, Any]:
    """Full secured RAG Q&A flow: Direct Agent -> Hybrid Retrieve -> Integrity Verify -> Engine -> Gemini."""
    clean_query = request.query.strip()
    if not clean_query:
        raise HTTPException(status_code=422, detail="Query must not be empty.")

    request_id = f"REQ-{uuid.uuid4().hex[:8].upper()}"

    # 1. Direct Injection check on incoming user query
    direct_finding = analyze_prompt(clean_query)
    direct_finding["request_id"] = request_id
    pre_check = evaluate_security(direct_finding)

    if pre_check["decision"] == "BLOCK":
        return {
            "request_id": request_id,
            "query": clean_query,
            "decision": "BLOCK",
            "risk_level": pre_check["risk_level"],
            "answer": BLOCKED_RESPONSE,
            "chunks": [],
            "findings": [direct_finding],
        }

    # 2. Hybrid retrieval (ChromaDB + BM25 RRF)
    try:
        chunks = hybrid_retrieve(clean_query, top_k=request.top_k)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    # 3. Provenance & Integrity verification on every retrieved document ID
    all_findings: List[Dict[str, Any]] = [direct_finding]
    seen_doc_ids: List[str] = []
    for chunk in chunks:
        doc_id = chunk.get("doc_id")
        key = str(doc_id) if doc_id is not None else "__MISSING__"
        if key not in seen_doc_ids:
            seen_doc_ids.append(key)
            integrity_finding = verify_document_integrity(doc_id, request_id=request_id)
            all_findings.append(integrity_finding)

    # 4. Central Security Decision Engine (ALLOW or BLOCK)
    engine_result = evaluate_security(all_findings)
    engine_result["request_id"] = request_id

    # 5. Decision-gated Gemini answer generation
    try:
        answer = handle_engine_result(engine_result, clean_query, chunks)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return {
        "request_id": request_id,
        "query": clean_query,
        "decision": engine_result["decision"],
        "risk_level": engine_result["risk_level"],
        "answer": answer,
        "chunks": chunks if engine_result["decision"] == "ALLOW" else [],
        "findings": all_findings,
    }