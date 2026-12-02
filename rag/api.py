"""FastAPI retrieval handoff for the indirect-agent/orchestrator workflow."""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from rag.retriever import hybrid_retrieve


app = FastAPI(
    title="PromptShield-RAG Retrieval API",
    description="Hybrid knowledge-base retrieval for security inspection.",
    version="0.1.0",
)


class RetrieveRequest(BaseModel):
    query: str = Field(..., min_length=1)
    top_k: int = Field(default=5, ge=1, le=50)


@app.post("/retrieve")
def retrieve(request: RetrieveRequest):
    if not request.query.strip():
        raise HTTPException(status_code=422, detail="query must not be empty.")
    try:
        chunks = hybrid_retrieve(request.query, request.top_k)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {"query": request.query, "chunks": chunks}
