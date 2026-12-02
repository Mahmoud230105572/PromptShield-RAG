"""Hybrid vector and BM25 retrieval without calling a generation model."""

import os
import re
from pathlib import Path
from typing import Dict, List

from dotenv import load_dotenv
from langchain_chroma import Chroma
from langchain_google_genai import GoogleGenerativeAIEmbeddings
from rank_bm25 import BM25Okapi


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CHROMA_DIRECTORY = Path(__file__).resolve().parent / "chroma_db"
COLLECTION_NAME = "promptshield_kb"
RRF_CONSTANT = 60


def _get_embeddings() -> GoogleGenerativeAIEmbeddings:
    load_dotenv(PROJECT_ROOT / ".env")
    api_key = os.getenv("GOOGLE_API_KEY")
    if not api_key:
        raise RuntimeError("GOOGLE_API_KEY must be set in the environment or .env file.")
    return GoogleGenerativeAIEmbeddings(
        model="models/gemini-embedding-001",
        google_api_key=api_key,
    )


def _tokenize(text: str) -> List[str]:
    return re.findall(r"\w+", text.lower())


def _document_key(document: Dict[str, object], index: int) -> str:
    metadata = document["metadata"]
    if isinstance(metadata, dict) and metadata.get("chunk_id"):
        return str(metadata["chunk_id"])
    return f"document-{index}"


def hybrid_retrieve(query: str, top_k: int = 5) -> List[Dict[str, object]]:
    """Return chunk text and required source metadata ranked by reciprocal rank fusion."""
    if not query.strip():
        raise ValueError("query must not be empty.")
    if top_k < 1:
        raise ValueError("top_k must be at least 1.")

    vector_store = Chroma(
        collection_name=COLLECTION_NAME,
        persist_directory=str(CHROMA_DIRECTORY),
        embedding_function=_get_embeddings(),
    )
    stored = vector_store.get(include=["documents", "metadatas"])
    texts = stored.get("documents") or []
    metadatas = stored.get("metadatas") or []
    if not texts:
        return []

    corpus = [
        {
            "content": text,
            "metadata": metadatas[index] if index < len(metadatas) else {},
        }
        for index, text in enumerate(texts)
        if text
    ]
    if not corpus:
        return []

    ranked_scores: Dict[str, float] = {}
    ranked_documents: Dict[str, Dict[str, object]] = {}

    vector_results = vector_store.similarity_search(query, k=min(top_k, len(corpus)))
    for rank, document in enumerate(vector_results, start=1):
        item = {"content": document.page_content, "metadata": document.metadata}
        key = _document_key(item, rank - 1)
        ranked_documents[key] = item
        ranked_scores[key] = ranked_scores.get(key, 0.0) + 1.0 / (RRF_CONSTANT + rank)

    tokenized_corpus = [_tokenize(str(document["content"])) for document in corpus]
    query_tokens = set(_tokenize(query))
    matching_indices = [
        index
        for index, tokens in enumerate(tokenized_corpus)
        if query_tokens.intersection(tokens)
    ]
    if matching_indices:
        bm25 = BM25Okapi(tokenized_corpus)
        bm25_scores = bm25.get_scores(list(query_tokens))
        bm25_order = sorted(
            matching_indices,
            key=lambda index: (-bm25_scores[index], index),
        )[:top_k]
        for rank, index in enumerate(bm25_order, start=1):
            item = corpus[index]
            key = _document_key(item, index)
            ranked_documents[key] = item
            ranked_scores[key] = ranked_scores.get(key, 0.0) + 1.0 / (
                RRF_CONSTANT + rank
            )

    ranked = sorted(
        ranked_documents.items(),
        key=lambda item: (-ranked_scores[item[0]], item[0]),
    )
    results: List[Dict[str, object]] = []
    for _, document in ranked[:top_k]:
        metadata = document["metadata"]
        if not isinstance(metadata, dict):
            metadata = {}
        results.append(
            {
                "content": document["content"],
                "chunk_id": metadata.get("chunk_id"),
                "doc_id": metadata.get("doc_id"),
                "file_name": metadata.get("file_name"),
                "file_path": metadata.get("file_path"),
            }
        )
    return results
