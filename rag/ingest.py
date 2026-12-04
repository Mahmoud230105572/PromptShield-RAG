import os
from pathlib import Path
from typing import List

from dotenv import load_dotenv
from langchain_chroma import Chroma
from langchain_community.document_loaders import CSVLoader, PyPDFLoader, TextLoader
from langchain_core.documents import Document
from langchain_google_genai import GoogleGenerativeAIEmbeddings
from langchain_text_splitters import RecursiveCharacterTextSplitter

from integrity_agent.integrity import lookup_registered_doc_id
PROJECT_ROOT = Path(__file__).resolve().parents[1]
KB_DIRECTORY = PROJECT_ROOT / "storage" / "kb_docs"
CHROMA_DIRECTORY = Path(__file__).resolve().parent / "chroma_db"
COLLECTION_NAME = "promptshield_kb"

load_dotenv(PROJECT_ROOT / ".env")


def _get_embeddings() -> GoogleGenerativeAIEmbeddings:
    api_key = os.getenv("GOOGLE_API_KEY")
    if not api_key:
        raise RuntimeError("GOOGLE_API_KEY must be set in the environment or .env file.")
    return GoogleGenerativeAIEmbeddings(
        model="models/gemini-embedding-001",
        google_api_key=api_key,
    )


def _load_file(path: Path) -> List[Document]:
    extension = path.suffix.lower()
    if extension == ".pdf":
        return PyPDFLoader(str(path)).load()
    if extension == ".csv":
        return CSVLoader(str(path), encoding="utf-8-sig").load()
    if extension == ".txt":
        return TextLoader(str(path), encoding="utf-8", autodetect_encoding=True).load()
    return []


def load_and_split_documents() -> List[Document]:
    """Recursively load supported files and attach PostgreSQL-backed doc_id metadata."""
    if not KB_DIRECTORY.is_dir():
        raise FileNotFoundError(f"Knowledge base directory not found: {KB_DIRECTORY}")

    splitter = RecursiveCharacterTextSplitter(chunk_size=1000, chunk_overlap=150)
    chunks: List[Document] = []
    supported_files = sorted(
        path
        for path in KB_DIRECTORY.rglob("*")
        if path.is_file() and path.suffix.lower() in {".pdf", ".csv", ".txt"}
    )

    for path in supported_files:
        relative_path = path.relative_to(KB_DIRECTORY).as_posix()
        registered_doc_id = lookup_registered_doc_id(path, relative_path)
        doc_id = registered_doc_id if registered_doc_id else f"UNREGISTERED::{relative_path}"
        source_documents = _load_file(path)
        split_documents = splitter.split_documents(source_documents)

        for index, chunk in enumerate(split_documents):
            chunk.metadata.update(
                {
                    "chunk_id": f"{doc_id}::chunk-{index:06d}",
                    "doc_id": doc_id,
                    "file_name": path.name,
                    "file_path": relative_path,
                    "registered": bool(registered_doc_id),
                }
            )
            chunks.append(chunk)

    return chunks


def ingest_knowledge_base() -> int:
    """Replace collection contents with freshly baselined KB chunks."""
    chunks = load_and_split_documents()
    vector_store = Chroma(
        collection_name=COLLECTION_NAME,
        persist_directory=str(CHROMA_DIRECTORY),
        embedding_function=_get_embeddings(),
    )
    vector_store.reset_collection()
    if not chunks:
        return 0

    vector_store.add_documents(
        chunks,
        ids=[chunk.metadata["chunk_id"] for chunk in chunks],
    )
    return len(chunks)


if __name__ == "__main__":
    print(f"Ingested {ingest_knowledge_base()} chunks.")