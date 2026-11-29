import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from integrity_agent.db import ProvenanceIntegrityRecord, SessionLocal, init_db

STORAGE_DIR = Path("storage/kb_docs")


def compute_sha256(file_bytes: bytes) -> str:
    return hashlib.sha256(file_bytes).hexdigest()


def _is_source_trusted(source_type: str, source_reference: str) -> bool:
    trusted_types = {"Local File", "SharePoint", "Official Website"}
    if source_type in trusted_types:
        return True
    if source_type == "External URL" and source_reference.startswith("https://"):
        return True
    return False


def ingest_document_provenance(
    file_name: str,
    file_bytes: bytes,
    uploader: Dict[str, str],
    source_type: str,
    source_reference: str,
    document_version: str,
    approval_status: str,
    uploaded_at: Optional[datetime] = None,
    extra_metadata: Optional[Dict[str, Any]] = None,
    request_id: Optional[str] = None,
) -> Dict[str, Any]:
    init_db()

    req_id = request_id or f"REQ-{uuid.uuid4().hex[:8].upper()}"
    doc_id = f"DOC-{uuid.uuid4().hex[:8].upper()}"
    timestamp = uploaded_at or datetime.now(timezone.utc)
    metadata_payload = extra_metadata or {}

    sha256_digest = compute_sha256(file_bytes)
    file_ext = Path(file_name).suffix.lower() or "unknown"

    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    safe_name = f"{doc_id}_{Path(file_name).name}"
    saved_path = STORAGE_DIR / safe_name
    saved_path.write_bytes(file_bytes)

    authorized = uploader.get("role", "").lower() in {
        "admin",
        "security engineer",
        "editor",
        "employee",
        "uploader",
    }
    source_trusted = _is_source_trusted(source_type, source_reference)

    findings: List[str] = []
    if not authorized:
        findings.append("Uploader role is not authorized for knowledge base ingestion.")
    if not source_trusted:
        findings.append(f"Source '{source_type}' ({source_reference}) is not marked as trusted.")
    if approval_status != "APPROVED":
        findings.append(f"Document ingestion status is '{approval_status}'.")

    risk_level = "LOW"
    if not authorized or approval_status == "REJECTED":
        risk_level = "HIGH"
    elif not source_trusted or approval_status != "APPROVED":
        risk_level = "MEDIUM"

    record = ProvenanceIntegrityRecord(
        document_id=doc_id,
        file_name=file_name,
        file_type=file_ext,
        file_size_bytes=len(file_bytes),
        storage_path=str(saved_path),
        uploader_user_id=uploader["user_id"],
        uploader_username=uploader["username"],
        uploader_role=uploader["role"],
        uploader_department=uploader["department"],
        source_type=source_type,
        source_reference=source_reference.strip() or f"local://{file_name}",
        document_version=document_version.strip() or "1.0",
        approval_status=approval_status,
        uploaded_at=timestamp,
        extra_metadata=metadata_payload,
        hash_algorithm="SHA-256",
        sha256_hash=sha256_digest,
        integrity_status="VERIFIED",
    )

    with SessionLocal() as session:
        session.add(record)
        session.commit()
        session.refresh(record)

    return {
        "agent": "Provenance & Integrity Agent",
        "action": "INGEST_BASELINE",
        "document_id": record.document_id,
        "file_name": record.file_name,
        "uploader": {
            "user_id": record.uploader_user_id,
            "username": record.uploader_username,
            "role": record.uploader_role,
            "department": record.uploader_department,
            "authorized": authorized,
        },
        "source": {
            "type": record.source_type,
            "reference": record.source_reference,
            "trusted": source_trusted,
        },
        "metadata": {
            "file_type": record.file_type,
            "file_size_bytes": record.file_size_bytes,
            "document_version": record.document_version,
            "uploaded_at": record.uploaded_at.isoformat(),
            "extra_metadata": record.extra_metadata,
        },
        "integrity": {
            "algorithm": record.hash_algorithm,
            "original_hash": record.sha256_hash,
            "current_hash": record.sha256_hash,
            "status": record.integrity_status,
        },
        "approval_status": record.approval_status,
        "risk_level": risk_level,
        "findings": findings,
        "request_id": req_id,
    }


def list_provenance_records(limit: int = 50) -> List[Dict[str, Any]]:
    init_db()
    with SessionLocal() as session:
        stmt = (
            select(ProvenanceIntegrityRecord)
            .order_by(ProvenanceIntegrityRecord.uploaded_at.desc())
            .limit(limit)
        )
        rows = session.scalars(stmt).all()

    return [
        {
            "document_id": r.document_id,
            "file_name": r.file_name,
            "file_type": r.file_type,
            "document_version": r.document_version,
            "approval_status": r.approval_status,
            "uploader": f"{r.uploader_username} ({r.uploader_user_id})",
            "role": r.uploader_role,
            "department": r.uploader_department,
            "source_type": r.source_type,
            "source_reference": r.source_reference,
            "uploaded_at": r.uploaded_at.isoformat(),
            "sha256_hash": r.sha256_hash,
            "integrity_status": r.integrity_status,
            "extra_metadata": r.extra_metadata,
        }
        for r in rows
    ]