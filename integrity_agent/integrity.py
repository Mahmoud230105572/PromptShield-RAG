import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from integrity_agent.db import PROJECT_ROOT, ProvenanceIntegrityRecord, SessionLocal, init_db

STORAGE_DIR = PROJECT_ROOT / "storage" / "kb_docs"


def compute_sha256(file_bytes: bytes) -> str:
    return hashlib.sha256(file_bytes).hexdigest()


def _is_source_trusted(source_type: str, source_reference: str) -> bool:
    trusted_types = {"Local File", "SharePoint", "Official Website"}
    if source_type in trusted_types:
        return True
    if source_type == "External URL" and source_reference.startswith("https://"):
        return True
    return False


def _resolve_disk_path(stored_path: Optional[str]) -> Optional[Path]:
    if not stored_path:
        return None
    candidate = Path(stored_path)
    if candidate.is_absolute():
        return candidate
    return PROJECT_ROOT / candidate


def ingest_document_provenance(
    file_name: str,
    file_bytes: bytes,
    uploader: Dict[str, str],
    source_type: str,
    source_reference: str,
    document_version: str = "1.0",
    approval_status: str = "APPROVED",
    reference_date: Optional[str] = None,
    extra_metadata: Optional[Dict[str, Any]] = None,
    request_id: Optional[str] = None,
    target_path: Optional[Path] = None,
    relative_path: Optional[str] = None,
) -> Dict[str, Any]:
    init_db()

    req_id = request_id or f"REQ-{uuid.uuid4().hex[:8].upper()}"
    doc_id = f"DOC-{uuid.uuid4().hex[:8].upper()}"
    timestamp = datetime.now(timezone.utc)

    metadata_payload: Dict[str, Any] = dict(extra_metadata or {})
    if reference_date and reference_date.strip():
        metadata_payload["reference_date"] = reference_date.strip()
    if relative_path:
        metadata_payload.setdefault("relative_path", relative_path)

    sha256_digest = compute_sha256(file_bytes)
    file_ext = Path(file_name).suffix.lower() or "unknown"

    if target_path is not None:
        saved_path = target_path
        saved_path.parent.mkdir(parents=True, exist_ok=True)
        if not saved_path.exists():
            saved_path.write_bytes(file_bytes)
    else:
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

    rel_saved = (
        saved_path.relative_to(PROJECT_ROOT).as_posix()
        if saved_path.is_relative_to(PROJECT_ROOT)
        else str(saved_path)
    )

    record = ProvenanceIntegrityRecord(
        document_id=doc_id,
        file_name=Path(file_name).name,
        file_type=file_ext,
        file_size_bytes=len(file_bytes),
        storage_path=rel_saved,
        uploader_user_id=uploader["user_id"],
        uploader_username=uploader["username"],
        uploader_role=uploader["role"],
        uploader_department=uploader["department"],
        source_type=source_type,
        source_reference=source_reference.strip() or f"local://{Path(file_name).name}",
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
            "reference_date": record.extra_metadata.get("reference_date"),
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

# Replace ensure_file_baseline() in integrity_agent/integrity.py with:

def lookup_registered_doc_id(file_path: Path, relative_path: str) -> Optional[str]:
    """Read-only check: return canonical DOC-... ID only if registered via KB ingestion."""
    init_db()
    rel_posix = Path(relative_path).as_posix()
    expected_storage_path = f"storage/kb_docs/{rel_posix}"

    with SessionLocal() as session:
        stmt = select(ProvenanceIntegrityRecord).where(
            ProvenanceIntegrityRecord.storage_path == expected_storage_path
        )
        existing = session.scalars(stmt).first()
        return existing.document_id if existing else None


def verify_document_integrity(
    doc_id: Optional[str],
    request_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify current file bytes against the registered PostgreSQL SHA-256 baseline."""
    init_db()
    req_id = request_id or f"REQ-{uuid.uuid4().hex[:8].upper()}"

    if not doc_id or not str(doc_id).strip():
        return {
            "agent": "Provenance & Integrity Agent",
            "action": "VERIFY_INTEGRITY",
            "document_id": doc_id,
            "integrity": {
                "algorithm": "SHA-256",
                "original_hash": None,
                "current_hash": None,
                "status": "INVALID",
            },
            "risk_level": "HIGH",
            "findings": ["Missing or empty document_id for integrity verification."],
            "request_id": req_id,
        }

    clean_id = str(doc_id).strip()
    with SessionLocal() as session:
        record = session.scalar(
            select(ProvenanceIntegrityRecord).where(ProvenanceIntegrityRecord.document_id == clean_id)
        )
        if not record:
            return {
                "agent": "Provenance & Integrity Agent",
                "action": "VERIFY_INTEGRITY",
                "document_id": clean_id,
                "integrity": {
                    "algorithm": "SHA-256",
                    "original_hash": None,
                    "current_hash": None,
                    "status": "UNKNOWN",
                },
                "risk_level": "MEDIUM",
                "findings": [f"No provenance baseline found in PostgreSQL for document_id '{clean_id}'."],
                "request_id": req_id,
            }

        disk_path = _resolve_disk_path(record.storage_path)
        if not disk_path or not disk_path.is_file():
            record.integrity_status = "INVALID"
            session.commit()
            return {
                "agent": "Provenance & Integrity Agent",
                "action": "VERIFY_INTEGRITY",
                "document_id": record.document_id,
                "file_name": record.file_name,
                "integrity": {
                    "algorithm": record.hash_algorithm,
                    "original_hash": record.sha256_hash,
                    "current_hash": None,
                    "status": "INVALID",
                },
                "approval_status": record.approval_status,
                "risk_level": "HIGH",
                "findings": [f"Stored document file not found at '{record.storage_path}'."],
                "request_id": req_id,
            }

        current_hash = compute_sha256(disk_path.read_bytes())
        matches = current_hash == record.sha256_hash

        if matches:
            status = "VERIFIED"
            risk_level = "LOW" if record.approval_status == "APPROVED" else "MEDIUM"
            findings: List[str] = []
            if record.approval_status != "APPROVED":
                findings.append(f"Document status is '{record.approval_status}', not 'APPROVED'.")
        else:
            status = "TAMPERED"
            risk_level = "HIGH"
            findings = [
                f"SHA-256 mismatch detected for '{record.file_name}' ({record.document_id}): "
                f"file has changed since baseline registration."
            ]

        record.integrity_status = status
        session.commit()

        return {
            "agent": "Provenance & Integrity Agent",
            "action": "VERIFY_INTEGRITY",
            "document_id": record.document_id,
            "file_name": record.file_name,
            "uploader": {
                "user_id": record.uploader_user_id,
                "username": record.uploader_username,
                "role": record.uploader_role,
                "department": record.uploader_department,
            },
            "source": {
                "type": record.source_type,
                "reference": record.source_reference,
            },
            "integrity": {
                "algorithm": record.hash_algorithm,
                "original_hash": record.sha256_hash,
                "current_hash": current_hash,
                "status": status,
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
            "reference_date": r.extra_metadata.get("reference_date"),
            "sha256_hash": r.sha256_hash,
            "integrity_status": r.integrity_status,
            "extra_metadata": r.extra_metadata,
        }
        for r in rows
    ]