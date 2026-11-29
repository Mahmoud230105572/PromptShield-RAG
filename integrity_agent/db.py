import os
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy import DateTime, String, Text, create_engine
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://postgres:postgres@localhost:5432/promptshield_rag",
)

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    pass


class ProvenanceIntegrityRecord(Base):
    __tablename__ = "provenance_integrity_records"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    document_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    file_type: Mapped[str] = mapped_column(String(100), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(nullable=False)
    storage_path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Authenticated uploader details (from active session, not raw form text)
    uploader_user_id: Mapped[str] = mapped_column(String(64), nullable=False)
    uploader_username: Mapped[str] = mapped_column(String(120), nullable=False)
    uploader_role: Mapped[str] = mapped_column(String(80), nullable=False)
    uploader_department: Mapped[str] = mapped_column(String(120), nullable=False)

    # Provenance & ingestion metadata
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    source_reference: Mapped[str] = mapped_column(Text, nullable=False)
    document_version: Mapped[str] = mapped_column(String(40), nullable=False, default="1.0")
    approval_status: Mapped[str] = mapped_column(String(32), nullable=False, default="APPROVED")
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    extra_metadata: Mapped[Dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    # Cryptographic integrity baseline
    hash_algorithm: Mapped[str] = mapped_column(String(32), default="SHA-256", nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    integrity_status: Mapped[str] = mapped_column(String(32), default="VERIFIED", nullable=False)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)