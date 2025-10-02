import uuid
from datetime import datetime
from sqlalchemy import Column, String, DateTime, Text, ForeignKey
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from sqlalchemy.types import TypeDecorator, CHAR
from sqlalchemy.ext.declarative import declarative_base

Base = declarative_base()


class GUID(TypeDecorator):
    """Platform-independent GUID type.
    Uses PostgreSQL's UUID type, otherwise uses CHAR(36).
    """
    impl = CHAR
    cache_ok = True

    def load_dialect_impl(self, dialect):
        if dialect.name == 'postgresql':
            return dialect.type_descriptor(UUID())
        else:
            return dialect.type_descriptor(CHAR(36))

    def process_bind_param(self, value, dialect):
        if value is None:
            return value
        elif dialect.name == 'postgresql':
            return str(value)
        else:
            if not isinstance(value, uuid.UUID):
                return str(uuid.UUID(value))
            else:
                return str(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return value
        else:
            if not isinstance(value, uuid.UUID):
                return uuid.UUID(value)
            return value


class PDFDocument(Base):
    __tablename__ = "pdf_documents"
    
    id = Column(GUID(), primary_key=True, default=uuid.uuid4, index=True)
    filename = Column(String(255), nullable=False)
    uploaded_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    processed_at = Column(DateTime, nullable=True)
    
    # Relationships
    threat_actors = relationship("ThreatActor", back_populates="pdf_document", cascade="all, delete-orphan")
    cves = relationship("CVE", back_populates="pdf_document", cascade="all, delete-orphan")


class ThreatActor(Base):
    __tablename__ = "threat_actors"
    
    id = Column(GUID(), primary_key=True, default=uuid.uuid4, index=True)
    pdf_id = Column(GUID(), ForeignKey("pdf_documents.id"), nullable=False)
    name = Column(String(255), nullable=False)
    aliases = Column(Text, nullable=True)  # JSON string of aliases
    description = Column(Text, nullable=True)
    extracted_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    
    # Relationships
    pdf_document = relationship("PDFDocument", back_populates="threat_actors")
    
    @property
    def aliases_list(self):
        """Convert JSON string aliases to list for API responses."""
        if self.aliases:
            try:
                import json
                return json.loads(self.aliases)
            except (json.JSONDecodeError, TypeError):
                return []
        return []


class CVE(Base):
    __tablename__ = "cves"
    
    id = Column(GUID(), primary_key=True, default=uuid.uuid4, index=True)
    pdf_id = Column(GUID(), ForeignKey("pdf_documents.id"), nullable=False)
    cve_id = Column(String(20), nullable=False, index=True)  # CVE-2023-12345 format
    description = Column(Text, nullable=True)
    severity = Column(String(20), nullable=True)  # Low, Medium, High, Critical
    extracted_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    
    # Relationships
    pdf_document = relationship("PDFDocument", back_populates="cves")