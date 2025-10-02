from pydantic import BaseModel, field_validator
from typing import List, Optional
from datetime import datetime
import uuid
import json


class ThreatActorBase(BaseModel):
    name: str
    aliases: Optional[List[str]] = None
    description: Optional[str] = None


class ThreatActorCreate(ThreatActorBase):
    pass


class ThreatActor(ThreatActorBase):
    id: uuid.UUID
    pdf_id: uuid.UUID
    extracted_at: datetime

    class Config:
        from_attributes = True
    
    @field_validator('aliases', mode='before')
    @classmethod
    def parse_aliases(cls, v):
        """Convert JSON string to list if needed."""
        if isinstance(v, str):
            try:
                return json.loads(v)
            except (json.JSONDecodeError, TypeError):
                return []
        return v


class CVEBase(BaseModel):
    cve_id: str
    description: Optional[str] = None
    severity: Optional[str] = None


class CVECreate(CVEBase):
    pass


class CVE(CVEBase):
    id: uuid.UUID
    pdf_id: uuid.UUID
    extracted_at: datetime

    class Config:
        from_attributes = True


class PDFDocumentBase(BaseModel):
    filename: str


class PDFDocumentCreate(PDFDocumentBase):
    pass


class PDFDocument(PDFDocumentBase):
    id: uuid.UUID
    uploaded_at: datetime
    processed_at: Optional[datetime] = None
    threat_actors: List[ThreatActor] = []
    cves: List[CVE] = []

    class Config:
        from_attributes = True


class ExtractionResult(BaseModel):
    threat_actors: List[ThreatActorCreate]
    cves: List[CVECreate]


class UploadResponse(BaseModel):
    document_id: uuid.UUID
    filename: str
    message: str


class ProcessingStatus(BaseModel):
    document_id: uuid.UUID
    filename: str
    uploaded_at: datetime
    processed_at: Optional[datetime]
    status: str  # "pending", "processing", "completed", "failed"