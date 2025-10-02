import json
import uuid
from datetime import datetime
from typing import List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import desc
from app.models.models import PDFDocument, ThreatActor, CVE
from app.models.schemas import (
    PDFDocumentCreate, ThreatActorCreate, CVECreate, 
    ExtractionResult, ProcessingStatus
)


class DatabaseService:
    """Service for database operations."""
    
    def create_pdf_document(self, db: Session, document: PDFDocumentCreate) -> PDFDocument:
        """Create a new PDF document record."""
        db_document = PDFDocument(
            filename=document.filename,
            uploaded_at=datetime.utcnow()
        )
        db.add(db_document)
        db.commit()
        db.refresh(db_document)
        return db_document
    
    def get_pdf_document(self, db: Session, document_id: uuid.UUID) -> Optional[PDFDocument]:
        """Get PDF document by ID."""
        return db.query(PDFDocument).filter(PDFDocument.id == document_id).first()
    
    def get_pdf_documents(self, db: Session, skip: int = 0, limit: int = 100) -> List[PDFDocument]:
        """Get list of PDF documents."""
        return db.query(PDFDocument).offset(skip).limit(limit).all()
    
    def mark_document_processed(self, db: Session, document_id: uuid.UUID) -> bool:
        """Mark document as processed."""
        db_document = db.query(PDFDocument).filter(PDFDocument.id == document_id).first()
        if db_document:
            db_document.processed_at = datetime.utcnow()
            db.commit()
            return True
        return False
    
    def save_extraction_results(
        self, 
        db: Session, 
        document_id: uuid.UUID, 
        results: ExtractionResult
    ) -> bool:
        """Save extracted threat intelligence to database."""
        try:
            # Save threat actors
            for actor_data in results.threat_actors:
                db_actor = ThreatActor(
                    pdf_id=document_id,
                    name=actor_data.name,
                    aliases=json.dumps(actor_data.aliases) if actor_data.aliases else None,
                    description=actor_data.description,
                    extracted_at=datetime.utcnow()
                )
                db.add(db_actor)
            
            # Save CVEs
            for cve_data in results.cves:
                db_cve = CVE(
                    pdf_id=document_id,
                    cve_id=cve_data.cve_id,
                    description=cve_data.description,
                    severity=cve_data.severity,
                    extracted_at=datetime.utcnow()
                )
                db.add(db_cve)
            
            db.commit()
            return True
            
        except Exception as e:
            db.rollback()
            raise e
    
    def get_threat_actors(
        self, 
        db: Session, 
        document_id: Optional[uuid.UUID] = None,
        skip: int = 0, 
        limit: int = 100
    ) -> List[ThreatActor]:
        """Get threat actors, optionally filtered by document."""
        query = db.query(ThreatActor)
        if document_id:
            query = query.filter(ThreatActor.pdf_id == document_id)
        return query.order_by(desc(ThreatActor.extracted_at)).offset(skip).limit(limit).all()
    
    def get_cves(
        self, 
        db: Session, 
        document_id: Optional[uuid.UUID] = None,
        severity: Optional[str] = None,
        skip: int = 0, 
        limit: int = 100
    ) -> List[CVE]:
        """Get CVEs, optionally filtered by document and/or severity."""
        query = db.query(CVE)
        if document_id:
            query = query.filter(CVE.pdf_id == document_id)
        if severity:
            query = query.filter(CVE.severity == severity)
        return query.order_by(desc(CVE.extracted_at)).offset(skip).limit(limit).all()
    
    def search_threat_actors(self, db: Session, name: str) -> List[ThreatActor]:
        """Search threat actors by name."""
        return db.query(ThreatActor).filter(
            ThreatActor.name.ilike(f"%{name}%")
        ).all()
    
    def search_cves(self, db: Session, cve_id: str) -> List[CVE]:
        """Search CVEs by CVE ID."""
        return db.query(CVE).filter(
            CVE.cve_id.ilike(f"%{cve_id}%")
        ).all()
    
    def get_processing_status(self, db: Session, document_id: uuid.UUID) -> Optional[ProcessingStatus]:
        """Get processing status of a document."""
        document = db.query(PDFDocument).filter(PDFDocument.id == document_id).first()
        if not document:
            return None
        
        if document.processed_at:
            status = "completed"
        else:
            # Check if there are any extracted entities
            has_actors = db.query(ThreatActor).filter(ThreatActor.pdf_id == document_id).first() is not None
            has_cves = db.query(CVE).filter(CVE.pdf_id == document_id).first() is not None
            
            if has_actors or has_cves:
                status = "processing"
            else:
                status = "pending"
        
        return ProcessingStatus(
            document_id=document.id,
            filename=document.filename,
            uploaded_at=document.uploaded_at,
            processed_at=document.processed_at,
            status=status
        )
    
    def delete_document(self, db: Session, document_id: uuid.UUID) -> bool:
        """Delete a document and all associated data."""
        document = db.query(PDFDocument).filter(PDFDocument.id == document_id).first()
        if document:
            db.delete(document)
            db.commit()
            return True
        return False
    
    def get_document_stats(self, db: Session, document_id: uuid.UUID) -> dict:
        """Get statistics for a document."""
        document = db.query(PDFDocument).filter(PDFDocument.id == document_id).first()
        if not document:
            return {}
        
        threat_actor_count = db.query(ThreatActor).filter(ThreatActor.pdf_id == document_id).count()
        cve_count = db.query(CVE).filter(CVE.pdf_id == document_id).count()
        
        return {
            "document_id": str(document.id),
            "filename": document.filename,
            "uploaded_at": document.uploaded_at,
            "processed_at": document.processed_at,
            "threat_actor_count": threat_actor_count,
            "cve_count": cve_count
        }


# Global instance
db_service = DatabaseService()