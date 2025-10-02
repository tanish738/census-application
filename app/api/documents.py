import os
import uuid
import logging
from typing import List, Optional
from fastapi import APIRouter, Depends, File, UploadFile, HTTPException, Query, BackgroundTasks
from sqlalchemy.orm import Session

from app.database import get_db
from app.config import settings
from app.models.schemas import (
    PDFDocument, ThreatActor, CVE, UploadResponse, 
    ProcessingStatus, PDFDocumentCreate
)
from app.services.pdf_processor import pdf_processor
from app.services.ai_extractor import extract_threat_intelligence
from app.services.database_service import db_service

router = APIRouter()
logger = logging.getLogger(__name__)


def process_pdf_background(file_path: str, document_id: uuid.UUID, db_session: Session):
    """Background task to process PDF and extract threat intelligence."""
    try:
        # Extract text from PDF
        text_content = pdf_processor.extract_text_from_pdf(file_path)
        
        # Extract threat intelligence using AI
        logger.info(f"🤖 Starting AI extraction for document {document_id}")
        extraction_result = extract_threat_intelligence(text_content)
        
        # Print AI extraction results
        logger.info(f"🔍 AI Extraction Results for document {document_id}:")
        logger.info(f"📊 Found {len(extraction_result.threat_actors)} threat actors:")
        for i, actor in enumerate(extraction_result.threat_actors, 1):
            logger.info(f"   {i}. {actor.name}")
            if actor.aliases:
                logger.info(f"      Aliases: {', '.join(actor.aliases)}")
            if actor.description:
                logger.info(f"      Description: {actor.description}")
        
        logger.info(f"🛡️ Found {len(extraction_result.cves)} CVEs:")
        for i, cve in enumerate(extraction_result.cves, 1):
            logger.info(f"   {i}. {cve.cve_id}")
            if cve.severity:
                logger.info(f"      Severity: {cve.severity}")
            if cve.description:
                logger.info(f"      Description: {cve.description}")
        
        # Save results to database
        db_service.save_extraction_results(db_session, document_id, extraction_result)
        
        # Mark document as processed
        db_service.mark_document_processed(db_session, document_id)
        
        logger.info(f"✅ Successfully processed document {document_id}")
        logger.info(f"📊 Extracted {len(extraction_result.threat_actors)} threat actors and {len(extraction_result.cves)} CVEs")
        
    except Exception as e:
        logger.error(f"❌ Error processing document {document_id}: {str(e)}")
        # TODO: Could add error status to database
    finally:
        db_session.close()


@router.post("/upload", response_model=UploadResponse)
async def upload_pdf(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    """
    Upload a PDF file for threat intelligence extraction.
    
    - **file**: PDF file to process
    - Returns: Document ID and upload confirmation
    """
    # Validate file type
    if not file.filename.lower().endswith('.pdf'):
        raise HTTPException(status_code=400, detail="Only PDF files are supported")
    
    # Check file size
    if file.size and file.size > settings.max_file_size:
        raise HTTPException(
            status_code=400, 
            detail=f"File size exceeds maximum allowed size of {settings.max_file_size} bytes"
        )
    
    try:
        # Create database record
        document_create = PDFDocumentCreate(filename=file.filename)
        db_document = db_service.create_pdf_document(db, document_create)
        
        # Save uploaded file
        os.makedirs(settings.upload_dir, exist_ok=True)
        file_path = os.path.join(settings.upload_dir, f"{db_document.id}_{file.filename}")
        
        with open(file_path, "wb") as buffer:
            content = await file.read()
            buffer.write(content)
        
        # Validate PDF file
        if not pdf_processor.validate_pdf_file(file_path):
            # Clean up
            os.remove(file_path)
            db_service.delete_document(db, db_document.id)
            raise HTTPException(status_code=400, detail="Invalid PDF file")
        
        # Extract text from PDF to verify it works
        text_content = pdf_processor.extract_text_from_pdf(file_path)
        logger.info(f"✅ PDF uploaded successfully: {file.filename}")
        logger.info(f"📄 Document ID: {db_document.id}")
        logger.info(f"📊 Extracted text length: {len(text_content)} characters")
        logger.info(f"💾 File saved to: {file_path}")
        
        # Start AI processing in background
        from app.database import SessionLocal
        bg_db = SessionLocal()
        background_tasks.add_task(process_pdf_background, file_path, db_document.id, bg_db)
        
        return UploadResponse(
            document_id=db_document.id,
            filename=file.filename,
            message=f"✅ PDF uploaded successfully! AI extraction started in background. Extracted {len(text_content)} characters of text."
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error uploading file: {str(e)}")
        raise HTTPException(status_code=500, detail="Internal server error during file upload")


@router.get("/documents/{document_id}/status", response_model=ProcessingStatus)
async def get_processing_status(
    document_id: uuid.UUID,
    db: Session = Depends(get_db)
):
    """
    Get processing status of a document.
    
    - **document_id**: UUID of the document
    - Returns: Processing status information
    """
    status = db_service.get_processing_status(db, document_id)
    if not status:
        raise HTTPException(status_code=404, detail="Document not found")
    return status


@router.get("/documents", response_model=List[PDFDocument])
async def list_documents(
    skip: int = Query(0, ge=0, description="Number of documents to skip"),
    limit: int = Query(100, ge=1, le=1000, description="Maximum number of documents to return"),
    db: Session = Depends(get_db)
):
    """
    Get list of uploaded documents.
    
    - **skip**: Number of documents to skip (for pagination)
    - **limit**: Maximum number of documents to return
    - Returns: List of PDF documents
    """
    documents = db_service.get_pdf_documents(db, skip=skip, limit=limit)
    return documents


@router.get("/documents/{document_id}", response_model=PDFDocument)
async def get_document(
    document_id: uuid.UUID,
    db: Session = Depends(get_db)
):
    """
    Get details of a specific document.
    
    - **document_id**: UUID of the document
    - Returns: Document details with extracted threat intelligence
    """
    document = db_service.get_pdf_document(db, document_id)
    if not document:
        raise HTTPException(status_code=404, detail="Document not found")
    return document


@router.get("/documents/{document_id}/stats")
async def get_document_stats(
    document_id: uuid.UUID,
    db: Session = Depends(get_db)
):
    """
    Get statistics for a document.
    
    - **document_id**: UUID of the document
    - Returns: Document statistics including counts of extracted entities
    """
    stats = db_service.get_document_stats(db, document_id)
    if not stats:
        raise HTTPException(status_code=404, detail="Document not found")
    return stats


@router.delete("/documents/{document_id}")
async def delete_document(
    document_id: uuid.UUID,
    db: Session = Depends(get_db)
):
    """
    Delete a document and all associated data.
    
    - **document_id**: UUID of the document
    - Returns: Deletion confirmation
    """
    # Delete file from disk
    document = db_service.get_pdf_document(db, document_id)
    if document:
        file_path = os.path.join(settings.upload_dir, f"{document_id}_{document.filename}")
        if os.path.exists(file_path):
            os.remove(file_path)
    
    # Delete from database
    deleted = db_service.delete_document(db, document_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Document not found")
    
    return {"message": "Document deleted successfully"}