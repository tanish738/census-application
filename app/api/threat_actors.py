import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.schemas import ThreatActor
from app.services.database_service import db_service

router = APIRouter()


@router.get("/", response_model=List[ThreatActor])
async def list_threat_actors(
    document_id: Optional[uuid.UUID] = Query(None, description="Filter by document ID"),
    skip: int = Query(0, ge=0, description="Number of records to skip"),
    limit: int = Query(100, ge=1, le=1000, description="Maximum number of records to return"),
    db: Session = Depends(get_db)
):
    """
    Get list of extracted threat actors.
    
    - **document_id**: Optional UUID to filter by specific document
    - **skip**: Number of records to skip (for pagination)
    - **limit**: Maximum number of records to return
    - Returns: List of threat actors
    """
    threat_actors = db_service.get_threat_actors(db, document_id=document_id, skip=skip, limit=limit)
    return threat_actors


@router.get("/search", response_model=List[ThreatActor])
async def search_threat_actors(
    name: str = Query(..., description="Threat actor name to search for"),
    db: Session = Depends(get_db)
):
    """
    Search threat actors by name.
    
    - **name**: Name or partial name to search for
    - Returns: List of matching threat actors
    """
    if not name.strip():
        raise HTTPException(status_code=400, detail="Search name cannot be empty")
    
    threat_actors = db_service.search_threat_actors(db, name.strip())
    return threat_actors


@router.get("/{document_id}", response_model=List[ThreatActor])
async def get_threat_actors_by_document(
    document_id: uuid.UUID,
    db: Session = Depends(get_db)
):
    """
    Get all threat actors extracted from a specific document.
    
    - **document_id**: UUID of the document
    - Returns: List of threat actors from the document
    """
    # Verify document exists
    document = db_service.get_pdf_document(db, document_id)
    if not document:
        raise HTTPException(status_code=404, detail="Document not found")
    
    threat_actors = db_service.get_threat_actors(db, document_id=document_id)
    return threat_actors