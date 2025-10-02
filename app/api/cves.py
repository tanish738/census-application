import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.schemas import CVE
from app.services.database_service import db_service

router = APIRouter()


@router.get("/", response_model=List[CVE])
async def list_cves(
    document_id: Optional[uuid.UUID] = Query(None, description="Filter by document ID"),
    severity: Optional[str] = Query(None, description="Filter by severity (Critical, High, Medium, Low)"),
    skip: int = Query(0, ge=0, description="Number of records to skip"),
    limit: int = Query(100, ge=1, le=1000, description="Maximum number of records to return"),
    db: Session = Depends(get_db)
):
    """
    Get list of extracted CVEs.
    
    - **document_id**: Optional UUID to filter by specific document
    - **severity**: Optional severity filter (Critical, High, Medium, Low)
    - **skip**: Number of records to skip (for pagination)
    - **limit**: Maximum number of records to return
    - Returns: List of CVEs
    """
    # Validate severity if provided
    if severity and severity not in ["Critical", "High", "Medium", "Low"]:
        raise HTTPException(
            status_code=400, 
            detail="Severity must be one of: Critical, High, Medium, Low"
        )
    
    cves = db_service.get_cves(db, document_id=document_id, severity=severity, skip=skip, limit=limit)
    return cves


@router.get("/search", response_model=List[CVE])
async def search_cves(
    cve_id: str = Query(..., description="CVE ID to search for"),
    db: Session = Depends(get_db)
):
    """
    Search CVEs by CVE ID.
    
    - **cve_id**: CVE ID or partial ID to search for (e.g., "CVE-2023" or "2023-1234")
    - Returns: List of matching CVEs
    """
    if not cve_id.strip():
        raise HTTPException(status_code=400, detail="Search CVE ID cannot be empty")
    
    cves = db_service.search_cves(db, cve_id.strip())
    return cves


@router.get("/{document_id}", response_model=List[CVE])
async def get_cves_by_document(
    document_id: uuid.UUID,
    db: Session = Depends(get_db)
):
    """
    Get all CVEs extracted from a specific document.
    
    - **document_id**: UUID of the document
    - Returns: List of CVEs from the document
    """
    # Verify document exists
    document = db_service.get_pdf_document(db, document_id)
    if not document:
        raise HTTPException(status_code=404, detail="Document not found")
    
    cves = db_service.get_cves(db, document_id=document_id)
    return cves


@router.get("/severity/{severity}", response_model=List[CVE])
async def get_cves_by_severity(
    severity: str,
    skip: int = Query(0, ge=0, description="Number of records to skip"),
    limit: int = Query(100, ge=1, le=1000, description="Maximum number of records to return"),
    db: Session = Depends(get_db)
):
    """
    Get CVEs filtered by severity level.
    
    - **severity**: Severity level (Critical, High, Medium, Low)
    - **skip**: Number of records to skip (for pagination)
    - **limit**: Maximum number of records to return
    - Returns: List of CVEs with specified severity
    """
    if severity not in ["Critical", "High", "Medium", "Low"]:
        raise HTTPException(
            status_code=400, 
            detail="Severity must be one of: Critical, High, Medium, Low"
        )
    
    cves = db_service.get_cves(db, severity=severity, skip=skip, limit=limit)
    return cves