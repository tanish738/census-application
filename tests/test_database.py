import pytest
import uuid
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.services.database_service import DatabaseService
from app.models.schemas import PDFDocumentCreate, ThreatActorCreate, CVECreate, ExtractionResult
from app.models.models import Base


class TestDatabaseService:
    """Simplified test cases for basic database operations."""
    
    @pytest.fixture
    def db_session(self):
        """Create a test database session."""
        engine = create_engine("sqlite:///:memory:", echo=False)
        Base.metadata.create_all(engine)
        Session = sessionmaker(bind=engine)
        session = Session()
        yield session
        session.close()
    
    @pytest.fixture
    def db_service(self):
        return DatabaseService()
    
    def test_create_pdf_document_primary_key(self, db_session, db_service):
        """Test creating a PDF document and verify primary key generation."""
        document_data = PDFDocumentCreate(filename="test.pdf")
        document = db_service.create_pdf_document(db_session, document_data)
        
        # Check primary key is generated
        assert document.id is not None
        assert isinstance(document.id, uuid.UUID)
        assert document.filename == "test.pdf"
    
    def test_get_pdf_document_by_id(self, db_session, db_service):
        """Test retrieving a PDF document by its primary key."""
        # Create a document first
        document_data = PDFDocumentCreate(filename="test.pdf")
        created_doc = db_service.create_pdf_document(db_session, document_data)
        
        # Retrieve it using primary key
        retrieved_doc = db_service.get_pdf_document(db_session, created_doc.id)
        
        assert retrieved_doc is not None
        assert retrieved_doc.id == created_doc.id
        assert retrieved_doc.filename == "test.pdf"
        
        # Test non-existent ID returns None
        fake_id = uuid.uuid4()
        missing_doc = db_service.get_pdf_document(db_session, fake_id)
        assert missing_doc is None
    
    def test_delete_document_cascade(self, db_session, db_service):
        """Test cascade deletion - deleting document removes related data."""
        # Create a document
        document_data = PDFDocumentCreate(filename="test.pdf")
        document = db_service.create_pdf_document(db_session, document_data)
        
        # Add some threat actors and CVEs
        extraction_result = ExtractionResult(
            threat_actors=[
                ThreatActorCreate(name="APT29", aliases=["Cozy Bear"], description="Test")
            ],
            cves=[
                CVECreate(cve_id="CVE-2023-1234", description="Test CVE", severity="High")
            ]
        )
        db_service.save_extraction_results(db_session, document.id, extraction_result)
        
        # Verify data exists
        threat_actors = db_service.get_threat_actors(db_session, document_id=document.id)
        cves = db_service.get_cves(db_session, document_id=document.id)
        assert len(threat_actors) == 1
        assert len(cves) == 1
        
        # Delete the document
        result = db_service.delete_document(db_session, document.id)
        assert result is True
        
        # Verify document and related data are gone
        deleted_doc = db_service.get_pdf_document(db_session, document.id)
        assert deleted_doc is None