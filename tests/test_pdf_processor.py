import pytest
from fastapi import HTTPException
from app.services.pdf_processor import PDFProcessor


class TestPDFProcessor:
    """Simplified test cases for PDF processing functionality."""
    
    @pytest.fixture
    def pdf_processor(self):
        return PDFProcessor()
    
    def test_pdf_processor_initialization(self, pdf_processor):
        """Test PDF processor initialization and supported formats."""
        assert pdf_processor.supported_formats == ['.pdf']
        assert isinstance(pdf_processor, PDFProcessor)
    
    def test_validate_pdf_file_nonexistent(self, pdf_processor):
        """Test validation with non-existent file."""
        result = pdf_processor.validate_pdf_file("nonexistent.pdf")
        assert result is False
    
    def test_extract_text_raises_exception_for_nonexistent_file(self, pdf_processor):
        """Test that text extraction raises HTTPException for non-existent files."""
        with pytest.raises(HTTPException) as exc_info:
            pdf_processor.extract_text_from_pdf("nonexistent.pdf")
        assert exc_info.value.status_code == 404
        assert "not found" in exc_info.value.detail