import os
import logging
from typing import Optional
from pypdf import PdfReader
from fastapi import HTTPException


logger = logging.getLogger(__name__)


class PDFProcessor:
    """Service for processing PDF files and extracting text content."""
    
    def __init__(self):
        self.supported_formats = ['.pdf']
    
    def extract_text_from_pdf(self, file_path: str) -> str:
        """
        Extract text content from a PDF file using pypdf.
        
        Args:
            file_path: Path to the PDF file
            
        Returns:
            str: Extracted text content
            
        Raises:
            HTTPException: If file cannot be processed
        """
        if not os.path.exists(file_path):
            raise HTTPException(status_code=404, detail="PDF file not found")
        
        if not file_path.lower().endswith('.pdf'):
            raise HTTPException(status_code=400, detail="File must be a PDF")
        
        try:
            text_content = ""
            
            with open(file_path, 'rb') as file:
                pdf_reader = PdfReader(file)
        
                
                # Extract text from all pages
                for page_num, page in enumerate(pdf_reader.pages):
                    try:
                        page_text = page.extract_text()
                        if page_text:
                            text_content += f"\n--- Page {page_num + 1} ---\n"
                            text_content += page_text
                    except Exception as e:
                        logger.warning(f"Could not extract text from page {page_num + 1}: {str(e)}")
                        continue
                
                if not text_content.strip():
                    raise HTTPException(status_code=400, detail="No text could be extracted from PDF")
                
                logger.info(f"Successfully extracted {len(text_content)} characters from {file_path}")
                return text_content.strip()
                
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Error processing PDF {file_path}: {str(e)}")
            raise HTTPException(status_code=500, detail=f"Error processing PDF: {str(e)}")
    
    def validate_pdf_file(self, file_path: str) -> bool:
        """
        Validate if the file is a proper PDF.
        
        Args:
            file_path: Path to the file
            
        Returns:
            bool: True if valid PDF, False otherwise
        """
        try:
            with open(file_path, 'rb') as file:
                pdf_reader = PdfReader(file)
                # Try to access the first page to verify it's a valid PDF
                if len(pdf_reader.pages) > 0:
                    _ = pdf_reader.pages[0]
                return True
        except Exception as e:
            logger.error(f"PDF validation failed for {file_path}: {str(e)}")
            return False
    
    def get_pdf_metadata(self, file_path: str) -> dict:
        """
        Extract metadata from a PDF file using pypdf.
        
        Args:
            file_path: Path to the PDF file
            
        Returns:
            dict: PDF metadata
            
        Raises:
            HTTPException: If file cannot be processed
        """
        if not os.path.exists(file_path):
            raise HTTPException(status_code=404, detail="PDF file not found")
        
        try:
            with open(file_path, 'rb') as file:
                pdf_reader = PdfReader(file)
                
                metadata = {}
                
                # Basic metadata
                metadata['pages'] = len(pdf_reader.pages)
                metadata['encrypted'] = pdf_reader.is_encrypted
                
                # Document info metadata
                if pdf_reader.metadata:
                    if '/Title' in pdf_reader.metadata:
                        metadata['title'] = str(pdf_reader.metadata['/Title'])
                    if '/Author' in pdf_reader.metadata:
                        metadata['author'] = str(pdf_reader.metadata['/Author'])
                    if '/Subject' in pdf_reader.metadata:
                        metadata['subject'] = str(pdf_reader.metadata['/Subject'])
                    if '/Creator' in pdf_reader.metadata:
                        metadata['creator'] = str(pdf_reader.metadata['/Creator'])
                    if '/Producer' in pdf_reader.metadata:
                        metadata['producer'] = str(pdf_reader.metadata['/Producer'])
                    if '/CreationDate' in pdf_reader.metadata:
                        metadata['creation_date'] = str(pdf_reader.metadata['/CreationDate'])
                    if '/ModDate' in pdf_reader.metadata:
                        metadata['modification_date'] = str(pdf_reader.metadata['/ModDate'])
                
                # File size
                metadata['file_size'] = os.path.getsize(file_path)
                
                return metadata
                
        except Exception as e:
            logger.error(f"Error extracting PDF metadata from {file_path}: {str(e)}")
            raise HTTPException(status_code=500, detail=f"Error extracting PDF metadata: {str(e)}")


# Global instance
pdf_processor = PDFProcessor()