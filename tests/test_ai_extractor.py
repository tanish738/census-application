import pytest
from unittest.mock import patch
from app.services.ai_extractor import _is_valid_cve_format, estimate_tokens, extract_threat_intelligence


class TestAIExtractor:
    """Simplified test cases for AI extraction functions."""
    
    def test_cve_format_validation(self):
        """Test CVE format validation function."""
        # Valid CVE formats
        assert _is_valid_cve_format("CVE-2023-1234")
        assert _is_valid_cve_format("CVE-2023-12345")
        assert _is_valid_cve_format("CVE-2023-1234567")
        
        # Invalid CVE formats
        assert not _is_valid_cve_format("CVE-23-1234")
        assert not _is_valid_cve_format("CVE-2023-123")
        assert not _is_valid_cve_format("2023-1234")
        assert not _is_valid_cve_format("CVE-2023")
    
    def test_token_estimation(self):
        """Test token estimation function."""
        # Test basic token estimation (1 token ≈ 4 characters)
        assert estimate_tokens("test") == 1  # 4 chars = 1 token
        assert estimate_tokens("test text") == 2  # 9 chars = 2 tokens
        assert estimate_tokens("a" * 1000) == 250  # 1000 chars = 250 tokens
        assert estimate_tokens("") == 0  # empty string = 0 tokens
    
    def test_extraction_requires_api_key(self):
        """Test that extraction requires Gemini API key."""
        with patch('app.services.ai_extractor.settings.gemini_api_key', None):
            with pytest.raises(ValueError, match="Google Gemini API key is required"):
                extract_threat_intelligence("test text")
    
