import logging
import re
from typing import List
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain.output_parsers import PydanticOutputParser
from langchain.prompts import PromptTemplate
from langchain.schema.runnable import RunnablePassthrough
from app.config import settings
from app.models.schemas import ThreatActorCreate, CVECreate, ExtractionResult

logger = logging.getLogger(__name__)


def estimate_tokens(text: str) -> int:
    """
    Estimate the number of tokens in a text string.
    Rough approximation: 1 token ≈ 4 characters for English text.
    """
    return len(text) // 4


def chunk_text(text: str, max_tokens: int = 250000) -> List[str]:
    """
    Split text into chunks that don't exceed the token limit.
    
    Args:
        text: Input text to chunk
        max_tokens: Maximum tokens per chunk (default: 250K tokens = ~1M characters)
        
    Returns:
        List of text chunks
    """
    max_chars = max_tokens * 4  # Convert tokens to approximate characters
    
    if len(text) <= max_chars:
        return [text]
    
    chunks = []
    current_pos = 0
    
    while current_pos < len(text):
        # Calculate end position for this chunk
        end_pos = min(current_pos + max_chars, len(text))
        
        # Try to break at a sentence boundary to avoid cutting mid-sentence
        if end_pos < len(text):
            # Look for sentence endings in the last 1000 characters of the chunk
            search_start = max(end_pos - 1000, current_pos)
            sentence_endings = []
            
            for i in range(search_start, end_pos):
                if text[i] in '.!?\n':
                    # Check if it's likely a sentence ending (not just an abbreviation)
                    if i + 1 < len(text) and (text[i + 1].isspace() or text[i + 1].isupper()):
                        sentence_endings.append(i + 1)
            
            # Use the last sentence ending if found, otherwise use max position
            if sentence_endings:
                end_pos = sentence_endings[-1]
        
        chunk = text[current_pos:end_pos].strip()
        if chunk:  # Only add non-empty chunks
            chunks.append(chunk)
        
        current_pos = end_pos
    
    return chunks


def merge_extraction_results(results: List[ExtractionResult]) -> ExtractionResult:
    """
    Merge multiple extraction results into a single result, removing duplicates.
    
    Args:
        results: List of ExtractionResult objects to merge
        
    Returns:
        Combined ExtractionResult with deduplicated entries
    """
    all_threat_actors = []
    all_cves = []
    
    # Collect all threat actors and track names to avoid duplicates
    seen_threat_actors = set()
    for result in results:
        for actor in result.threat_actors:
            # Use name as unique identifier
            if actor.name.lower() not in seen_threat_actors:
                seen_threat_actors.add(actor.name.lower())
                all_threat_actors.append(actor)
    
    # Collect all CVEs and track IDs to avoid duplicates  
    seen_cves = set()
    for result in results:
        for cve in result.cves:
            # Use CVE ID as unique identifier
            if cve.cve_id.upper() not in seen_cves:
                seen_cves.add(cve.cve_id.upper())
                all_cves.append(cve)
    
    return ExtractionResult(
        threat_actors=all_threat_actors,
        cves=all_cves
    )


def _is_valid_cve_format(cve_id: str) -> bool:
    """Validate CVE ID format."""
    pattern = r'^CVE-\d{4}-\d{4,7}$'
    return bool(re.match(pattern, cve_id, re.IGNORECASE))


def extract_threat_intelligence(text: str) -> ExtractionResult:
    """
    Extract threat actors and CVEs from the given text using LangChain + Google Gemini AI.
    Automatically chunks large texts to stay within token limits.
    
    Args:
        text: Text content from PDF
        
    Returns:
        ExtractionResult: Structured threat intelligence data
        
    Raises:
        ValueError: If Gemini API key is not configured
        Exception: For API errors including throttling
    """
    # Check if API key is configured
    if not settings.gemini_api_key:
        logger.error("Google Gemini API key not configured")
        raise ValueError("Google Gemini API key is required for threat intelligence extraction")
    
    # Check if text needs to be chunked
    input_tokens = estimate_tokens(text)
    TOKEN_THRESHOLD = 262144  # 1/4 of 1M tokens (Gemini 2.0 Flash limit)
    
    if input_tokens > TOKEN_THRESHOLD:
        return _extract_with_chunking(text)
    else:
        return _extract_single_chunk(text)


def _extract_with_chunking(text: str) -> ExtractionResult:
    """
    Extract threat intelligence from large text by processing it in chunks.
    
    Args:
        text: Large text content to analyze
        
    Returns:
        ExtractionResult: Combined results from all chunks
    """
    # Split text into manageable chunks
    chunks = chunk_text(text, max_tokens=250000)  # ~250K tokens per chunk
    
    chunk_results = []
    
    for i, chunk in enumerate(chunks, 1):
        try:
            # Process each chunk individually
            chunk_result = _extract_single_chunk(chunk)
            chunk_results.append(chunk_result)
            
        except Exception as e:
            logger.error(f"Failed to process chunk {i}: {str(e)}")
            # Continue with other chunks even if one fails
            continue
    
    if not chunk_results:
        logger.warning("No chunks processed successfully")
        return ExtractionResult(threat_actors=[], cves=[])
    
    # Merge all results
    final_result = merge_extraction_results(chunk_results)
    
    return final_result


def _extract_single_chunk(text: str) -> ExtractionResult:
    """
    Extract threat intelligence from a single text chunk.
    
    Args:
        text: Text content to analyze
        
    Returns:
        ExtractionResult: Structured threat intelligence data
    """
    # Initialize LangChain components
    model = ChatGoogleGenerativeAI(
        model="gemini-2.0-flash-exp",
        google_api_key=settings.gemini_api_key,
        temperature=0.1
    )
    
    # Set up Pydantic output parser for structured results
    parser = PydanticOutputParser(pydantic_object=ExtractionResult)
    
    # Create prompt template with format instructions
    prompt_template = PromptTemplate(
        template="""PERSONA: You are a CYBERSECURTIY expert specialized in CYBERSECURITY threat intelligence analysis.
Your task is to extract both CYBERSECURITY related threat actors and CVE information from security reports in a single analysis.
Follow these instructions step by step carefully:
1> Understand the definitions below to guide your extraction.
2> Complete all the TASK based on the defined RULES.

DEFINITIONS:
1> Threat Actors: Individuals or groups that conduct malicious CYBER activities. The
2> CVEs: Common Vulnerabilities and Exposures, standardized identifiers for known security vulnerabilities.

TASK:  
1> Analyze this text provided to you. It will contain lot of security related information your task is to focus only on cybersecurity related threat actors and CVEs. 
2> Once you identify text related to cybersecurity or cyber intelligence extract the following details and try and answer some of the questions given for each section to provide more structure and context to your answers.

THREAT ACTORS:
1. Threat actor names (What are their names?)
2. Known aliases for each threat actor (an alias is a different name or a codename used to refer to a specific, known threat actor group. Essentially, "alias" is a synonym for "group name," and a single group can have many aliases.)
3. Brief descriptions of their activities (Where did they target, how did they target, what malware or tools did they use, what is their motivation is there some pattern to their attack?
Is there some context on softwares that were attacked?  Is there some context on tools they used to attack?)

CVEs:
1. CVE identifiers (format: CVE-YYYY-NNNNN where CVE- = fixed prefix, YYYY = 4-digit year when CVE was assigned, NNNNN = 4 to 7 digit sequence number)
2. Brief descriptions of the vulnerabilities (What is the vulnerability? What software is affected? Which versions are vulnerable? What is the impact?) 
3. Severity levels (Critical, High, Medium, Low)

RULES:
- Extract ONLY uniquely identifiable cybersecurity related threat actor groups with specific names/codes. 
FORBIDDEN EXTRACTIONS include:
  • Non-cyber threat groups: Physical terrorist organizations, militant groups, or traditional criminal organizations that do not engage in cyber operations: "ISIS", "Al-Qaeda", "Boko Haram", "Taliban", etc.
  • Generic terms: "hackers", "cybercriminals", "attackers", "threat actors"
  • Country/nationality references: "Russian", "Chinese", "North Korean", "Iranian", etc.
  • Organizational descriptors: "state-sponsored", "nation-state", "government-backed"
  • Category labels: "APT groups", "ransomware operators", "cyber espionage groups"
  • Geographic regions: "Eastern European", "Asia-Pacific", "Middle Eastern"
  • General threat classifications without specific names
- Only include actual CVE identifiers in correct format: CVE-YYYY-NNNNN (where CVE- is fixed prefix, YYYY is 4-digit year, NNNNN is 4-7 digit sequence number)
- Examples of valid CVEs: CVE-2021-44228, CVE-2020-1472, CVE-2023-23397
- Aliases should be alternative names for the same group
- Keep descriptions informative and descriptive (4-5 sentences)
- Severity must be one of: Critical, High, Medium, or Low , None if you are unsure.

TEXT TO ANALYZE:
{text}

{format_instructions}""",
        input_variables=["text"],
        partial_variables={"format_instructions": parser.get_format_instructions()}
    )
    
    # Create the LangChain processing chain
    chain = prompt_template | model | parser
    
    try:
        # Execute the chain with fallback handling
        try:
            result = chain.invoke({"text": text})
            
            # Validate CVE formats (additional safety check)
            validated_cves = []
            for cve in result.cves:
                if _is_valid_cve_format(cve.cve_id):
                    validated_cves.append(cve)
                else:
                    logger.warning(f"Invalid CVE format filtered out: {cve.cve_id}")
            
            return ExtractionResult(
                threat_actors=result.threat_actors,
                cves=validated_cves
            )
            
        except Exception as primary_error:
            logger.warning(f"Primary model failed: {str(primary_error)}")
            
            # Try fallback to gemini-1.5-pro
            max_fallback_chars = 800000  # ~200K tokens
            truncated_text = text[:max_fallback_chars] if len(text) > max_fallback_chars else text
            
            fallback_model = ChatGoogleGenerativeAI(
                model="gemini-1.5-pro",
                google_api_key=settings.gemini_api_key,
                temperature=0.1
            )
            
            fallback_chain = prompt_template | fallback_model | parser
            result = fallback_chain.invoke({"text": truncated_text})
            
            # Validate CVE formats for fallback too
            validated_cves = []
            for cve in result.cves:
                if _is_valid_cve_format(cve.cve_id):
                    validated_cves.append(cve)
                else:
                    logger.warning(f"Invalid CVE format filtered out: {cve.cve_id}")
            
            return ExtractionResult(
                threat_actors=result.threat_actors,
                cves=validated_cves
            )
            
    except Exception as e:
        logger.error(f"Both AI models failed: {str(e)}")
        return ExtractionResult(threat_actors=[], cves=[])