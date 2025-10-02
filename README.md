# PDF Threat Intelligence Extraction Service

An AI-powered FastAPI microservice that extracts threat actors and CVEs (Common Vulnerabilities and Exposures) from PDF threat intelligence r### AI Integrationports using Google Gemini AI with LangChain integration.

## Configuration

This service processes PDF threat intelligence reports and automatically extracts structured data about:
- **Threat Actors**: Specific named APT groups, ransomware groups, and other identifiable cybersecurity threat entities
- **CVEs**: Common Vulnerabilities and Exposures with descriptions and optional severity ratings

### Key Features

- **Advanced AI Processing**: Google Gemini 2.0 Flash Experimental with fallback to Gemini 1.5 Pro
- **Smart Text Chunking**: Automatically handles large documents by splitting into manageable chunks
- **LangChain Integration**: Structured output parsing with guaranteed JSON formatting
- **Precision Filtering**: Excludes generic terms, country names, and non-cyber threat groups
- **Background Processing**: Async PDF processing with real-time status updates
- **Cascade Deletion**: Automatic cleanup of related data when documents are deleted

### End-to-End Workflow

1. **Upload PDF** → Service receives threat intelligence report in PDF format
2. **Extract Text** → Parse and extract text content from PDFs using pypdf
3. **Smart Chunking** → Large documents automatically split into optimal-sized chunks
4. **AI Analysis** → Google Gemini AI identifies and structures threat actors and CVEs
5. **Result Merging** → Chunk results combined and deduplicated
6. **Store Data** → Save results in SQLite database with proper relationships
7. **Query API** → REST endpoints to search and retrieve extracted threat intelligence




## Quick Start Testing

### Prerequisites

- Python 3.8+
- Google Gemini API key (required for AI extraction)

### Installation & Setup

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd pdf-threat-intel-service
   ```

2. **Create virtual environment**
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Set up environment variables**
   ```bash
   cp .env.example .env
   # Edit .env file and add your Google Gemini API key
   # GEMINI_API_KEY=your_google_gemini_api_key_here
   ```

5. **Run the service**
   ```bash
   uvicorn app.main:app --reload
   ```

The service will be available at `http://localhost:8000`

## Database Schema

The service uses SQLite with three main tables:

```sql
-- PDF documents table
pdf_documents (
  id UUID PRIMARY KEY,
  filename TEXT,
  uploaded_at TIMESTAMP,
  processed_at TIMESTAMP
)

-- Threat actors table
threat_actors (
  id UUID PRIMARY KEY,
  pdf_id UUID FOREIGN KEY,
  name TEXT,
  aliases JSON,
  description TEXT,
  extracted_at TIMESTAMP
)

-- CVEs table
cves (
  id UUID PRIMARY KEY,
  pdf_id UUID FOREIGN KEY,
  cve_id TEXT,
  description TEXT,
  severity TEXT,
  extracted_at TIMESTAMP
)
```

## API Endpoints

### Core Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/documents/upload` | Upload PDF for processing |
| `GET` | `/api/documents` | List all documents |
| `GET` | `/api/documents/{id}` | Get document details |
| `GET` | `/api/documents/{id}/status` | Get processing status |
| `DELETE` | `/api/documents/{id}` | Delete document |

### Threat Intelligence Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/threat-actors/` | List threat actors |
| `GET` | `/api/threat-actors/search` | Search threat actors |
| `GET` | `/api/cves/` | List CVEs |
| `GET` | `/api/cves/search` | Search CVEs |
| `GET` | `/api/cves/severity/{severity}` | Filter CVEs by severity |

### Postman Collection

**Interactive API Testing & Documentation:**

**[Access Postman Workspace](https://crimson-comet-187369.postman.co/workspace/New-Team-Workspace~ae35b66a-97c7-4f46-bf6a-8b104d5349f2/collection/17844724-7927309a-4ca5-4cef-8a86-f517be242357?action=share&creator=17844724)**





### Usage Testing

**First Time Users - Start Here:**

1. **Access Interactive API Docs:**
   ```
   http://localhost:8000/docs
   ```

2. **Upload a PDF for Testing:**
   - Go to `/api/documents/upload` endpoint in the docs
   - Click "Try it out" 
   - Upload a threat intelligence PDF file
   - Execute the request

3. **View Processing Results in Logs:**
   - Check your terminal/console where the service is running
   - Look for extraction results showing:
     - Number of threat actors found
     - Number of CVEs discovered
     - Processing status and token usage

4. **Query the Results:**
   - Use `/api/threat-actors/` to see extracted threat actors
   - Use `/api/cves/` to see discovered CVEs
   - Use `/api/documents/{id}/status` to check processing status

### Example Usage (Advanced)

**Upload a PDF:**
```bash
curl -X POST "http://localhost:8000/api/documents/upload" \
     -H "accept: application/json" \
     -H "Content-Type: multipart/form-data" \
     -F "file=@threat_report.pdf"
```

**Get threat actors:**
```bash
curl -X GET "http://localhost:8000/api/threat-actors/" \
     -H "accept: application/json"
```

**Search CVEs:**
```bash
curl -X GET "http://localhost:8000/api/cves/search?cve_id=CVE-2023" \
     -H "accept: application/json"
```

## AI Integration

### Google Gemini + LangChain Architecture

The service uses Google Gemini AI with LangChain for structured, reliable extraction:

- **Primary Model**: Gemini 2.0 Flash Experimental (~1M token limit)
- **Fallback Model**: Gemini 1.5 Pro (~2M token limit)
- **Structured Output**: LangChain PydanticOutputParser ensures valid JSON
- **Smart Processing**: Automatic text chunking for large documents
- **Cost Efficient**: Single API call per chunk with optimal token usage

### Token Management

| Document Size | Processing Method | Token Limit |
|--------------|------------------|-------------|
| < 262K tokens | Single chunk | Direct processing |
| > 262K tokens | Multi-chunk | 250K tokens per chunk |
| Fallback mode | Truncated | 200K tokens max |



### CVE Severity Guidelines

**Important Note**: CVE severity assignments are flexible and not strictly enforced due to domain complexity. The AI will attempt to assign severity levels (Critical, High, Medium, Low, None) based on context, but these can be updated by cybersecurity domain experts post-extraction.

**Severity Flexibility Rationale:**
- Severity assessment requires deep cybersecurity domain knowledge
- Context-dependent factors affect actual impact
- Expert review recommended for production use
- System designed to be easily updated with expert input





### Manual Testing

1. **Start the service:**
   ```bash
   uvicorn app.main:app --reload
   ```

2. **Access interactive API docs:**
   ```
   http://localhost:8000/docs
   ```

3. **Test file upload:**
   - Use the `/api/documents/upload` endpoint
   - Upload a sample PDF threat intelligence report
   - Check processing status via `/api/documents/{id}/status`

4. **Query extracted data:**
   - List threat actors: `/api/threat-actors/`
   - List CVEs: `/api/cves/`
   - Search functionality: Use search endpoints

##  Project Structure

```
pdf-threat-intel-service/
├── app/
│   ├── __init__.py
│   ├── main.py              # FastAPI application
│   ├── config.py            # Configuration settings
│   ├── database.py          # Database setup
│   ├── models/
│   │   ├── __init__.py
│   │   ├── models.py        # SQLAlchemy models
│   │   └── schemas.py       # Pydantic schemas
│   ├── services/
│   │   ├── __init__.py
│   │   ├── pdf_processor.py # PDF text extraction
│   │   ├── ai_extractor.py  # AI-powered extraction
│   │   └── database_service.py # Database operations
│   └── api/
│       ├── __init__.py
│       ├── documents.py     # Document endpoints
│       ├── threat_actors.py # Threat actor endpoints
│       └── cves.py          # CVE endpoints
├── tests/
│   ├── conftest.py          # Test configuration
│   ├── test_api.py          # API tests
│   ├── test_database.py     # Database tests
│   ├── test_pdf_processor.py # PDF processing tests
│   └── test_ai_extractor.py # AI extraction tests
├── uploads/                 # Uploaded PDF storage
├── requirements.txt         # Python dependencies
├── .env.example            # Environment variables template
├── .gitignore              # Git ignore rules
└── README.md               # This file
```

##  Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `GEMINI_API_KEY` | Google Gemini API key for AI extraction | None (Required) |
| `DATABASE_URL` | Database connection URL | `sqlite:///./threat_intel.db` |







