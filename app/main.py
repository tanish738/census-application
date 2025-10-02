import logging
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from app.config import settings
from app.database import engine
from app.models.models import Base
from app.api import documents, threat_actors, cves

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager."""
    # Startup
    logger.info("Starting PDF Threat Intelligence Extraction Service...")
    
    # Create database tables
    Base.metadata.create_all(bind=engine)
    logger.info("Database tables created/verified")
    
    # Verify upload directory exists
    import os
    os.makedirs(settings.upload_dir, exist_ok=True)
    logger.info(f"Upload directory ready: {settings.upload_dir}")
    
    yield
    
    # Shutdown
    logger.info("Shutting down PDF Threat Intelligence Extraction Service...")


app = FastAPI(
    title="PDF Threat Intelligence Extraction Service",
    description="""
    An AI-powered microservice that extracts threat actors and CVEs from PDF threat intelligence reports.
    
    ## Features
    
    * **PDF Upload**: Upload threat intelligence reports in PDF format
    * **AI Extraction**: Automatically extract threat actors and CVEs using AI
    * **Database Storage**: Store extracted data with proper relationships
    * **Search & Query**: Search and filter extracted threat intelligence
    * **Background Processing**: Asynchronous PDF processing
    
    ## Workflow
    
    1. Upload a PDF threat intelligence report
    2. System extracts text content from PDF
    3. AI agent analyzes text and identifies threat actors and CVEs
    4. Structured data is stored in database
    5. Query and search extracted threat intelligence via API
    """,
    version="1.0.0",
    lifespan=lifespan
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify actual origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include API routers
app.include_router(documents.router, prefix="/api/documents", tags=["Documents"])
app.include_router(threat_actors.router, prefix="/api/threat-actors", tags=["Threat Actors"])
app.include_router(cves.router, prefix="/api/cves", tags=["CVEs"])


@app.get("/")
async def root():
    """Root endpoint with service information."""
    return {
        "message": "PDF Threat Intelligence Extraction Service",
        "version": "1.0.0",
        "status": "operational",
        "endpoints": {
            "docs": "/docs",
            "upload": "/api/documents/upload",
            "documents": "/api/documents",
            "threat_actors": "/api/threat-actors",
            "cves": "/api/cves"
        }
    }


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    try:
        # Test database connection
        from app.database import SessionLocal
        db = SessionLocal()
        db.execute("SELECT 1")
        db.close()
        
        return {
            "status": "healthy",
            "database": "connected",
            "service": "operational"
        }
    except Exception as e:
        logger.error(f"Health check failed: {str(e)}")
        raise HTTPException(status_code=503, detail="Service unhealthy")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )