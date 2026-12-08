from __future__ import annotations

from typing import Any, List, Literal, Optional

from pydantic import BaseModel, Field


Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"]


class QueryRequest(BaseModel):
    query: str = Field(..., min_length=3, max_length=1000, description="Natural-language CVE question")
    top_k: int = Field(5, ge=1, le=50)
    severity_filter: Optional[Severity] = None


class CVEResult(BaseModel):
    cve_id: str
    description: str
    cvss_score: Optional[float] = None
    severity: Severity = "UNKNOWN"
    affected_software: List[str] = Field(default_factory=list)
    published_date: Optional[str] = None
    mitigation: Optional[str] = None
    references: List[str] = Field(default_factory=list)
    patch: Optional["PatchIntelligence"] = None
    version_applicability: Optional[Literal["affected", "not_affected", "unknown"]] = None


class QueryResponse(BaseModel):
    query: str
    results: List[CVEResult]
    summary: str
    agent_steps: List[str]
    run_id: Optional[str] = None
    partial: bool = False
    plan: List[str] = Field(default_factory=list)
    citations: List["PDFCitation"] = Field(default_factory=list)
    conflicts: List[str] = Field(default_factory=list)


class PDFCitation(BaseModel):
    label: str
    document_id: str
    document_name: str
    page_number: int
    heading: Optional[str] = None
    excerpt: str
    cve_ids: List[str] = Field(default_factory=list)
    source_url: Optional[str] = None
    file_url: str


class PDFDocument(BaseModel):
    document_id: str
    filename: str
    source_url: Optional[str] = None
    vendor: Optional[str] = None
    publication_date: Optional[str] = None
    cve_ids: List[str] = Field(default_factory=list)
    pages: int
    chunks: int
    ocr_pages: int
    created_at: str


class PDFUploadResponse(BaseModel):
    document: PDFDocument
    already_indexed: bool = False


class PatchIntelligence(BaseModel):
    cve_id: str
    vendor: Optional[str] = None
    product: Optional[str] = None
    affected_versions: List[str] = Field(default_factory=list)
    fixed_versions: List[str] = Field(default_factory=list)
    patch_available: Optional[bool] = None
    verification_status: Literal["verified_official_patch", "verified_fixed_version", "official_workaround", "unverified", "unavailable"] = "unavailable"
    official_advisory_url: Optional[str] = None
    workarounds: List[str] = Field(default_factory=list)
    recommended_action: str = "Check the official vendor advisory for an applicable remediation."
    sources: List[str] = Field(default_factory=list)
    checked_at: Optional[str] = None
    kev: bool = False
    priority: Literal["urgent", "high", "standard"] = "standard"


class CVEPage(BaseModel):
    items: List[CVEResult]
    total: int
    page: int
    page_size: int


class OverviewResponse(BaseModel):
    total: int
    severity: dict[str, int]
    recent: List[CVEResult]
    ingestion_status: str
    last_ingested_at: Optional[str] = None


class TrendPoint(BaseModel):
    date: str
    count: int


class SettingsResponse(BaseModel):
    llm_provider: Literal["anthropic", "openai", "groq"]
    default_top_k: int = 5
    default_severity: Optional[Severity] = None
    ingest_limit: int = 50
    ingest_days_back: int = 30
    api_connected: bool = True
    llm_configured: bool = False


class SettingsUpdate(BaseModel):
    llm_provider: Optional[Literal["anthropic", "openai", "groq"]] = None
    default_top_k: Optional[int] = Field(None, ge=1, le=50)
    default_severity: Optional[Severity] = None
    ingest_limit: Optional[int] = Field(None, ge=1, le=2000)
    ingest_days_back: Optional[int] = Field(None, ge=1, le=120)


class AgentRun(BaseModel):
    run_id: str
    query: str
    status: str
    started_at: str
    completed_at: Optional[str] = None
    duration_ms: Optional[int] = None
    plan: List[str] = Field(default_factory=list)
    tools: List[dict[str, Any]] = Field(default_factory=list)
    result_count: int = 0
    error: Optional[str] = None


class IngestRequest(BaseModel):
    limit: int = Field(50, ge=1, le=2000)
    severity: Optional[Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]] = None
    days_back: int = Field(30, ge=1, le=120)


class IngestResponse(BaseModel):
    ingested: int
    skipped: int
    total_in_db: int


class HealthResponse(BaseModel):
    status: str
    weaviate: str
    cves_indexed: int


CVEResult.model_rebuild()
QueryResponse.model_rebuild()
