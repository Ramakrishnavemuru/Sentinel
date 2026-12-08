"""FastAPI surface for ingestion, investigation, exploration, and analytics."""
from __future__ import annotations

import asyncio
import json
import logging
import re
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse

from app.agent.graph import build_agent, investigate
from app.config import get_settings
from app.models.schemas import (AgentRun, CVEPage, CVEResult, HealthResponse, IngestRequest,
    IngestResponse, OverviewResponse, PatchIntelligence, PDFDocument, PDFUploadResponse, QueryRequest, QueryResponse,
    SettingsResponse, SettingsUpdate, TrendPoint)
from app.services import run_store, weaviate_client
from app.services.nvd_client import fetch_cves
from app.services.pdf_documents import MAX_PDF_BYTES, PDFProcessingError, delete_pdf, ensure_collection as ensure_pdf_collection, index_pdf, pdf_path
from app.services.patch_intelligence import CVE_RE, lookup_patch

logger = logging.getLogger(__name__)

@asynccontextmanager
async def lifespan(app: FastAPI):
    run_store.init()
    build_agent()
    client = await asyncio.to_thread(weaviate_client.connect)
    try:
        await asyncio.to_thread(weaviate_client.ensure_schema,client)
        await asyncio.to_thread(ensure_pdf_collection,client)
    finally: client.close()
    yield

app = FastAPI(title="CVE Vulnerability Intelligence Platform",version="2.0.0",lifespan=lifespan)
app.add_middleware(CORSMiddleware,allow_origins=[x.strip() for x in get_settings().cors_origins.split(",") if x.strip()],
    allow_credentials=False,allow_methods=["GET","POST","PATCH","DELETE"],allow_headers=["Content-Type"])

def _with_client(fn):
    client = weaviate_client.connect()
    try: return fn(client)
    finally: client.close()

def _record(rec: dict) -> CVEResult:
    return CVEResult(cve_id=rec.get("cve_id", ""),description=rec.get("description") or "",
        cvss_score=rec.get("cvss_score"),severity=rec.get("severity") or "UNKNOWN",
        affected_software=rec.get("affected_software") or [],published_date=(rec.get("published_date") or "")[:10] or None,
        references=rec.get("references") or [],mitigation="Check official advisories for an applicable fix.")

@app.get("/health",response_model=HealthResponse)
async def health():
    try:
        count,ready = await asyncio.to_thread(_with_client,lambda c:(weaviate_client.count_objects(c),c.is_ready()))
        return HealthResponse(status="ok",weaviate="connected" if ready else "unready",cves_indexed=count)
    except Exception as exc:
        logger.warning("Weaviate health check failed: %s",type(exc).__name__)
        raise HTTPException(status_code=503,detail="Weaviate unavailable") from exc

@app.post("/query",response_model=QueryResponse)
async def query(req: QueryRequest):
    try: return await investigate(req.query,req.top_k,req.severity_filter)
    except TimeoutError as exc: raise HTTPException(504,"Investigation timed out") from exc
    except Exception as exc:
        logger.exception("Investigation failed")
        raise HTTPException(502,"Investigation failed") from exc

def _sse(kind: str,payload: dict):
    data = {"type":kind,"timestamp":datetime.now(timezone.utc).isoformat(),**payload}
    return f"event: {kind}\ndata: {json.dumps(data,default=str)}\n\n"

@app.post("/query/stream",summary="Stream agent progress and genuine provider token chunks over SSE")
async def query_stream(req: QueryRequest,request: Request):
    run_id = run_store.create_run(req.query)
    async def events():
        queue: asyncio.Queue[tuple[str,dict]] = asyncio.Queue()
        async def emit(kind: str,payload: dict): await queue.put((kind,payload))
        async def worker():
            try:
                result = await investigate(req.query,req.top_k,req.severity_filter,emit,run_id)
                await emit("agent_completed",{"run_id":run_id,"result":result.model_dump()})
            except asyncio.CancelledError: raise
            except Exception as exc:
                code = "timeout" if isinstance(exc,TimeoutError) else "investigation_failed"
                await emit("error",{"run_id":run_id,"code":code,"message":"Investigation could not be completed."})
        task = asyncio.create_task(worker())
        try:
            yield _sse("agent_started",{"run_id":run_id,"query":req.query})
            while True:
                if await request.is_disconnected():
                    task.cancel()
                    break
                try:
                    kind,payload = await asyncio.wait_for(queue.get(),timeout=0.25)
                    yield _sse(kind,payload)
                except asyncio.TimeoutError:
                    if task.done() and queue.empty(): break
        finally:
            if not task.done():
                task.cancel()
                try: await task
                except asyncio.CancelledError: pass
    return StreamingResponse(events(),media_type="text/event-stream",headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no"})

@app.post("/ingest",response_model=IngestResponse)
async def ingest(req: IngestRequest):
    run_store.set_ingestion("running")
    try:
        records = await fetch_cves(limit=req.limit,severity=req.severity,days_back=req.days_back)
        def write():
            from app.services.embedder import embed_texts
            client = weaviate_client.connect()
            try:
                weaviate_client.ensure_schema(client)
                ids = [r["cve_id"] for r in records if r.get("cve_id")]
                existing = weaviate_client.existing_cve_ids(client,ids)
                fresh = [r for r in records if r.get("cve_id") and r["cve_id"] not in existing]
                vectors = embed_texts([f"{r['cve_id']}: {r.get('description','')}" for r in fresh]) if fresh else []
                inserted = weaviate_client.insert_cves(client,fresh,vectors)
                return IngestResponse(ingested=inserted,skipped=len(records)-len(fresh),total_in_db=weaviate_client.count_objects(client))
            finally: client.close()
        result = await asyncio.to_thread(write)
        run_store.set_ingestion("idle")
        return result
    except Exception as exc:
        run_store.set_ingestion("failed")
        logger.exception("Ingestion failed")
        raise HTTPException(502,"Ingestion failed; check server logs") from exc

@app.post("/documents/upload", response_model=PDFUploadResponse)
async def upload_pdf(file: UploadFile = File(...), source_url: str | None = Form(None),
                     vendor: str | None = Form(None), publication_date: str | None = Form(None)):
    if not file.filename or not file.filename.lower().endswith(".pdf"):
        raise HTTPException(422, "Select a PDF file")
    data = await file.read(MAX_PDF_BYTES + 1)
    await file.close()
    try:
        document, already_indexed = await asyncio.to_thread(index_pdf, data, file.filename,
            source_url=source_url or None, vendor=(vendor or "")[:100] or None,
            publication_date=publication_date or None)
        return PDFUploadResponse(document=document, already_indexed=already_indexed)
    except PDFProcessingError as exc:
        raise HTTPException(422, str(exc)) from exc
    except Exception as exc:
        logger.exception("PDF ingestion failed")
        raise HTTPException(502, "PDF indexing failed; check the server logs") from exc

@app.get("/documents", response_model=list[PDFDocument])
async def documents():
    return await asyncio.to_thread(run_store.list_pdf_documents)

@app.delete("/documents/{document_id}")
async def remove_document(document_id: str):
    if not re.fullmatch(r"[0-9a-f]{64}", document_id):
        raise HTTPException(422, "Invalid document ID")
    if not await asyncio.to_thread(delete_pdf, document_id):
        raise HTTPException(404, "Document not found")
    return {"deleted": True}

@app.get("/documents/{document_id}/file")
async def document_file(document_id: str):
    if not re.fullmatch(r"[0-9a-f]{64}", document_id):
        raise HTTPException(422, "Invalid document ID")
    document = await asyncio.to_thread(run_store.get_pdf_document, document_id)
    path = pdf_path(document_id)
    if not document or not path.is_file():
        raise HTTPException(404, "Document not found")
    return FileResponse(path, media_type="application/pdf", filename=document.filename,
        content_disposition_type="inline")

@app.get("/cves",response_model=CVEPage)
async def cves(page: int = Query(1,ge=1,le=500),page_size: int = Query(20,ge=1,le=100),
    search: str | None = Query(None,max_length=100),product: str | None = Query(None,max_length=100),
    vendor: str | None = Query(None,max_length=100),severity: str | None = Query(None,pattern="^(CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN)$"),
    min_score: float | None = Query(None,ge=0,le=10),max_score: float | None = Query(None,ge=0,le=10),
    published_from: str | None = Query(None,pattern=r"^\d{4}-\d{2}-\d{2}$"),
    published_to: str | None = Query(None,pattern=r"^\d{4}-\d{2}-\d{2}$"),
    sort: str = Query("published_desc",pattern="^(published_desc|published_asc|score_desc|score_asc)$")):
    if min_score is not None and max_score is not None and min_score>max_score: raise HTTPException(422,"min_score exceeds max_score")
    if page * page_size > 10000: raise HTTPException(422,"Pagination exceeds the local Weaviate window")
    try:
        items,total = await asyncio.to_thread(_with_client,lambda c: weaviate_client.list_cves(c,page=page,page_size=page_size,
            search=search,product=product,vendor=vendor,severity=severity,min_score=min_score,max_score=max_score,
            published_from=published_from,published_to=published_to,sort=sort))
        return CVEPage(items=[_record(x) for x in items],total=total,page=page,page_size=page_size)
    except Exception as exc:
        logger.exception("CVE listing failed")
        raise HTTPException(502,"CVE search unavailable") from exc

@app.get("/cves/{cve_id}",response_model=CVEResult)
async def cve_detail(cve_id: str):
    if not CVE_RE.fullmatch(cve_id): raise HTTPException(422,"Invalid CVE ID")
    record = await asyncio.to_thread(_with_client,lambda c:weaviate_client.get_cve(c,cve_id))
    if not record: raise HTTPException(404,"CVE not indexed")
    return _record(record)

@app.get("/patches/{cve_id}",response_model=PatchIntelligence)
async def patch_detail(cve_id: str):
    if not CVE_RE.fullmatch(cve_id): raise HTTPException(422,"Invalid CVE ID")
    record = await asyncio.to_thread(_with_client,lambda c:weaviate_client.get_cve(c,cve_id))
    try: return await lookup_patch(cve_id,record)
    except Exception as exc:
        logger.exception("Patch lookup failed")
        raise HTTPException(502,"Patch sources unavailable") from exc

@app.get("/analytics/overview",response_model=OverviewResponse)
async def overview():
    total,counts,recent = await asyncio.to_thread(_with_client,lambda c:(weaviate_client.count_objects(c),
        weaviate_client.severity_counts(c),weaviate_client.recent_cves(c,8)))
    status = run_store.ingestion()
    return OverviewResponse(total=total,severity=counts,recent=[_record(x) for x in recent],
        ingestion_status=status["status"],last_ingested_at=status["updated_at"])

@app.get("/analytics/trends",response_model=list[TrendPoint])
async def trends(days: int = Query(30,ge=1,le=120)):
    def collect(client):
        coll = weaviate_client.get_collection(client)
        from datetime import timedelta
        start = (datetime.now(timezone.utc)-timedelta(days=days)).date().isoformat()
        from weaviate.classes.query import Filter
        counts = Counter()
        offset = 0
        while offset < 10000:
            page = coll.query.fetch_objects(limit=500,offset=offset,return_properties=["published_date"],
                filters=Filter.by_property("published_date").greater_or_equal(start))
            if not page.objects: break
            counts.update((obj.properties.get("published_date") or "")[:10] for obj in page.objects)
            offset += len(page.objects)
            if len(page.objects)<500: break
        return [TrendPoint(date=day,count=count) for day,count in sorted(counts.items()) if day]
    return await asyncio.to_thread(_with_client,collect)

@app.get("/agent/runs",response_model=list[AgentRun])
async def agent_runs(limit: int = Query(50,ge=1,le=200)):
    return await asyncio.to_thread(run_store.list_runs,limit)

@app.get("/agent/runs/{run_id}",response_model=AgentRun)
async def agent_run(run_id: str):
    row = await asyncio.to_thread(run_store.get_run,run_id)
    if not row: raise HTTPException(404,"Run not found")
    return row

@app.get("/settings",response_model=SettingsResponse)
async def settings(): return run_store.get_preferences()

@app.patch("/settings",response_model=SettingsResponse)
async def update_settings(update: SettingsUpdate): return run_store.update_preferences(update)
