"""Small SQLite store for agent activity and non-secret UI preferences."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from app.config import get_settings
from app.models.schemas import AgentRun, PDFDocument, SettingsResponse, SettingsUpdate

_LOCK = threading.Lock()

def _conn():
    path = Path(get_settings().run_db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, check_same_thread=False)
    db.row_factory = sqlite3.Row
    return db

def init():
    with _LOCK, _conn() as db:
        db.execute("CREATE TABLE IF NOT EXISTS runs (run_id TEXT PRIMARY KEY, query TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT, duration_ms INTEGER, plan TEXT NOT NULL DEFAULT '[]', tools TEXT NOT NULL DEFAULT '[]', result_count INTEGER NOT NULL DEFAULT 0, error TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS preferences (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS ingestion (id INTEGER PRIMARY KEY CHECK(id=1), status TEXT NOT NULL, updated_at TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS pdf_documents (document_id TEXT PRIMARY KEY, filename TEXT NOT NULL, source_url TEXT, vendor TEXT, publication_date TEXT, cve_ids TEXT NOT NULL, pages INTEGER NOT NULL, chunks INTEGER NOT NULL, ocr_pages INTEGER NOT NULL, created_at TEXT NOT NULL)")
        db.execute("INSERT OR IGNORE INTO ingestion(id,status,updated_at) VALUES(1,'idle',?)", (_now(),))

def _now(): return datetime.now(timezone.utc).isoformat()

def create_run(query: str) -> str:
    run_id = str(uuid4())
    with _LOCK, _conn() as db:
        db.execute("INSERT INTO runs(run_id,query,status,started_at) VALUES(?,?,?,?)", (run_id,query,"running",_now()))
    return run_id

def update_run(run_id: str, **fields):
    allowed = {"status","completed_at","duration_ms","plan","tools","result_count","error"}
    fields = {k: json.dumps(v) if k in {"plan","tools"} else v for k,v in fields.items() if k in allowed}
    if not fields: return
    with _LOCK, _conn() as db:
        db.execute("UPDATE runs SET " + ", ".join(f"{key}=?" for key in fields) + " WHERE run_id=?", (*fields.values(),run_id))

def get_run(run_id: str) -> AgentRun | None:
    with _conn() as db: row = db.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
    return _decode(row) if row else None

def list_runs(limit: int = 50) -> list[AgentRun]:
    with _conn() as db: rows = db.execute("SELECT * FROM runs ORDER BY started_at DESC LIMIT ?", (limit,)).fetchall()
    return [_decode(row) for row in rows]

def _decode(row):
    item = dict(row)
    item["plan"] = json.loads(item["plan"])
    item["tools"] = json.loads(item["tools"])
    return AgentRun(**item)

def set_ingestion(status: str):
    with _LOCK, _conn() as db: db.execute("UPDATE ingestion SET status=?,updated_at=? WHERE id=1", (status,_now()))

def ingestion():
    with _conn() as db: row = db.execute("SELECT status,updated_at FROM ingestion WHERE id=1").fetchone()
    return dict(row) if row else {"status":"idle","updated_at":None}

def add_pdf_document(document: PDFDocument):
    item = document.model_dump()
    item["cve_ids"] = json.dumps(item["cve_ids"])
    with _LOCK, _conn() as db:
        db.execute("INSERT INTO pdf_documents(document_id,filename,source_url,vendor,publication_date,cve_ids,pages,chunks,ocr_pages,created_at) VALUES(:document_id,:filename,:source_url,:vendor,:publication_date,:cve_ids,:pages,:chunks,:ocr_pages,:created_at)", item)

def get_pdf_document(document_id: str) -> PDFDocument | None:
    with _conn() as db:
        row = db.execute("SELECT * FROM pdf_documents WHERE document_id=?", (document_id,)).fetchone()
    return PDFDocument(**{**dict(row), "cve_ids": json.loads(row["cve_ids"])}) if row else None

def list_pdf_documents() -> list[PDFDocument]:
    with _conn() as db:
        rows = db.execute("SELECT * FROM pdf_documents ORDER BY created_at DESC LIMIT 200").fetchall()
    return [PDFDocument(**{**dict(row), "cve_ids": json.loads(row["cve_ids"])}) for row in rows]

def count_pdf_documents() -> int:
    with _conn() as db:
        return int(db.execute("SELECT count(*) FROM pdf_documents").fetchone()[0])

def delete_pdf_document(document_id: str):
    with _LOCK, _conn() as db:
        db.execute("DELETE FROM pdf_documents WHERE document_id=?", (document_id,))

def get_preferences() -> SettingsResponse:
    settings = get_settings()
    with _conn() as db: values = {r["key"]: json.loads(r["value"]) for r in db.execute("SELECT key,value FROM preferences")}
    provider = values.get("llm_provider", settings.llm_provider)
    keys = {"openai": settings.openai_api_key, "anthropic": settings.anthropic_api_key,
            "groq": settings.groq_api_key}
    return SettingsResponse(**{**values, "llm_provider": provider,
        "api_connected": True, "llm_configured": bool(keys.get(provider))})

def update_preferences(update: SettingsUpdate) -> SettingsResponse:
    with _LOCK, _conn() as db:
        for key,value in update.model_dump(exclude_unset=True).items():
            db.execute("INSERT OR REPLACE INTO preferences(key,value) VALUES(?,?)", (key,json.dumps(value)))
    return get_preferences()
