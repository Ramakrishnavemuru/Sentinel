"""Local PDF extraction, page-aware indexing, and cited passage retrieval."""
from __future__ import annotations

import hashlib
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from uuid import NAMESPACE_URL, uuid5

import pymupdf
from weaviate.classes.config import Configure, DataType, Property
from weaviate.classes.query import Filter, MetadataQuery

from app.config import get_settings
from app.models.schemas import PDFCitation, PDFDocument
from app.services import run_store, weaviate_client
from app.services.embedder import embed_text, embed_texts

MAX_PDF_BYTES = 20 * 1024 * 1024
MAX_PAGES = 60
MAX_CHUNKS = 600
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
DATE_RE = re.compile(r"\b(?:published|publication date|release date)\s*[:\-]\s*(20\d{2}-\d{2}-\d{2})\b", re.I)
VENDOR_RE = re.compile(r"\bvendor\s*[:\-]\s*([^\n]{2,100})", re.I)
FIX_RE = re.compile(r"\b(?:fixed|patched|resolved)\s+(?:in|by)\s+(?:version\s*)?v?(\d+(?:\.\d+){1,3})\b", re.I)
CVSS_RE = re.compile(r"\bCVSS(?:\s+v?[34](?:\.\d)?)?\s*(?:base\s+)?score\s*[:=]?\s*(\d{1,2}(?:\.\d)?)\b|\bCVSS\s*[:=]\s*(\d{1,2}(?:\.\d)?)\b", re.I)
SEVERITY_RE = re.compile(r"\bseverity\s*[:=]\s*(CRITICAL|HIGH|MEDIUM|LOW)\b", re.I)


class PDFProcessingError(ValueError):
    pass


def pdf_path(document_id: str) -> Path:
    return Path(get_settings().pdf_upload_dir) / f"{document_id}.pdf"


def _ids(text: str) -> list[str]:
    return sorted({value.upper() for value in CVE_RE.findall(text)})


def _clean_text(text: str) -> str:
    text = text.replace("\x00", " ").replace("\r", "\n")
    return re.sub(r"[ \t]+", " ", text).strip()


def _extract_pages(data: bytes) -> tuple[list[str], int]:
    if len(data) > MAX_PDF_BYTES:
        raise PDFProcessingError("PDF exceeds the 20 MB upload limit")
    if not data.startswith(b"%PDF-"):
        raise PDFProcessingError("The selected file is not a PDF")
    try:
        document = pymupdf.open(stream=data, filetype="pdf")
    except Exception as exc:
        raise PDFProcessingError("The PDF could not be opened") from exc
    try:
        if document.is_encrypted:
            raise PDFProcessingError("Password-protected PDFs are not supported")
        if not 1 <= document.page_count <= MAX_PAGES:
            raise PDFProcessingError(f"PDFs must contain 1 to {MAX_PAGES} pages")
        pages: list[str] = []
        ocr_pages = 0
        for page in document:
            text = _clean_text(page.get_text("text", sort=True))
            if len(re.sub(r"\W", "", text)) < 40 and (page.get_images() or page.get_drawings()):
                try:
                    textpage = page.get_textpage_ocr(language="eng", dpi=150, full=True)
                    text = _clean_text(page.get_text("text", textpage=textpage))
                except Exception as exc:
                    raise PDFProcessingError("OCR failed. Install English Tesseract language data and retry") from exc
                ocr_pages += 1
            pages.append(text)
        if not any(len(page) >= 30 for page in pages):
            raise PDFProcessingError("No readable text was found, including after OCR")
        return pages, ocr_pages
    finally:
        document.close()


def _heading(paragraph: str) -> bool:
    first = paragraph.strip().splitlines()[0] if paragraph.strip() else ""
    return bool(first and len(first) <= 110 and (CVE_RE.fullmatch(first) or first.endswith(":") or
        (first.isupper() and len(first) > 5)))


def _split_long(text: str, limit: int = 1000) -> list[str]:
    if len(text) <= limit:
        return [text]
    words = text.split()
    pieces: list[str] = []
    current: list[str] = []
    length = 0
    for word in words:
        if current and length + len(word) + 1 > limit:
            pieces.append(" ".join(current))
            current = current[-18:]
            length = sum(len(value) + 1 for value in current)
        current.append(word)
        length += len(word) + 1
    if current:
        pieces.append(" ".join(current))
    return pieces


def _chunk_pages(pages: list[str], document_ids: list[str]) -> list[dict]:
    chunks: list[dict] = []
    carried: list[str] = document_ids if len(document_ids) == 1 else []
    for page_number, text in enumerate(pages, 1):
        page_ids = _ids(text)
        if len(page_ids) == 1:
            carried = page_ids
        paragraphs = [part.strip() for part in re.split(r"\n\s*\n", text) if part.strip()]
        heading = ""
        current = ""

        def add(chunk_text: str):
            if len(chunk_text.strip()) < 25:
                return
            ids = _ids(chunk_text) or (page_ids if len(page_ids) == 1 else carried)
            chunks.append({"page_number": page_number, "heading": heading,
                "text": chunk_text.strip(), "cve_ids": ids, "chunk_index": len(chunks)})

        for paragraph in paragraphs:
            if _heading(paragraph):
                if current:
                    add(current)
                    current = ""
                heading = paragraph.splitlines()[0][:110]
            paragraph_ids = _ids(paragraph)
            if len(paragraph_ids) == 1:
                carried = paragraph_ids
            elif len(paragraph_ids) > 1:
                carried = []
            for piece in _split_long(paragraph):
                proposed = f"{current}\n\n{piece}" if current else piece
                if len(proposed) > 1050 and current:
                    add(current)
                    current = piece
                else:
                    current = proposed
        if current:
            add(current)
    if not chunks:
        raise PDFProcessingError("No usable passages could be extracted")
    if len(chunks) > MAX_CHUNKS:
        raise PDFProcessingError(f"PDF exceeds the {MAX_CHUNKS} passage limit")
    return chunks


def ensure_collection(client):
    name = get_settings().pdf_collection
    if client.collections.exists(name):
        return client.collections.get(name)
    return client.collections.create(name=name, description="Page-aware passages from user-uploaded CVE PDFs",
        vectorizer_config=Configure.Vectorizer.none(), properties=[
            Property(name="document_id", data_type=DataType.TEXT),
            Property(name="document_name", data_type=DataType.TEXT),
            Property(name="page_number", data_type=DataType.INT),
            Property(name="chunk_index", data_type=DataType.INT),
            Property(name="heading", data_type=DataType.TEXT),
            Property(name="text", data_type=DataType.TEXT),
            Property(name="cve_ids", data_type=DataType.TEXT_ARRAY),
            Property(name="vendor", data_type=DataType.TEXT),
            Property(name="publication_date", data_type=DataType.TEXT),
            Property(name="source_url", data_type=DataType.TEXT),
        ])


def index_pdf(data: bytes, filename: str, *, source_url: str | None = None,
              vendor: str | None = None, publication_date: str | None = None) -> tuple[PDFDocument, bool]:
    document_id = hashlib.sha256(data).hexdigest()
    existing = run_store.get_pdf_document(document_id)
    if existing:
        return existing, True
    filename = Path(filename).name[:160] or "document.pdf"
    if not filename.lower().endswith(".pdf"):
        raise PDFProcessingError("The filename must end in .pdf")
    if source_url:
        parsed = urlparse(source_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise PDFProcessingError("Source URL must start with https:// or http://")
    if publication_date:
        try:
            datetime.strptime(publication_date, "%Y-%m-%d")
        except ValueError as exc:
            raise PDFProcessingError("Publication date must be YYYY-MM-DD") from exc
    pages, ocr_pages = _extract_pages(data)
    all_text = "\n".join(pages)
    cve_ids = _ids(all_text + " " + filename)
    vendor = (vendor or (VENDOR_RE.search(all_text[:5000]).group(1).strip() if VENDOR_RE.search(all_text[:5000]) else None))
    publication_date = publication_date or (DATE_RE.search(all_text[:5000]).group(1) if DATE_RE.search(all_text[:5000]) else None)
    chunks = _chunk_pages(pages, cve_ids)
    vectors = embed_texts([f"{', '.join(chunk['cve_ids'])} {chunk['heading']} {chunk['text']}" for chunk in chunks])
    client = weaviate_client.connect()
    try:
        collection = ensure_collection(client)
        # A retry after an interrupted upload starts with a clean passage set.
        collection.data.delete_many(where=Filter.by_property("document_id").equal(document_id))
        with collection.batch.dynamic() as batch:
            for chunk, vector in zip(chunks, vectors):
                properties = {**chunk, "document_id": document_id, "document_name": filename,
                    "vendor": vendor or "", "publication_date": publication_date or "",
                    "source_url": source_url or ""}
                batch.add_object(properties=properties, vector=vector,
                    uuid=uuid5(NAMESPACE_URL, f"pdf:{document_id}:{chunk['chunk_index']}"))
        if collection.batch.failed_objects:
            raise RuntimeError(f"Weaviate rejected {len(collection.batch.failed_objects)} PDF passages")
    finally:
        client.close()
    path = pdf_path(document_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    try:
        temporary.write_bytes(data)
        os.replace(temporary, path)
        document = PDFDocument(document_id=document_id, filename=filename, source_url=source_url,
            vendor=vendor, publication_date=publication_date, cve_ids=cve_ids, pages=len(pages),
            chunks=len(chunks), ocr_pages=ocr_pages, created_at=datetime.now(timezone.utc).isoformat())
        run_store.add_pdf_document(document)
        return document, False
    except Exception:
        temporary.unlink(missing_ok=True)
        path.unlink(missing_ok=True)
        raise


def search_pdf(query: str, cve_ids: list[str], limit: int = 6) -> list[dict]:
    if not run_store.count_pdf_documents():
        return []
    client = weaviate_client.connect()
    try:
        collection = ensure_collection(client)
        matches = []
        filters = Filter.by_property("cve_ids").contains_any([value.upper() for value in cve_ids]) if cve_ids else None
        if filters is not None:
            matches.extend(collection.query.fetch_objects(filters=filters, limit=limit).objects)
        vector = embed_text(query)
        matches.extend(collection.query.near_vector(near_vector=vector, filters=filters, limit=limit,
            return_metadata=MetadataQuery(distance=True)).objects)
        unique: dict[tuple[str, int], dict] = {}
        for item in matches:
            props = dict(item.properties)
            key = (props.get("document_id", ""), int(props.get("chunk_index", 0)))
            unique.setdefault(key, props)
        return list(unique.values())[:limit]
    finally:
        client.close()


def delete_pdf(document_id: str) -> bool:
    if not run_store.get_pdf_document(document_id):
        return False
    client = weaviate_client.connect()
    try:
        ensure_collection(client).data.delete_many(where=Filter.by_property("document_id").equal(document_id))
    finally:
        client.close()
    pdf_path(document_id).unlink(missing_ok=True)
    run_store.delete_pdf_document(document_id)
    return True


def citations_for(chunks: list[dict]) -> list[PDFCitation]:
    return [PDFCitation(label=f"PDF{i}", document_id=chunk["document_id"],
        document_name=chunk["document_name"], page_number=int(chunk["page_number"]),
        heading=chunk.get("heading") or None, excerpt=chunk["text"][:450],
        cve_ids=chunk.get("cve_ids") or [], source_url=chunk.get("source_url") or None,
        file_url=f"/api/documents/{chunk['document_id']}/file#page={chunk['page_number']}")
        for i, chunk in enumerate(chunks[:6], 1)]


def evidence_conflicts(chunks: list[dict], records: list[dict], patches: dict[str, dict]) -> list[str]:
    known = {record.get("cve_id", "").upper(): record for record in records}
    warnings: list[str] = []
    for citation, chunk in zip(citations_for(chunks), chunks):
        text = chunk["text"]
        if len(citation.cve_ids) != 1:
            continue
        cve_id = citation.cve_ids[0]
        official = known.get(cve_id)
        severity = SEVERITY_RE.search(text)
        if official and severity and official.get("severity") in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            pdf_severity = severity.group(1).upper()
            if pdf_severity != official["severity"]:
                warnings.append(f"{citation.label} ({citation.document_name}, p. {citation.page_number}) labels {cve_id} {pdf_severity}; NVD lists {official['severity']}.")
        score = CVSS_RE.search(text)
        if official and score and official.get("cvss_score") is not None:
            pdf_score = float(score.group(1) or score.group(2))
            nvd_score = float(official["cvss_score"])
            if 0 <= pdf_score <= 10 and abs(pdf_score - nvd_score) >= 0.1:
                warnings.append(f"{citation.label} ({citation.document_name}, p. {citation.page_number}) states CVSS {pdf_score:g}; NVD lists {nvd_score:g} for {cve_id}.")
        fixed = FIX_RE.search(text)
        verified = (patches.get(cve_id) or {}).get("fixed_versions") or []
        if fixed and verified and fixed.group(1) not in verified:
            warnings.append(f"{citation.label} ({citation.document_name}, p. {citation.page_number}) names fixed version {fixed.group(1)}; official patch evidence lists {', '.join(verified)} for {cve_id}. Check the release branch and advisory dates.")
    return list(dict.fromkeys(warnings))[:6]
