import asyncio
from types import SimpleNamespace

import httpx
import pymupdf

from app.agent import graph
from app.main import app
from app.models.schemas import PDFDocument
from app.services import pdf_documents as pdf, run_store


def _sample_pdf() -> bytes:
    document = pymupdf.open()
    first = document.new_page()
    first.insert_text((60, 70), "CVE-2026-12345\nVendor: Example Corp\nPublished: 2026-11-01\nSeverity: CRITICAL\nCVSS score: 9.8\nFixed in version 2.0.1")
    second = document.new_page()
    second.insert_text((60, 70), "CVE-2026-12345\nAdditional mitigation: disable the vulnerable management endpoint until patched.")
    data = document.tobytes()
    document.close()
    return data


def test_pdf_extraction_chunks_and_discrepancies():
    pages, ocr_pages = pdf._extract_pages(_sample_pdf())
    assert len(pages) == 2 and ocr_pages == 0
    chunks = pdf._chunk_pages(pages, ["CVE-2026-12345"])
    assert {chunk["page_number"] for chunk in chunks} == {1, 2}
    assert all(chunk["cve_ids"] == ["CVE-2026-12345"] for chunk in chunks)
    for chunk in chunks:
        chunk.update(document_id="a" * 64, document_name="vendor.pdf")
    citations = pdf.citations_for(chunks)
    assert citations[0].file_url.endswith("/file#page=1")
    conflicts = pdf.evidence_conflicts(chunks,
        [{"cve_id":"CVE-2026-12345","cvss_score":7.5,"severity":"HIGH"}],
        {"CVE-2026-12345":{"fixed_versions":["2.0.3"]}})
    assert any("CVSS 9.8" in item and "NVD lists 7.5" in item for item in conflicts)
    assert any("CRITICAL" in item and "NVD lists HIGH" in item for item in conflicts)
    assert any("fixed version 2.0.1" in item and "2.0.3" in item for item in conflicts)


def test_scanned_page_uses_ocr(monkeypatch):
    class FakePage:
        def get_images(self): return ["scan"]
        def get_text(self, *args, **kwargs):
            return "CVE-2026-12345. A scanned advisory with sufficient text." if kwargs.get("textpage") else ""
        def get_textpage_ocr(self, **kwargs):
            assert kwargs["language"] == "eng" and kwargs["full"] is True
            return object()
    class FakeDocument:
        is_encrypted = False
        page_count = 1
        def __iter__(self): return iter([FakePage()])
        def close(self): pass
    monkeypatch.setattr(pdf.pymupdf, "open", lambda **kwargs: FakeDocument())
    pages, count = pdf._extract_pages(b"%PDF-fake")
    assert count == 1 and "CVE-2026-12345" in pages[0]


def test_pdf_tool_passages_reach_validated_response(monkeypatch, tmp_path):
    monkeypatch.setattr(run_store,"get_settings",lambda:SimpleNamespace(run_db_path=str(tmp_path/"runs.db")))
    run_store.init()
    doc = PDFDocument(document_id="a"*64, filename="vendor.pdf", cve_ids=["CVE-2026-12345"],
        pages=1, chunks=1, ocr_pages=0, created_at="2026-11-08T00:00:00Z")
    run_store.add_pdf_document(doc)
    async def no_model(query): return None
    monkeypatch.setattr(graph,"_model_plan",no_model)
    monkeypatch.setattr(graph,"get_settings",lambda:SimpleNamespace(max_tool_calls=8))
    run_id=run_store.create_run("Investigate CVE-2026-12345")
    plan=asyncio.run(graph.planner({"query":"Investigate CVE-2026-12345","run_id":run_id}))
    assert plan["plan"][1] == "pdf_retrieval"
    passage={"document_id":"a"*64,"document_name":"vendor.pdf","page_number":1,"chunk_index":0,
        "heading":"CVE-2026-12345","text":"CVE-2026-12345 fixed in version 2.0.1.","cve_ids":["CVE-2026-12345"]}
    monkeypatch.setattr(pdf,"search_pdf",lambda *args,**kwargs:[passage])
    records, patches, detail = asyncio.run(graph._execute_tool("pdf_retrieval",
        {"query":"Investigate CVE-2026-12345","parsed_intent":{"cve_ids":["CVE-2026-12345"]}}))
    assert detail["_pdf_chunks"] == [passage]
    result=asyncio.run(graph.response_validator({"query":"Investigate CVE-2026-12345","run_id":run_id,
        "started_at":__import__("time").monotonic(),"summary":"See [PDF1] for CVE-2026-12345.",
        "records":[],"patches":{},"pdf_chunks":[passage]}))
    assert result["final_response"]["citations"][0]["page_number"] == 1
    assert "PDF1" in result["final_response"]["summary"]


def test_pdf_upload_endpoint_uses_multipart(monkeypatch, tmp_path):
    monkeypatch.setattr(run_store,"get_settings",lambda:SimpleNamespace(run_db_path=str(tmp_path/"runs.db")))
    run_store.init()
    document=PDFDocument(document_id="b"*64, filename="report.pdf", cve_ids=["CVE-2026-12345"],
        pages=2, chunks=3, ocr_pages=1, created_at="2026-11-08T00:00:00Z")
    def fake_index(data, filename, **metadata):
        assert data.startswith(b"%PDF-") and filename == "report.pdf"
        assert metadata["vendor"] == "Example Corp"
        return document, False
    monkeypatch.setattr("app.main.index_pdf",fake_index)
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="http://test") as client:
            response=await client.post("/documents/upload",files={"file":("report.pdf",b"%PDF-test","application/pdf")},data={"vendor":"Example Corp"})
            assert response.status_code == 200
            assert response.json()["document"]["ocr_pages"] == 1
    asyncio.run(run())
