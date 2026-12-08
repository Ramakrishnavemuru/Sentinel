import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from app.agent import graph
from app.main import _sse, app
from app.models.schemas import QueryResponse
from app.services import patch_intelligence as patches, run_store
from app.services.version_match import applicability, query_version
from app.services.nvd_client import _parse_cve
from app.services import nvd_client


def test_patch_identity_and_verified_fix(monkeypatch):
    record = {"cve_id":"CVE-2026-103371", "description":"Apache Geode users are recommended to upgrade to version 2.0.3, which fixes the issue.", "references":["https://lists.apache.org/thread/example"], "affected_software":[], "severity":"HIGH"}
    async def fake_get(client,url,params=None):
        if "nvd" in url:
            return {"vulnerabilities":[{"cve":{"id":record["cve_id"],"descriptions":[{"lang":"en","value":record["description"]}],"references":[{"url":record["references"][0]}]}}]}
        if "github.com" in url: return []
        return None
    async def no_kev(cve_id): return None
    monkeypatch.setattr(patches,"_get_json",fake_get)
    monkeypatch.setattr(patches,"lookup_kev",no_kev)
    result=asyncio.run(patches.lookup_patch(record["cve_id"],record))
    assert result.vendor=="Apache"
    assert result.fixed_versions==["2.0.3"]
    assert result.verification_status=="verified_fixed_version"
    assert result.official_advisory_url==record["references"][0]


def test_patch_without_evidence_is_unavailable(monkeypatch):
    async def fake_get(client,url,params=None): return [] if "github.com" in url else None
    async def no_kev(cve_id): return None
    monkeypatch.setattr(patches,"_get_json",fake_get)
    monkeypatch.setattr(patches,"lookup_kev",no_kev)
    result=asyncio.run(patches.lookup_patch("CVE-2024-12345",{"cve_id":"CVE-2024-12345","description":"No fixed version is available.","references":[]}))
    assert result.fixed_versions==[]
    assert result.patch_available is None
    assert result.verification_status=="unavailable"


def test_official_workaround_is_distinguished(monkeypatch):
    async def fake_get(client,url,params=None):
        if "nvd" in url:
            return {"vulnerabilities":[{"cve":{"id":"CVE-2024-12345","descriptions":[{"lang":"en","value":"Apache Geode issue. Workaround: Disable the affected web management module."}],"references":[{"url":"https://lists.apache.org/thread/example"}]}}]}
        return [] if "github.com" in url else None
    async def no_kev(cve_id): return None
    monkeypatch.setattr(patches,"_get_json",fake_get)
    monkeypatch.setattr(patches,"lookup_kev",no_kev)
    result=asyncio.run(patches.lookup_patch("CVE-2024-12345"))
    assert result.verification_status=="official_workaround"
    assert result.patch_available is None
    assert result.workarounds==["Disable the affected web management module."]


def test_version_applicability_is_conservative():
    rec={"description":"This affects Apache Geode from 2.0.0 before 2.0.3.","affected_software":[]}
    assert query_version("Does Apache Geode 2.0.1 have a CVE?")=="2.0.1"
    assert applicability(rec,"2.0.1")=="affected"
    assert applicability(rec,"2.0.3")=="not_affected"
    assert applicability({"description":"Apache Geode issue","affected_software":[]},"2.0.1")=="unknown"
    multiple={"description":"Example", "affected_software":["cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*","cpe:2.3:a:vendor:product:2.0:*:*:*:*:*:*:*"]}
    assert applicability(multiple,"2.0")=="affected"


def test_nvd_parses_cvss_and_cpe_ranges():
    item={"cve":{"id":"CVE-2024-12345","descriptions":[{"lang":"en","value":"Example"}],
        "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]},
        "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":True,"criteria":"cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0","versionEndExcluding":"2.0"}]}]}]}}
    parsed=_parse_cve(item)
    assert parsed["cvss_score"]==9.8 and parsed["severity"]=="CRITICAL"
    assert ">=1.0" in parsed["affected_software"][0] and "<2.0" in parsed["affected_software"][0]


def test_nvd_fetch_retrieves_and_parses(monkeypatch):
    class FakeClient:
        def __init__(self,**kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self,*args): pass
        async def get(self,*args,**kwargs):
            return SimpleNamespace(status_code=200,raise_for_status=lambda:None,json=lambda:{"vulnerabilities":[{"cve":{"id":"CVE-2024-12345","descriptions":[{"lang":"en","value":"Example"}]}}],"totalResults":1})
    monkeypatch.setattr(nvd_client.httpx,"AsyncClient",FakeClient)
    result=asyncio.run(nvd_client.fetch_cves(limit=1,days_back=1))
    assert result[0]["cve_id"]=="CVE-2024-12345"


def test_tool_retries_once_within_budget(monkeypatch,tmp_path):
    monkeypatch.setattr(run_store,"get_settings",lambda:SimpleNamespace(run_db_path=str(tmp_path/"runs.db")))
    run_store.init()
    monkeypatch.setattr(graph,"get_settings",lambda:SimpleNamespace(max_tool_calls=3))
    calls=0
    async def flaky(name,state):
        nonlocal calls
        calls+=1
        if calls==1: raise RuntimeError("temporary")
        return [],{}, {"cve_count":0}
    monkeypatch.setattr(graph,"_execute_tool",flaky)
    run_id=run_store.create_run("test")
    state={"query":"test","run_id":run_id,"pending_tools":["nvd_search"],"tool_calls":0,"tool_results":[],"records":[],"patches":{},"errors":[],"retry_counts":{},"completed_tools":[]}
    first=asyncio.run(graph.tool_executor(state))
    assert first["pending_tools"]==["nvd_search"] and first["retry_counts"]["nvd_search"]==1
    second=asyncio.run(graph.tool_executor({**state,**first}))
    assert second["pending_tools"]==[] and second["tool_calls"]==2


@pytest.mark.parametrize("provider",["openai","anthropic","groq"])
def test_provider_stream_chunks_are_emitted(monkeypatch,provider):
    import openai, anthropic, groq
    monkeypatch.setattr(run_store,"get_preferences",lambda:SimpleNamespace(llm_provider=provider))
    monkeypatch.setattr(graph,"get_settings",lambda:SimpleNamespace(openai_api_key="test",anthropic_api_key="test",groq_api_key="test",openai_model="test",anthropic_model="test",groq_model="test"))
    class Stream:
        def __aiter__(self):
            async def chunks():
                for text in ("first ","second"):
                    yield SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content=text))])
            return chunks()
    class OpenAIClient:
        def __init__(self,**kwargs):
            async def create(**kwargs): return Stream()
            self.chat=SimpleNamespace(completions=SimpleNamespace(create=create))
    class AnthropicStream:
        async def __aenter__(self): return self
        async def __aexit__(self,*args): pass
        @property
        def text_stream(self):
            async def chunks():
                for text in ("first ","second"): yield text
            return chunks()
    class AnthropicClient:
        def __init__(self,**kwargs): self.messages=SimpleNamespace(stream=lambda **kwargs:AnthropicStream())
    monkeypatch.setattr(openai,"AsyncOpenAI",OpenAIClient)
    monkeypatch.setattr(anthropic,"AsyncAnthropic",AnthropicClient)
    monkeypatch.setattr(groq,"AsyncGroq",OpenAIClient)
    events=[]
    async def sink(kind,payload): events.append((kind,payload))
    result=asyncio.run(graph._stream_summary({"query":"test","event_sink":sink,"patches":{}},[]))
    assert result=="first second"
    assert [e[1]["text"] for e in events if e[0]=="llm_token"]==["first ","second"]


def test_conditional_agent_and_budget(monkeypatch,tmp_path):
    db_path=tmp_path/"runs.db"
    monkeypatch.setattr(run_store,"get_settings",lambda:SimpleNamespace(run_db_path=str(db_path),llm_provider="anthropic",anthropic_api_key=None,openai_api_key=None))
    run_store.init()
    monkeypatch.setattr(graph,"get_settings",lambda:SimpleNamespace(max_tool_calls=2,max_replans=1,query_timeout_seconds=10))
    async def no_model(query): return None
    async def fake_tool(name,state):
        if name=="cve_lookup": return [{"cve_id":"CVE-2024-12345","description":"Evidence","severity":"HIGH","cvss_score":7.5}],{}, {"cve_count":1}
        return state.get("records") or [],state.get("patches") or {},{"cve_count":len(state.get("records") or [])}
    async def fake_summary(state,records): return "One source-backed CVE."
    monkeypatch.setattr(graph,"_model_plan",no_model)
    monkeypatch.setattr(graph,"_execute_tool",fake_tool)
    monkeypatch.setattr(graph,"_stream_summary",fake_summary)
    result=asyncio.run(graph.investigate("Investigate CVE-2024-12345",top_k=1))
    assert result.results[0].cve_id=="CVE-2024-12345"
    assert result.partial is True
    stored=run_store.get_run(result.run_id)
    assert stored and len(stored.tools)==2 and stored.status=="partial"
    assert stored.tools[0]["tool"]=="cve_lookup"


def test_sse_format_and_completed_response(monkeypatch,tmp_path):
    monkeypatch.setattr(run_store,"get_settings",lambda:SimpleNamespace(run_db_path=str(tmp_path/"runs.db"),llm_provider="anthropic",anthropic_api_key=None,openai_api_key=None))
    run_store.init()
    wire=_sse("llm_token",{"text":"abc"})
    assert wire.startswith("event: llm_token\n")
    assert json.loads(wire.split("data: ")[1])["text"]=="abc"
    async def fake_investigate(query,top_k,severity_filter,sink,run_id):
        await sink("planning",{"plan":["cve_lookup"]})
        await sink("llm_token",{"text":"live"})
        return QueryResponse(query=query,results=[],summary="live",agent_steps=["planner"],run_id=run_id)
    monkeypatch.setattr("app.main.investigate",fake_investigate)
    async def run():
        transport=httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport,base_url="http://test") as client:
            response=await client.post("/query/stream",json={"query":"CVE test"})
        assert response.status_code==200
        assert "event: agent_started" in response.text
        assert "event: llm_token" in response.text
        assert "event: agent_completed" in response.text
        final=response.text.split("event: agent_completed\ndata: ")[1].split("\n\n")[0]
        assert json.loads(final)["result"]["summary"]=="live"
    asyncio.run(run())


def test_sse_failure_and_input_validation(monkeypatch,tmp_path):
    monkeypatch.setattr(run_store,"get_settings",lambda:SimpleNamespace(run_db_path=str(tmp_path/"runs.db"),llm_provider="anthropic",anthropic_api_key=None,openai_api_key=None))
    run_store.init()
    async def broken(*args,**kwargs): raise RuntimeError("private detail")
    monkeypatch.setattr("app.main.investigate",broken)
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="http://test") as client:
            invalid=await client.post("/query",json={"query":"x"})
            assert invalid.status_code==422
            response=await client.post("/query/stream",json={"query":"Investigate CVE-2024-12345"})
            assert "event: error" in response.text
            assert "private detail" not in response.text
    asyncio.run(run())


def test_evaluator_requests_followup_and_budget_blocks_loop(monkeypatch):
    monkeypatch.setattr(graph,"get_settings",lambda:SimpleNamespace(max_replans=2,max_tool_calls=2))
    state={"records":[],"pending_tools":[],"completed_tools":["semantic_retrieval"],"replans":0,"tool_calls":1}
    update=asyncio.run(graph.evidence_evaluator(state))
    assert update["needs_replan"] is True
    assert graph._route({**state,**update})=="replan"
    replanned=asyncio.run(graph.replanner({**state,**update}))
    assert replanned["pending_tools"]==["nvd_search"]
    assert graph._route({**state,**update,"tool_calls":2})=="report"
