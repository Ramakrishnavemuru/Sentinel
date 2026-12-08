from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import httpx

from app.config import get_settings


_NVD_DATE_FMT = "%Y-%m-%dT%H:%M:%S.000"


def _retry_delay(response: httpx.Response) -> float:
    try: return min(30.0, max(1.0, float(response.headers.get("Retry-After", "6"))))
    except ValueError: return 6.0


def _headers() -> Dict[str, str]:
    settings = get_settings()
    headers = {"User-Agent": "cve-intelligence-agent/1.0"}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key
    return headers


def _parse_cve(item: Dict[str, Any]) -> Dict[str, Any]:
    cve = item.get("cve", {})
    cve_id = cve.get("id", "")

    descriptions = cve.get("descriptions", []) or []
    description = ""
    for d in descriptions:
        if d.get("lang") == "en":
            description = d.get("value", "")
            break
    if not description and descriptions:
        description = descriptions[0].get("value", "")

    metrics = cve.get("metrics", {}) or {}
    cvss_score: Optional[float] = None
    severity = "UNKNOWN"
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if not arr:
            continue
        primary = next((m for m in arr if m.get("type") == "Primary"), arr[0])
        data = primary.get("cvssData", {}) or {}
        cvss_score = data.get("baseScore", cvss_score)
        sev = primary.get("baseSeverity") or data.get("baseSeverity")
        if sev:
            severity = str(sev).upper()
        break

    affected: List[str] = []
    for conf in cve.get("configurations", []) or []:
        for node in conf.get("nodes", []) or []:
            for cpe in node.get("cpeMatch", []) or []:
                if cpe.get("vulnerable") and cpe.get("criteria"):
                    bounds = []
                    for field, op in (("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
                                      ("versionEndIncluding", "<="), ("versionEndExcluding", "<")):
                        if cpe.get(field): bounds.append(f"{op}{cpe[field]}")
                    affected.append(cpe["criteria"] + (" (" + ", ".join(bounds) + ")" if bounds else ""))
    affected = sorted(set(affected))[:25]

    refs = [r.get("url", "") for r in cve.get("references", []) or [] if r.get("url")]

    cwe = ""
    for w in cve.get("weaknesses", []) or []:
        for desc in w.get("description", []) or []:
            if desc.get("lang") == "en":
                cwe = desc.get("value", "")
                break
        if cwe:
            break

    return {
        "cve_id": cve_id,
        "description": description,
        "cvss_score": float(cvss_score) if cvss_score is not None else None,
        "severity": severity,
        "affected_software": affected,
        "published_date": cve.get("published", ""),
        "last_modified": cve.get("lastModified", ""),
        "references": refs[:25],
        "cwe": cwe,
    }


async def fetch_cves(
    limit: int = 50,
    severity: Optional[str] = None,
    days_back: int = 30,
) -> List[Dict[str, Any]]:
    settings = get_settings()
    page_size = min(limit, 2000)
    collected: List[Dict[str, Any]] = []
    start_index = 0
    rate_limit_retries = 0

    end = datetime.now(timezone.utc).replace(tzinfo=None)
    start = end - timedelta(days=days_back)

    params: Dict[str, Any] = {
        "resultsPerPage": page_size,
        "pubStartDate": start.strftime(_NVD_DATE_FMT),
        "pubEndDate": end.strftime(_NVD_DATE_FMT),
    }
    if severity:
        params["cvssV3Severity"] = severity.upper()

    async with httpx.AsyncClient(timeout=60.0, headers=_headers()) as client:
        while len(collected) < limit:
            params["startIndex"] = start_index
            params["resultsPerPage"] = min(page_size, limit - len(collected))

            resp = await client.get(settings.nvd_base_url, params=params)
            if resp.status_code == 429:
                rate_limit_retries += 1
                if rate_limit_retries > 3:
                    resp.raise_for_status()
                await asyncio.sleep(_retry_delay(resp))
                continue
            resp.raise_for_status()
            rate_limit_retries = 0
            data = resp.json()

            vulns = data.get("vulnerabilities", []) or []
            if not vulns:
                break

            for item in vulns:
                parsed = _parse_cve(item)
                if parsed.get("cve_id"):
                    collected.append(parsed)
                if len(collected) >= limit:
                    break

            total = int(data.get("totalResults", 0) or 0)
            start_index += len(vulns)
            if start_index >= total:
                break

            await asyncio.sleep(settings.nvd_request_delay)

    return collected[:limit]


async def search_cves(keyword: str, limit: int = 10, severity: Optional[str] = None) -> List[Dict[str, Any]]:
    """Search the official NVD API. Keep requests bounded for public rate limits."""
    settings = get_settings()
    params: Dict[str, Any] = {"keywordSearch": keyword[:200], "resultsPerPage": min(limit, 25)}
    if severity in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        params["cvssV3Severity"] = severity
    async with httpx.AsyncClient(timeout=25.0, headers=_headers()) as client:
        for attempt in range(3):
            response = await client.get(settings.nvd_base_url, params=params)
            if response.status_code == 429 and attempt < 2:
                await asyncio.sleep(_retry_delay(response))
                continue
            response.raise_for_status()
            return [_parse_cve(item) for item in response.json().get("vulnerabilities", [])][:limit]
    return []


async def fetch_cve_by_id(cve_id: str) -> Optional[Dict[str, Any]]:
    settings = get_settings()
    params = {"cveId": cve_id}
    async with httpx.AsyncClient(timeout=30.0, headers=_headers()) as client:
        for attempt in range(3):
            resp = await client.get(settings.nvd_base_url, params=params)
            if resp.status_code == 429:
                await asyncio.sleep(_retry_delay(resp))
                continue
            resp.raise_for_status()
            data = resp.json()
            vulns = data.get("vulnerabilities", []) or []
            await asyncio.sleep(settings.nvd_request_delay)
            if not vulns:
                return None
            return _parse_cve(vulns[0])
    return None
