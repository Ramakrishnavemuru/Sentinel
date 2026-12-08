"""Source-backed remediation intelligence. Unknown fixes stay unknown."""
from __future__ import annotations

from datetime import datetime, timezone
import time
from urllib.parse import urlparse
import re
import httpx

from app.models.schemas import PatchIntelligence
from app.services.nvd_client import _headers, _parse_cve
from app.config import get_settings

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OFFICIAL_HOSTS = {
    "microsoft": ("microsoft.com", "msrc.microsoft.com"),
    "apache": ("apache.org",),
    "openssl": ("openssl.org",),
    "redhat": ("redhat.com",),
    "ubuntu": ("ubuntu.com",),
    "debian": ("debian.org",),
    "cisco": ("cisco.com",),
    "oracle": ("oracle.com",),
    "vmware": ("broadcom.com", "vmware.com"),
}
_kev_cache: tuple[float, dict] | None = None


def _official(url: str, vendor: str | None) -> bool:
    host = (urlparse(url).hostname or "").lower()
    domains = OFFICIAL_HOSTS.get((vendor or "").lower(), ())
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _identity(record: dict) -> tuple[str | None, str | None, list[str]]:
    software = record.get("affected_software") or []
    for cpe in software:
        parts = cpe.split(":")
        if len(parts) >= 6:
            vendor, product, version = parts[3], parts[4], parts[5]
            versions = [version] if version not in ("*", "-") else []
            return vendor.replace("_", " ").title(), product.replace("_", " "), versions
    description = (record.get("description") or "").lower()
    refs = record.get("references") or []
    for name, hosts in OFFICIAL_HOSTS.items():
        if name in description or any(any((urlparse(url).hostname or "").endswith(host) for host in hosts) for url in refs):
            product = None
            match = re.search(rf"\b(?:affects\s+)?{re.escape(name)}\s+([a-z0-9][a-z0-9 ._-]{{1,50}}?)(?:\s*:|\s*[,.])", description, re.I)
            if match: product = match.group(1).strip().title()
            if name == "openssl": product = "OpenSSL"
            return name.title(), product, []
    return None, None, []


async def _get_json(client: httpx.AsyncClient, url: str, params: dict | None = None):
    response = await client.get(url, params=params)
    if response.status_code == 404:
        return None
    response.raise_for_status()
    return response.json()


async def lookup_kev(cve_id: str) -> dict | None:
    global _kev_cache
    if _kev_cache and time.monotonic() - _kev_cache[0] < 3600:
        data = _kev_cache[1]
    else:
        async with httpx.AsyncClient(timeout=20.0) as client:
            data = await _get_json(client, KEV_URL)
        _kev_cache = (time.monotonic(), data or {})
    return next((v for v in (data or {}).get("vulnerabilities", []) if v.get("cveID", "").upper() == cve_id.upper()), None)


async def lookup_patch(cve_id: str, record: dict | None = None) -> PatchIntelligence:
    cve_id = cve_id.upper()
    if not CVE_RE.fullmatch(cve_id):
        raise ValueError("Invalid CVE ID")
    checked_at = datetime.now(timezone.utc).isoformat()
    nvd = None
    osv = None
    ghsa = None
    kev = None
    errors = []
    async with httpx.AsyncClient(timeout=25.0, headers=_headers()) as client:
        for name, url, params in (
            ("nvd", get_settings().nvd_base_url, {"cveId": cve_id}),
            ("osv", f"https://api.osv.dev/v1/vulns/{cve_id}", None),
            ("ghsa", "https://api.github.com/advisories", {"cve_id": cve_id, "per_page": 5}),
        ):
            try:
                value = await _get_json(client, url, params)
                if name == "nvd": nvd = value
                elif name == "osv": osv = value
                elif name == "ghsa": ghsa = value
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(f"{name}: {type(exc).__name__}")
    try:
        kev = await lookup_kev(cve_id)
    except (httpx.HTTPError, ValueError):
        kev = None
    raw = ((nvd or {}).get("vulnerabilities") or [{}])[0].get("cve", {})
    parsed = _parse_cve({"cve": raw}) if raw else (record or {})
    vendor, product, versions = _identity(parsed)
    sources = []
    fixed = []
    affected = list(versions)
    workarounds = []
    advisory = None
    patch_url = None
    refs = raw.get("references", []) or [{"url":url,"tags":[]} for url in parsed.get("references",[]) or []]
    for ref in refs:
        url = ref.get("url", "")
        if _official(url, vendor):
            sources.append(url)
            advisory = advisory or url
            if "Patch" in (ref.get("tags") or []):
                patch_url = url
    # NVD descriptions can carry an explicit fixed release from the CNA.
    # Require an official vendor advisory alongside that statement.
    if advisory:
        description = parsed.get("description") or ""
        match = re.search(r"(?:upgrade to version|fixed in version)\s+([0-9][\w.\-]+)\s*,?\s*(?:which fixes|to fix|that fixes|fixes)", description, re.I)
        if match:
            fixed.append(match.group(1).rstrip(".,"))
        workaround = re.search(r"\bworkaround\s*:\s*([^\n.]{10,250}[.])", description, re.I)
        if workaround: workarounds.append(workaround.group(1).strip())
    if isinstance(osv, dict) and not osv.get("withdrawn"):
        sources.append(f"https://osv.dev/vulnerability/{osv.get('id', cve_id)}")
        for item in osv.get("affected", []) or []:
            package = item.get("package") or {}
            product = product or package.get("name")
            for branch in item.get("ranges", []) or []:
                if branch.get("type") in ("ECOSYSTEM", "SEMVER"):
                    fixed.extend(e["fixed"] for e in branch.get("events", []) if e.get("fixed"))
            affected.extend(item.get("versions", [])[:20])
    for advisory_data in (ghsa or []) if isinstance(ghsa, list) else []:
        if advisory_data.get("cve_id", "").upper() != cve_id or advisory_data.get("withdrawn_at"):
            continue
        url = advisory_data.get("html_url")
        if url: sources.append(url)
        for vuln in advisory_data.get("vulnerabilities", []) or []:
            fixed.extend(v.strip() for v in (vuln.get("patched_versions") or "").split(",") if v.strip())
            if vuln.get("vulnerable_version_range"):
                affected.append(vuln["vulnerable_version_range"])
            product = product or (vuln.get("package") or {}).get("name")
    is_kev = kev is not None
    if is_kev: sources.append("https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
    fixed = list(dict.fromkeys(fixed))[:20]
    affected = list(dict.fromkeys(affected))[:30]
    sources = list(dict.fromkeys(sources))[:20]
    if patch_url:
        status, available = "verified_official_patch", True
        action = "Review the official vendor patch and confirm it applies to your product and release branch."
    elif fixed:
        status, available = "verified_fixed_version", True
        action = "Check the listed fixed version for your package and release branch before upgrading."
    elif workarounds:
        status, available = "official_workaround", None
        action = "Review the documented workaround in the official advisory and verify it applies to your release."
    elif advisory:
        status, available = "unverified", None
        action = "Review the official advisory; no applicable patch or fixed version was confirmed automatically."
    else:
        status, available = "unavailable", None
        action = "No confirmed remediation was found. Check the vendor advisory and verify product and version applicability."
    return PatchIntelligence(cve_id=cve_id, vendor=vendor, product=product,
        affected_versions=affected, fixed_versions=fixed, patch_available=available,
        verification_status=status, official_advisory_url=patch_url or advisory,
        workarounds=workarounds, recommended_action=action, sources=sources, checked_at=checked_at,
        kev=is_kev, priority="urgent" if is_kev or parsed.get("severity") == "CRITICAL" else "high" if parsed.get("severity") == "HIGH" else "standard")
