"""Conservative product-version applicability checks; unknown remains unknown."""
from __future__ import annotations
import re
from packaging.version import Version, InvalidVersion

VERSION_RE = re.compile(r"\b\d+(?:\.\d+){1,3}(?:[-.][a-zA-Z0-9]+)?\b")

def query_version(query: str) -> str | None:
    # Exclude years in CVE identifiers and CVSS scores where possible.
    cleaned = re.sub(r"CVE-\d{4}-\d{4,7}","",query,flags=re.I)
    match = VERSION_RE.search(cleaned)
    return match.group(0) if match else None

def _v(raw: str):
    try: return Version(raw.rstrip(".,"))
    except InvalidVersion: return None

def applicability(record: dict, version: str | None) -> str | None:
    if not version: return None
    candidate = _v(version)
    if candidate is None: return "unknown"
    comparable = False
    unresolved = False
    for entry in record.get("affected_software") or []:
        parts = entry.split(":")
        if len(parts) >= 6 and parts[5] not in ("*","-"):
            listed = _v(parts[5])
            if listed is not None:
                comparable = True
                if listed == candidate: return "affected"
        bounds = re.findall(r"(>=|>|<=|<)\s*([0-9][\w.\-]+)",entry)
        if bounds:
            checks=[]
            for op,raw in bounds:
                limit=_v(raw)
                if limit is None: continue
                checks.append({">=":candidate>=limit,">":candidate>limit,"<=":candidate<=limit,"<":candidate<limit}[op])
            if checks:
                comparable = True
                if all(checks): return "affected"
        if len(parts) >= 6 and parts[5] in ("*","-") and not bounds:
            unresolved = True
    if comparable and not unresolved: return "not_affected"
    description = record.get("description") or ""
    for pattern in (r"\bfrom\s+([0-9][\w.\-]+)\s+(?:to|through)\s+([0-9][\w.\-]+)",
                    r"\bfrom\s+([0-9][\w.\-]+)\s+before\s+([0-9][\w.\-]+)"):
        match=re.search(pattern,description,re.I)
        if match:
            start,end=_v(match.group(1)),_v(match.group(2))
            if start is not None and end is not None:
                inclusive = "through" in match.group(0).lower() or " to " in match.group(0).lower()
                return "affected" if start<=candidate and (candidate<=end if inclusive else candidate<end) else "not_affected"
    match=re.search(r"\bversions?\s+(?:prior to|before)\s+([0-9][\w.\-]+)",description,re.I)
    if match:
        limit=_v(match.group(1))
        if limit is not None: return "affected" if candidate<limit else "not_affected"
    return "unknown"
