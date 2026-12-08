"""Conservative filters for gathered CVE candidates."""
from __future__ import annotations
from typing import Any
from app.services.version_match import applicability

def filter_results(results: list[dict[str, Any]], intent: dict[str, Any]) -> list[dict[str, Any]]:
    filtered=[]
    for record in results:
        score=record.get("cvss_score")
        if intent.get("min_score") is not None and (score is None or score < intent["min_score"]): continue
        if intent.get("year") and str(intent["year"]) not in (record.get("published_date") or ""): continue
        product=(intent.get("product") or "").lower()
        if product and product not in (record.get("description") or "").lower() and product not in " ".join(record.get("affected_software") or []).lower(): continue
        if intent.get("version") and applicability(record,intent["version"])=="not_affected": continue
        filtered.append(record)
    return filtered
