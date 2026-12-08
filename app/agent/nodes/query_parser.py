from __future__ import annotations

import re
from typing import Any, Dict

from app.agent.state import AgentState
from app.services.version_match import query_version


_SEVERITY_PATTERN = re.compile(r"\b(critical|high|medium|low)\b", re.IGNORECASE)
_CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_YEAR_PATTERN = re.compile(r"\b(19|20)\d{2}\b")
_DAYS_PATTERN = re.compile(r"last\s+(\d{1,4})\s*(day|days|d)\b", re.IGNORECASE)
_MONTHS_PATTERN = re.compile(r"last\s+(\d{1,3})\s*(month|months|mo)\b", re.IGNORECASE)
_SCORE_PATTERN = re.compile(r"(?:score|cvss)\s*(?:>=|>|above|over)\s*(\d+(?:\.\d+)?)", re.IGNORECASE)

_KNOWN_PRODUCTS = [
    "openssl", "apache", "nginx", "windows", "linux", "kernel",
    "python", "django", "flask", "node", "node.js", "nodejs",
    "react", "log4j", "spring", "java", "mysql", "postgres",
    "postgresql", "mongodb", "redis", "docker", "kubernetes",
    "wordpress", "drupal", "joomla", "chrome", "firefox",
    "safari", "edge", "macos", "ios", "android", "cisco",
    "fortinet", "vmware", "exchange", "office", "outlook",
    "sharepoint", "azure", "aws", "gcp", "curl", "git",
    "ssh", "openssh", "samba", "bind", "php", "ruby", "rails",
]


def _detect_product(query: str) -> str:
    q = query.lower()
    for prod in _KNOWN_PRODUCTS:
        if re.search(rf"\b{re.escape(prod)}\b", q):
            return prod
    return ""


def run(state: AgentState) -> AgentState:
    query = state.get("query", "") or ""
    intent: Dict[str, Any] = {
        "product": _detect_product(query),
        "severity": None,
        "year": None,
        "days_back": None,
        "min_score": None,
        "cve_ids": _CVE_PATTERN.findall(query),
        "version": query_version(query),
    }

    sev_match = _SEVERITY_PATTERN.search(query)
    if sev_match:
        intent["severity"] = sev_match.group(1).upper()
    elif state.get("severity_filter"):
        intent["severity"] = str(state["severity_filter"]).upper()

    year_match = _YEAR_PATTERN.search(query)
    if year_match:
        intent["year"] = int(year_match.group(0))

    days_match = _DAYS_PATTERN.search(query)
    if days_match:
        intent["days_back"] = int(days_match.group(1))
    else:
        months_match = _MONTHS_PATTERN.search(query)
        if months_match:
            intent["days_back"] = int(months_match.group(1)) * 30

    score_match = _SCORE_PATTERN.search(query)
    if score_match:
        intent["min_score"] = float(score_match.group(1))

    steps = list(state.get("steps", []) or [])
    steps.append("query_parser")

    return {**state, "parsed_intent": intent, "steps": steps}
