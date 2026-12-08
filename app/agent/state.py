from __future__ import annotations

from typing import Any, Dict, List, Optional, TypedDict


class AgentState(TypedDict, total=False):
    query: str
    top_k: int
    severity_filter: Optional[str]
    parsed_intent: Dict[str, Any]
    retrieved_cves: List[Dict[str, Any]]
    enriched_cves: List[Dict[str, Any]]
    summary: str
    final_response: Dict[str, Any]
    steps: List[str]
