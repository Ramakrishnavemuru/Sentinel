#!/usr/bin/env python3
"""Standalone CLI: pulls CVEs from NVD and ingests them into Weaviate."""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

# allow running as `python scripts/ingest_cves.py` without installing the package
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.services import weaviate_client  # noqa: E402
from app.services.embedder import embed_texts  # noqa: E402
from app.services.nvd_client import fetch_cves  # noqa: E402


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Ingest CVEs from NVD into Weaviate.")
    p.add_argument("--limit", type=int, default=50, help="Max CVEs to pull (default: 50)")
    p.add_argument(
        "--severity",
        type=str,
        default=None,
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        help="Filter by CVSS v3 severity",
    )
    p.add_argument("--days-back", type=int, default=30, help="How many days of CVEs to pull")
    return p.parse_args()


async def run_async(limit: int, severity: str | None, days_back: int) -> None:
    print(f"[ingest] fetching up to {limit} CVEs (severity={severity}, days_back={days_back})...")
    records = await fetch_cves(limit=limit, severity=severity, days_back=days_back)
    print(f"[ingest] fetched {len(records)} CVEs from NVD")

    if not records:
        print("[ingest] nothing to insert.")
        return

    client = weaviate_client.connect()
    try:
        weaviate_client.ensure_schema(client)
        cve_ids = [r["cve_id"] for r in records if r.get("cve_id")]
        existing = weaviate_client.existing_cve_ids(client, cve_ids)
        new_records = [r for r in records if r.get("cve_id") and r["cve_id"] not in existing]
        skipped = len(records) - len(new_records)
        print(f"[ingest] {len(new_records)} new, {skipped} already in DB")

        if new_records:
            texts = [
                f"{r['cve_id']}: {r.get('description', '')}".strip()
                for r in new_records
            ]
            print("[ingest] computing embeddings...")
            vectors = embed_texts(texts)
            inserted = weaviate_client.insert_cves(client, new_records, vectors)
        else:
            inserted = 0

        total = weaviate_client.count_objects(client)
        print(f"[ingest] inserted={inserted} total_in_db={total}")
    finally:
        client.close()


def main() -> None:
    args = parse_args()
    asyncio.run(run_async(args.limit, args.severity, args.days_back))


if __name__ == "__main__":
    main()
