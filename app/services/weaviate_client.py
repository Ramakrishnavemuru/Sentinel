from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

import weaviate
from weaviate.classes.config import Configure, DataType, Property
from weaviate.classes.query import Filter, MetadataQuery, Sort
from weaviate.collections import Collection

from app.config import get_settings


def connect() -> weaviate.WeaviateClient:
    settings = get_settings()
    client = weaviate.connect_to_local(
        host=settings.weaviate_host,
        port=settings.weaviate_http_port,
        grpc_port=settings.weaviate_grpc_port,
    )
    return client


def ensure_schema(client: weaviate.WeaviateClient) -> Collection:
    settings = get_settings()
    name = settings.weaviate_collection
    if client.collections.exists(name):
        return client.collections.get(name)

    return client.collections.create(
        name=name,
        description="National Vulnerability Database CVE entries",
        vectorizer_config=Configure.Vectorizer.none(),
        properties=[
            Property(name="cve_id", data_type=DataType.TEXT),
            Property(name="description", data_type=DataType.TEXT),
            Property(name="cvss_score", data_type=DataType.NUMBER),
            Property(name="severity", data_type=DataType.TEXT),
            Property(name="affected_software", data_type=DataType.TEXT_ARRAY),
            Property(name="published_date", data_type=DataType.TEXT),
            Property(name="last_modified", data_type=DataType.TEXT),
            Property(name="references", data_type=DataType.TEXT_ARRAY),
            Property(name="cwe", data_type=DataType.TEXT),
        ],
    )


def get_collection(client: weaviate.WeaviateClient) -> Collection:
    return ensure_schema(client)


def count_objects(client: weaviate.WeaviateClient) -> int:
    coll = get_collection(client)
    agg = coll.aggregate.over_all(total_count=True)
    return int(agg.total_count or 0)


def existing_cve_ids(client: weaviate.WeaviateClient, cve_ids: Iterable[str]) -> set[str]:
    ids = [c for c in cve_ids if c]
    if not ids:
        return set()
    coll = get_collection(client)
    found: set[str] = set()
    res = coll.query.fetch_objects(
        filters=Filter.by_property("cve_id").contains_any(ids),
        limit=len(ids),
        return_properties=["cve_id"],
    )
    for obj in res.objects:
        cid = obj.properties.get("cve_id")
        if cid:
            found.add(cid)
    return found


def insert_cves(
    client: weaviate.WeaviateClient,
    records: List[Dict[str, Any]],
    vectors: List[List[float]],
) -> int:
    if not records:
        return 0
    coll = get_collection(client)
    inserted = 0
    with coll.batch.dynamic() as batch:
        for rec, vec in zip(records, vectors):
            batch.add_object(properties=rec, vector=vec)
            inserted += 1
    if coll.batch.failed_objects:
        raise RuntimeError(f"Weaviate rejected {len(coll.batch.failed_objects)} CVE objects")
    return inserted


def semantic_search(
    client: weaviate.WeaviateClient,
    query_vector: List[float],
    top_k: int = 5,
    severity: Optional[str] = None,
) -> List[Dict[str, Any]]:
    coll = get_collection(client)
    filters = None
    if severity:
        filters = Filter.by_property("severity").equal(severity.upper())

    res = coll.query.near_vector(
        near_vector=query_vector,
        limit=top_k,
        filters=filters,
        return_metadata=MetadataQuery(distance=True),
    )

    out: List[Dict[str, Any]] = []
    for obj in res.objects:
        props = dict(obj.properties)
        props["_distance"] = obj.metadata.distance if obj.metadata else None
        out.append(props)
    return out


def _filters(search: str | None = None, severity: str | None = None,
             product: str | None = None, vendor: str | None = None,
             min_score: float | None = None, max_score: float | None = None,
             published_from: str | None = None, published_to: str | None = None):
    terms = []
    if search:
        terms.append(Filter.by_property("cve_id").like(f"*{search}*") | Filter.by_property("description").like(f"*{search}*"))
    if severity: terms.append(Filter.by_property("severity").equal(severity.upper()))
    if product: terms.append(Filter.by_property("description").like(f"*{product}*") | Filter.by_property("affected_software").contains_any([product]))
    if vendor: terms.append(Filter.by_property("description").like(f"*{vendor}*") | Filter.by_property("affected_software").like(f"*:{vendor.lower().replace(' ', '_')}:*"))
    if min_score is not None: terms.append(Filter.by_property("cvss_score").greater_or_equal(min_score))
    if max_score is not None: terms.append(Filter.by_property("cvss_score").less_or_equal(max_score))
    if published_from: terms.append(Filter.by_property("published_date").greater_or_equal(published_from))
    if published_to: terms.append(Filter.by_property("published_date").less_or_equal(published_to + "T23:59:59"))
    if not terms: return None
    combined = terms[0]
    for term in terms[1:]: combined = combined & term
    return combined


def list_cves(client: weaviate.WeaviateClient, *, page: int = 1, page_size: int = 20,
              sort: str = "published_desc", **filters):
    coll = get_collection(client)
    predicate = _filters(**filters)
    total = int(coll.aggregate.over_all(filters=predicate, total_count=True).total_count or 0)
    field, ascending = ("cvss_score", sort == "score_asc") if sort.startswith("score_") else ("published_date", sort == "published_asc")
    response = coll.query.fetch_objects(filters=predicate, limit=page_size, offset=(page - 1) * page_size,
        sort=Sort.by_property(field, ascending=ascending))
    return [dict(item.properties) for item in response.objects], total


def get_cve(client: weaviate.WeaviateClient, cve_id: str):
    response = get_collection(client).query.fetch_objects(filters=Filter.by_property("cve_id").equal(cve_id.upper()), limit=1)
    return dict(response.objects[0].properties) if response.objects else None


def recent_cves(client: weaviate.WeaviateClient, limit: int = 8):
    response = get_collection(client).query.fetch_objects(limit=limit, sort=Sort.by_property("published_date", ascending=False))
    return [dict(item.properties) for item in response.objects]


def severity_counts(client: weaviate.WeaviateClient):
    coll = get_collection(client)
    return {sev: int(coll.aggregate.over_all(filters=Filter.by_property("severity").equal(sev), total_count=True).total_count or 0)
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")}
