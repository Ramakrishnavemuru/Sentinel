# API route reference

Routes below are extracted from the unchanged route decorators. Read the linked handler for validation, access checks and response details. Runtime schemas are authoritative where available.

| Method | Path | Handler |
| --- | --- | --- |
| `GET` | `/health` | [`health`](../app/main.py#L55) |
| `POST` | `/query` | [`query`](../app/main.py#L64) |
| `POST` | `/query/stream` | [`query_stream`](../app/main.py#L76) |
| `POST` | `/ingest` | [`ingest`](../app/main.py#L109) |
| `POST` | `/documents/upload` | [`upload_pdf`](../app/main.py#L134) |
| `GET` | `/documents` | [`documents`](../app/main.py#L152) |
| `DELETE` | `/documents/{document_id}` | [`remove_document`](../app/main.py#L156) |
| `GET` | `/documents/{document_id}/file` | [`document_file`](../app/main.py#L164) |
| `GET` | `/cves` | [`cves`](../app/main.py#L175) |
| `GET` | `/cves/{cve_id}` | [`cve_detail`](../app/main.py#L194) |
| `GET` | `/patches/{cve_id}` | [`patch_detail`](../app/main.py#L201) |
| `GET` | `/analytics/overview` | [`overview`](../app/main.py#L210) |
| `GET` | `/analytics/trends` | [`trends`](../app/main.py#L218) |
| `GET` | `/agent/runs` | [`agent_runs`](../app/main.py#L237) |
| `GET` | `/agent/runs/{run_id}` | [`agent_run`](../app/main.py#L241) |
| `GET` | `/settings` | [`settings`](../app/main.py#L247) |
| `PATCH` | `/settings` | [`update_settings`](../app/main.py#L250) |
