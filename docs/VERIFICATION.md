# Verification record

Checked on 8 December 2026. This record describes the independent publishing copy; Desktop originals were inspected read-only.

## Existing tests and functional checks

18 backend tests; 10 frontend tests. Frontend production build passed.

## Checks not established

External Weaviate integration, live provider calls, container startup and installed Tesseract OCR were not exercised. Docker CLI exists but its daemon is unavailable; Tesseract is not installed. OCR unit coverage uses controlled test objects.

## Secrets and privacy review

The local .env contained provider key material and was excluded. Rotate or review the provider key. The publishing source has no Gitleaks key finding after that exclusion.

Gitleaks scans were supplemented by credential-named literal checks, notebook/source inspection, large-file review and a separate scan of BroFarmAi history. Pattern scanning cannot prove the absence of every secret or private record. No credential was tested against a provider.

## JavaScript dependency audit

`npm audit` reported the following affected installed packages from the existing lockfile. The table includes transitive and development dependencies; a registry match does not establish reachability in this application. No lockfile or application source was changed.

| Package | Severity | Direct dependency |
| --- | --- | --- |
| `ws` | high | no |

<details>
<summary>Registry advisory references</summary>

- [ws: Memory exhaustion DoS via unbounded automatic pong responses](https://github.com/advisories/GHSA-37g9-w4hg-h9qr)

</details>

## Python dependency audit

`pip-audit` matched known advisories for these installed runtime packages. Versions were resolved from the unchanged requirements; this is not a reachability assessment.

| Package | Installed version | Distinct reported IDs |
| --- | --- | --- |
| `authlib` | `1.3.1` | 18 |
| `langchain-core` | `0.3.10` | 7 |
| `langgraph` | `0.2.34` | 2 |
| `langgraph-checkpoint` | `2.1.2` | 3 |
| `langsmith` | `0.1.147` | 4 |
| `python-dotenv` | `1.0.1` | 1 |
| `sentence-transformers` | `3.1.1` | 1 |
| `starlette` | `0.38.6` | 7 |
| `transformers` | `4.57.6` | 6 |

The audit also flagged environment packaging tools (`pip`, `setuptools`), which are outside application source and are reported separately from runtime packages.

## Source preservation

Application source, dependency manifests, model artifacts and notebook bytes are preserved. Changes are limited to README/documentation, custom SVG assets, genuine screenshots, .gitignore and an example environment file. Generated caches/dependencies are excluded. Existing source issues are documented rather than silently repaired. No new license was added.
