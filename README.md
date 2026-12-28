# CRG — Code Risk Guard

Defensive application security platform for engineering and security teams. CRG performs **static** code and configuration auditing, authorization-guard verification, defensive regression-test generation, and corporate compliance reporting.

CRG never exploits systems, never sends attack payloads, and never scans third-party hosts. It reads source and configuration you already control and reports policy gaps.

## Capabilities

- **Static auditing** of Python, JavaScript/TypeScript, YAML, JSON, and Dockerfiles: hardcoded secrets, unsafe `eval`/`exec`, insecure deserialization, raw SQL concatenation, disabled TLS verification, permissive CORS, missing security headers, weak cryptography, root/unpinned containers.
- **Dependency auditing** of `requirements.txt`, `pyproject.toml`, and `package.json`, plus a CycloneDX-compatible SBOM summary.
- **Authorization guard verification** for FastAPI, Flask, Express, and Next.js: missing authentication on state-changing routes, resource-ID routes without tenant/owner scoping, and sensitive billing flows missing idempotency, rate limiting, or audit logging.
- **Defensive pytest generation** that asserts unauthenticated requests return `401` and cross-tenant requests return `403`.
- **Custom YAML/JSON policy rules** with a built-in starter pack of 20+ high-signal rules.
- **Compliance reports** mapped to OWASP ASVS, UK Cyber Essentials, and UK GDPR Article 32, exported as Markdown, JSON, SARIF 2.1.0, and print-ready HTML.
- **Authenticated REST API** (`X-CRG-API-Key`) and a **Typer CLI** with `--fail-on` CI gates.

## Install

```bash
python -m pip install -e ".[dev]"
```

Requires Python 3.11+.

## CLI

```bash
crg scan ./path/to/project
crg scan ./path/to/project --fail-on high
crg report <scan_id> --format html
crg rules list
crg rules validate rules/builtin/crg-sec-001.yaml
crg testgen ./path/to/project
crg serve
```

`--fail-on high` exits `1` when any finding is high or critical, which is the intended CI gate.

## API

Set `CRG_API_KEY` (default for local development: `crg-dev-key-change-me`) and send `X-CRG-API-Key` on every route except `GET /health`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/health` | Liveness |
| POST | `/api/v1/scans` | Scan a local path or uploaded zip bundle |
| GET | `/api/v1/scans` | List scans |
| GET | `/api/v1/scans/{scan_id}` | Scan detail |
| GET | `/api/v1/scans/{scan_id}/findings` | Filter by `severity`, `category`, `framework` |
| GET | `/api/v1/scans/{scan_id}/report?format=` | `markdown`, `html`, `sarif`, `json` |
| POST | `/api/v1/scans/{scan_id}/regression-tests` | Generate defensive pytest authorization tests |
| GET/POST | `/api/v1/rules` | List or add custom defensive rules |

```bash
export CRG_API_KEY=replace-me
crg serve
curl -H "X-CRG-API-Key: $CRG_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"path":"tests/fixtures/sample_app"}' \
  http://127.0.0.1:8080/api/v1/scans
```

## Tests

```bash
ruff check crg tests
pytest
```

The fixture in `tests/fixtures/sample_app/` contains intentional defensive gaps (missing auth, missing tenant checks, a dummy hardcoded secret, and a root Dockerfile) so the suite can prove detection without using real credentials or live targets.

## License

MIT
