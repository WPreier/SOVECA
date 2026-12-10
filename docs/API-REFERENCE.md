# SOVECA Decentralized REST API Reference (`v1.0.0`)

`soveca serve` starts a local-first `axum` HTTP server binding to **`127.0.0.1:8443`** by default. Binding to any non-loopback address is explicitly blocked unless `--allow-non-loopback` is passed.

---

## 1. Starting the Server

```bash
# Localhost loopback + embedded compliance UI at http://127.0.0.1:8443/ui
soveca serve --ui

# Protected mode with constant-time Bearer token & KEV/EUVD webhook monitor
export SOVECA_API_TOKEN="your-random-32-byte-secret"
soveca serve --auth-token-env SOVECA_API_TOKEN --db .soveca/vulndb.redb --webhook-url http://127.0.0.1:9000/alert
```

When `--auth-token-env` is active, every request under `/api/v1/*` must provide `Authorization: Bearer <token>`, validated with a constant-time byte comparison (`401 Unauthorized` otherwise).

---

## 2. Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/ui` | Zero-CDN embedded HTML compliance UI (enabled only when `--ui` is passed; strict `Content-Security-Policy`) |
| `GET` | `/api/v1/health` | Service status, engine version, local-first mode, UI and auth flags |
| `GET` | `/api/v1/openapi.json` | Machine-readable **OpenAPI 3.1.0** specification |
| `GET` | `/api/v1/regulatory/status` | 14-document EU/AT/BSI legal corpus and 4-tier Lex-Superior hierarchy |
| `POST` | `/api/v1/regulatory/resolve` | Compare two `NormativeRule` items via deterministic Lex-Superior precedence |
| `POST` | `/api/v1/sbom/generate` | Scan a local project path (`path`, `format`, `include_dev`) into `cdx-json`, `cdx-xml`, or `spdx-json` |
| `POST` | `/api/v1/sbom/validate` | Validate an SBOM string (`sbom`, `bsi_strict`) against BSI TR-03183-2 & CISA 2026 (`422` on defects) |
| `POST` | `/api/v1/vex/evaluate` | Execute 4-stage VEX triage (`sbom`, optional `src_path`, `db_path`, `format`, `include_dev`) |
| `POST` | `/api/v1/attest/sign` | Sign arbitrary artifact bytes (Base64/UTF-8 target + PKCS#8 PEM key) into a `.sigstore.json` bundle |
| `POST` | `/api/v1/attest/verify` | Verify DSSE signature and mandatory SHA-256 + SHA-512 `in-toto` subject binding |
| `POST` | `/api/v1/cra/dossier` | Render a bilingual (`de` \| `en`) CRA Annex VII dossier (`md`, `json`, `html`) with optional SBOM/VEX evidence |
| `POST` | `/api/v1/cra/article14/draft` | Append a tamper-evident Article 14 journal entry and generate ENISA SRP 24h / 72h / 14d drafts + CSAF 2.0 JSON |
| `POST` | `/api/v1/monitor/scan` | Scan a submitted SBOM against `LocalVulnDb` for actively exploited KEV/EUVD hits and optionally fire `webhook_url` |

---

## 3. Structured Error Format

Every `4xx`/`5xx` API response returns deterministic JSON mapping directly to SOVECA's CLI `ExitCode`:

```json
{
  "error": "missing or invalid Bearer token",
  "exit_code": 4
}
```
