# Changelog

All notable changes to **SOVECA — Open CRA & VEX Compliance Engine (OCVCE)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] — 2026-12-10

### Added
- **Tier-2 CMS, E-Commerce & Helpdesk Adapters (`soveca-sbom`, AP 4.1):**
  - Added 6 Tier-2 CMS/E-Commerce adapters (`crates/soveca-sbom/src/cms_tier2.rs`): **TYPO3 CMS** (`PackageStates.php` active/inactive gating & `ext_emconf.php`), **Magento 2 / Adobe Commerce** (`app/etc/config.php` module activation gating, `app/code/*/*/etc/module.xml`, `patches/*.patch` CVE hotfix mapping), **Drupal 10/11** (`core/lib/Drupal.php`, `*.info.yml`, `recipe.yml`), **Joomla CMS**, **PrestaShop**, and **Nextcloud**.
  - Added 4 Helpdesk & Business adapters (`crates/soveca-sbom/src/cms_helpdesk.rs`): **FreeScout** (`config/app.php`, `Modules/*/module.json`), **Zammad** (`VERSION`, `Gemfile.lock` Ruby gems & relationship edges, `*.szpm` add-ons), **osTicket** (`bootstrap.php`, `include/plugins/*/plugin.php`), and **Odoo** (`odoo/release.py` and static `*__manifest__.py` dict parsing with zero Python code execution).
  - Updated `soveca-vex` Stage 1 (`evaluate_finding_full`) so disabled CMS/shop modules tagged `[cms-state:inactive]` cleanly resolve to `not_affected` (`vulnerable_code_not_in_execute_path`).
- **Vendored-JS & Frontend Asset Detector (`soveca-sbom`, AP 4.2):**
  - Added `VendoredAssetScanner` (`crates/soveca-sbom/src/scanners/vendored.rs`) with bounded traversal (`16 MiB` file cap, `10,000` files, symlink skipping), physical SHA-256 hash matching (`.soveca/vendored-hashes.json`), linear header/SPDX comment banner parsing, minified constant signatures (jQuery, Bootstrap, Lodash, Moment.js, TinyMCE, CKEditor, DOMPurify, DataTables), and unambiguous versioned filename detection.
- **Native Rust Cargo Scanner, Self-Compliance Dogfooding & SLSA Level 3 (`AP 4.3`):**
  - Added pure-Rust `RustCargoScanner` (`crates/soveca-sbom/src/scanners/rust_cargo.rs`) parsing `Cargo.lock` v3/v4 checksums, dependency edges, and workspace `Cargo.toml` Runtime vs. Dev scope BFS (`pkg:cargo/...`).
  - Added root `soveca.yaml`, executable `./scripts/self-compliance.sh` dogfooding gate, `cargo-deny` CI gate (`.github/workflows/ci.yml`), and deterministic cross-`gnu`/`musl` SLSA Build Level 3 workflow (`.github/workflows/release-slsa.yml`).
- **Fuzzing Harness, Security Regression Suite & GA Documentation (`AP 4.4`):**
  - Added isolated `fuzz/` (`cargo-fuzz` / LibFuzzer) harness covering 6 targets (`fuzz_php_and_phar`, `fuzz_js_and_vendored`, `fuzz_python_and_cargo`, `fuzz_cms_adapters`, `fuzz_sbom_validator`, `fuzz_crypto_and_yaml`).
  - Added adversarial regression suite (`crates/soveca-cli/tests/security_fuzz_regression.rs`) covering ReDoS linear-time immunity, `32 MiB` & `128 MiB` gzip decompression-bomb guards, path-traversal/cycle resistance, and `ExitCode 3` cryptographic negative checks (including 1-bit SHA-256 / SHA-512 flips).
  - Published English GA documentation: [`docs/USER-GUIDE.md`](docs/USER-GUIDE.md), [`docs/API-REFERENCE.md`](docs/API-REFERENCE.md), and [`docs/SECURITY-AUDIT.md`](docs/SECURITY-AUDIT.md).

## [0.4.0] — 2026-12-09

### Added
- **Decentralized REST API, OpenAPI 3.1, Bearer Auth & Embedded Web UI (`soveca-api`, AP 3.1):**
  - Expanded `soveca serve [--ui] [--auth-token-env <VAR>] [--db <PATH>] [--webhook-url <URL>]` on `127.0.0.1:8443` default with non-loopback safety guard and optional constant-time Bearer token enforcement across `/api/v1/*`.
  - Embedded zero-external-asset HTML5 compliance dashboard (`crates/soveca-api/src/ui.html`) served at `/` and `/ui` only when `--ui` is explicitly enabled.
  - Added `/api/v1/openapi.json` (OpenAPI 3.1.0), `/api/v1/regulatory/resolve`, `/api/v1/sbom/generate`, `/api/v1/sbom/validate`, `/api/v1/vex/evaluate`, `/api/v1/attest/sign`, `/api/v1/attest/verify`, `/api/v1/cra/dossier`, `/api/v1/cra/article14/draft`, and `/api/v1/monitor/scan` (active KEV/EUVD 24h alerts & webhook dispatch).
- **Full Bilingual EU CRA Annex VII Dossier & Annex V Declaration (`soveca-cra`, AP 3.2):**
  - Compiled `CraAnnexViiDossier` linking physical SBOM digests (`SHA-256`/`SHA-512`), VEX status counts, cryptographic attestation verification state, all 15 EU CRA Annex I Part I & II clauses, 4-tier Lex-Superior conflict resolution records, and pre-filled Annex V Declaration of Conformity.
  - Deterministic `--format md|json|html` and `--lang de|en` output on `soveca cra dossier` (with XSS-escaped, print-ready standalone HTML5).
- **Persistent Article 14 Hash-Chained Journal, CSPRNG Salts & ENISA SRP Drafter (`soveca-cra`, AP 3.3):**
  - Added `soveca cra article14 log --journal <path> [--salt]` (hash-chained JSONL + optional 32-byte CSPRNG salt `SHA-256(salt || entry_sha256)`) and `soveca cra article14 verify --journal <path>` (`ExitCode 3` on tampering).
  - Implemented `soveca cra article14 draft` producing localized (`de`/`en`) 24h/72h/14d SRP drafts, `DelVO (EU) 2026/881` embargo flags (`AMBER+STRICT` vs. `CLEAR`), and machine-readable OASIS CSAF 2.0 JSON payloads.
- **ECMA-428 CLE & Complete `.well-known` Publisher (`soveca-cra`, AP 3.4):**
  - Upgraded `soveca cra publish-files` to generate `/.well-known/cle.json` (ECMA-428 Common Lifecycle Enumeration), `/.well-known/security.txt`, and `/.well-known/csaf/{provider-metadata.json,index.txt,changes.csv}` gated by `EmbargoGate`.
- **Signed Runtime Regulatory Bundles (`soveca-regcorpus`, AP 3.6):**
  - Implemented `soveca reg export|verify|import|sync|status [--strict-freshness]` backed by canonical JSON / gzipped `.sigstore.json` bundles (`Ed25519`/`ECDSA P-256`) with 32 MiB decompression guard (`ExitCode 3` on tampering).
- **CI/CD & Shared-Hosting Deployment Templates (`deploy/`, AP 3.5):**
  - Added multi-stage non-root `deploy/Containerfile`, GitHub Actions, GitLab CI, Forgejo/Woodpecker CI workflows, and rootless SSH/Cron script (`deploy/shared-hosting/soveca-cron-check.sh`).
- **Configuration Extension (`soveca-core`):**
  - Added strictly opt-in `attestation.ppc_seals` (`enabled: false` default) in `SovecaConfig` and `examples/soveca.yaml`.

## [0.3.0] — 2026-12-09

### Added
- **Local Federated Vulnerability Cache & Air-Gapped Snapshots (`soveca-vulndb`):**
  - Pure-Rust embedded ACID database (`LocalVulnDb` backed by `redb`) with prefix-indexed PURL lookup and alias index for KEV/EPSS enrichment.
  - Federated feed parsers for **OSV.dev**, **ENISA EUVD**, **CIRCL GCVE**, **CISA KEV**, **FIRST EPSS**, **GHSA**, and **FriendsOfPHP** plus async HTTPS synchronization (`soveca db sync [--sbom <sbom.cdx.json>]`).
  - Integrity-verified gzipped offline snapshot archives (`soveca db export` / `soveca db import`) with 128 MiB decompression guard and mandatory SHA-256 + SHA-512 payload verification (`ExitCode::CryptoVerificationError` on tampering).
  - Flexible version-range matcher (`>=`, `<=`, `<`, `>`, `==`, `||`) and deterministic SBOM-to-VulnDB correlator.
- **4-Stage Automated VEX Engine & Multi-Format Exporters (`soveca-vex`):**
  - Stage 1 (Scope/Dev Gate), Stage 2 (Pure-Rust `petgraph` call-graph reachability analyzer for PHP, JS/TS & Python with conservative CRA dynamic-dispatch fallback yielding `under_investigation`), Stage 3 (Fixed-version & `composer-patches` mitigation detection), and Stage 4 (Audited `.soveca/vex-policy.yaml` overlay with mandatory RFC 3339 expiration enforcement).
  - Multi-standard VEX exporters: **OpenVEX v0.2.0** (`--format openvex`), separate **CycloneDX 1.7 VEX** linked via `urn:cdx:` BOM-Link (`--format cdx-vex`), and **OASIS CSAF 2.0 VEX** (`--format csaf-vex`).
- **Dual-Mode Sigstore Attestation (`soveca-attest`):**
  - Pure-Rust **Ed25519** (RFC 8032) and **ECDSA P-256** (FIPS 186-4) PKCS#8 PEM keypair generation (`soveca attest keygen`), DSSE v1 Pre-Authentication Encoding (`PAE`), and `.sigstore.json` Sigstore Bundle v0.3 signing (`soveca attest sign`).
  - Hardened 4-stage bundle verification (`soveca attest verify --bundle ... --pubkey ...`): envelope schema -> verification material / key fingerprint / keyless-OIDC guard -> cryptographic DSSE PAE signature -> `in-toto` v1 SHA-256 & SHA-512 subject-digest binding (`ExitCode::CryptoVerificationError` / exit code `3` on any discrepancy).
- **End-to-End CLI Pipeline & Integration Tests:**
  - Wired `soveca db sync|status|export|import`, `soveca vex evaluate [--src] [--policy] [--format] [--fail-on-affected]`, and `soveca attest keygen|sign|verify`.
  - Added full end-to-end Phase 2 integration test exercising SBOM -> VulnDB snapshot export/import -> call-graph reachability VEX -> OpenVEX/CDX-VEX/CSAF-VEX export -> Ed25519 signing -> verification & tamper rejection.

## [0.2.0] — 2026-12-09

### Added
- **Multi-Format Deterministic SBOM Exporters (`soveca-sbom`):**
  - CycloneDX 1.7 JSON (`--format cdx-json`) with root `metadata.component` and SHA-256/SHA-512 component digests.
  - CycloneDX 1.7 XML (`--format cdx-xml`, `http://cyclonedx.org/schema/bom/1.7`) with deterministic XML escaping and full dependency graph.
  - SPDX 3.0.1 JSON-LD (`--format spdx-json`, `https://spdx.org/rdf/3.0.1/spdx-context.jsonld`) with `CreationInfo`, `software_Package`, `SpdxDocument`, `Hash` (`sha256` + `sha512`), `ExternalIdentifier` (`packageUrl`), and `Relationship` graph.
- **Strict BSI TR-03183-2 & CISA 2026 Validator (`soveca-sbom`):**
  - Auto-detects CycloneDX 1.7 JSON, CycloneDX 1.7 XML, and SPDX 3.0.1 JSON-LD.
  - Enforces RFC 3339 timestamps, `serialNumber`/`spdxId` uniqueness, valid PURL syntax, 128-hex SHA-512 digests, tool/creator metadata, and strict prohibition of embedded vulnerabilities (`ExitCode::SbomQualityError` / exit code `2`).
- **Polyglot Ecosystem Scanners (`soveca-sbom`):**
  - **PHP:** `composer.lock` (runtime/dev, transitive `require` graph, `platform` / `platform-overrides` `ext-*` extensions), `vendor/composer/installed.json` (Composer v1/v2), `composer.json` (incl. `cweagans/composer-patches`), and `.phar` archives (real SHA-256/SHA-512 with 64 MiB size guard).
  - **JavaScript / Node.js:** `package-lock.json` (v1/v2/v3 with SRI `sha512-` decoding), `pnpm-lock.yaml` (v6/v9), `yarn.lock` (Classic v1 & Berry YAML), `bun.lock` (JSONC), and `package.json` fallback (incl. `npm:` aliases).
  - **Python:** `uv.lock`, `poetry.lock`, `pyproject.toml` (PEP 621, optional-dependencies, PEP 735 `dependency-groups`, Poetry), `requirements.txt` (PEP 508 markers, `--hash`, path-traversal-safe `-r` includes), and `*.dist-info/METADATA`.
  - Unified `ProjectScanner` auto-detecting all supported ecosystems in one deterministic pass (`SOURCE_DATE_EPOCH` reproducible).
- **Tier-1 CMS & E-Commerce Adapters (`soveca-sbom`):**
  - **WordPress / WooCommerce:** `wp-includes/version.php` (`$wp_version`, `$tinymce_version`, `$required_php_extensions`), `wp-content/plugins`, `mu-plugins`, `themes/*/style.css`, known drop-ins, and WooCommerce `composer.json`.
  - **Shopware 6:** Core platform detection (`composer.json` / `composer.lock` incl. `extra.branch-alias`), `custom/plugins`, `custom/static-plugins`, `custom/apps/*/manifest.xml`, and Storefront/Administration `package.json`.
- **CLI & Repository Hygiene:**
  - `soveca sbom generate --format cdx-json|cdx-xml|spdx-json` wired to `ProjectScanner`.
  - `soveca sbom validate --bsi-strict` wired to auto-detecting multi-format validator.
  - Expanded end-to-end CLI integration tests covering all 3 formats, polyglot WordPress/JS/Python trees, and `SOURCE_DATE_EPOCH` bit-for-bit determinism.
  - Added `.gitattributes` enforcing LF line endings across platforms.

## [0.1.0] — 2026-12-09

### Added
- **Rust Cargo Workspace Foundation (`Apache-2.0`, `unsafe_code = "forbid"`):**
  - `soveca-core`: Canonical `InternalBom`, `InternalVex`, EU CRA metadata, SHA-256/SHA-512 digest helpers, `soveca.yaml` loader, and deterministic CI/CD exit codes (`0`–`4`).
  - `soveca-regcorpus`: 14-document regulatory baseline registry, 4-tier Lex-Superior conflict resolver, and bundle freshness TTL checker.
  - `soveca-sbom`: Deterministic PHP `ComposerLockScanner`, CycloneDX 1.7 JSON exporter, and BSI TR-03183-2 strict validator.
  - `soveca-vulndb`: Federated cache interfaces (`OSV`, `ENISA EUVD`, `CIRCL GCVE`, `CISA KEV`, `FIRST EPSS`, `GHSA`, `FriendsOfPHP`) and in-memory lookup store.
  - `soveca-vex`: 4-stage VEX evaluation logic with conservative dynamic-dispatch fallback (`under_investigation`) and OpenVEX v0.2.0 exporter.
  - `soveca-attest`: Dual-mode Sigstore DSSE/`in-toto` v1 envelopes and hardened subject-digest binding verifier (`ExitCode::CryptoVerificationError`).
  - `soveca-cra`: Bilingual Annex VII technical documentation renderer (`--lang de|en`), hash-chained Article 14 awareness logger (24h/72h/14d ENISA SRP deadlines), Delegated Regulation (EU) 2026/881 embargo gate, and `.well-known` (`security.txt` / `csaf/provider-metadata.json`) generators.
  - `soveca-api`: Local-first `axum` REST API server (`127.0.0.1:8443` loopback safety guard, `/api/v1/health`, `/api/v1/regulatory/status`).
  - `soveca-cli`: `soveca` CLI binary with end-to-end integration tests.
- **Repository Governance & CI:** `LICENSE`, `NOTICE`, `SECURITY.md`, `VERSION`, `rust-toolchain.toml`, `deny.toml`, `examples/soveca.yaml`, and `.github/workflows/ci.yml`.
