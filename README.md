# SOVECA — Open CRA & VEX Compliance Engine (OCVCE)

[![CI](https://github.com/WPreier/SOVECA/actions/workflows/ci.yml/badge.svg)](https://github.com/WPreier/SOVECA/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/WPreier/SOVECA/blob/main/LICENSE)

**SOVECA** is a 100% decentralized, local-first, memory-safe **Rust** toolkit that automates **SBOM generation**, **VEX reachability triage**, **cryptographic attestation**, and **EU Cyber Resilience Act (CRA)** compliance for polyglot web, CMS, e-commerce, helpdesk, and Rust workspaces.

- **Current Version:** `1.0.0` (General Availability — Phase 4 Complete: 12 CMS/Shop/Helpdesk Adapters, Vendored-JS Detector, Rust Cargo Scanner, Reproducible Cross-`musl` / SLSA L3 Builds, Self-Compliance Dogfooding, `fuzz/` LibFuzzer Harness & Internal Pre-GA Security Audit)
- **License:** [Apache License 2.0](https://github.com/WPreier/SOVECA/blob/main/LICENSE) (`SPDX-License-Identifier: Apache-2.0`)
- **Manufacturer (EU CRA) & Lead Author:** Wolfgang Preier, Sportplatzgasse 3, 7441 Pilgersdorf, Austria — [https://www.ppc.at](https://www.ppc.at) · [preier@ppc.at](mailto:preier@ppc.at) · `+43 664 8585826`
- **Co-Author:** Antigravity

---

## Core Design Principles

1. **100% Decentralized & Local-First:** Scanning, SBOM validation, VEX evaluation, cryptographic subject verification, CRA dossier rendering, and the optional embedded Web UI (`--ui`) run locally, inside your own CI/CD runner, on shared hosting via SSH/Cron, or completely air-gapped. Lockfiles and source trees are never uploaded to third-party SaaS APIs.
2. **Memory Safety (`unsafe_code = "forbid"`):** Modular Rust Cargo workspace prohibiting `unsafe` code workspace-wide with zero C-toolchain build dependencies.
3. **Strict Normative Separation & Precedence:** Enforces **BSI TR-03183-2** separation between SBOMs and vulnerability documents plus a 4-tier Lex-Superior hierarchy (*Rank 1 EU Regulations > Rank 2 EU Directives & National Law > Rank 3 Harmonized EU Standards > Rank 4 Technical Guidelines*).
4. **Hardened Subject Integrity:** Dual-mode DSSE/`.sigstore.json` verification validates both asymmetric envelopes (`Ed25519` / `ECDSA P-256`) and mandatory SHA-256 + SHA-512 `in-toto` v1 subject digests against physical target files.

---

## Workspace Architecture (`crates/`, `deploy/`, `fuzz/`, `docs/`)

| Crate / Directory | Responsibility | Status (`1.0.0` GA) |
| --- | --- | --- |
| `soveca-core` | Canonical `InternalBom`, `InternalVex`, CRA models, digests, `soveca.yaml` config parser (incl. opt-in `ppc_seals`), CI/CD `ExitCode` (`0`–`4`) | GA |
| `soveca-regcorpus` | 14-document regulatory baseline, 4-tier Lex-Superior conflict resolver, signed `.json`/`.gz` regulatory bundles (`reg export/verify/import/sync`), freshness TTL monitor | GA |
| `soveca-sbom` | Polyglot `ProjectScanner` (**PHP, JS/Node, Python, Rust Cargo, Vendored JS/CSS Assets**), **12 CMS/Shop/Helpdesk adapters** (WordPress, WooCommerce, Shopware 6, TYPO3, Magento 2, Drupal 10/11, Joomla, PrestaShop, Nextcloud, FreeScout, Zammad, osTicket, Odoo), CycloneDX 1.7 JSON/XML & SPDX 3.0.1 JSON-LD exporters, BSI TR-03183-2 / CISA 2026 strict validator | GA |
| `soveca-vulndb` | Pure-Rust ACID `LocalVulnDb` (`redb`), feed parsers & sync (`OSV`, `ENISA EUVD`, `CIRCL GCVE`, `CISA KEV`, `EPSS`, `GHSA`, `FriendsOfPHP`), gzipped air-gapped snapshots (`128 MiB` bomb guard + SHA-256/SHA-512), SemVer/range matcher | GA |
| `soveca-vex` | 4-stage VEX engine (Scope & `[cms-state:inactive]` gate, pure-Rust `petgraph` call-graph reachability for PHP/JS/Python with conservative dynamic-dispatch fallback, fixed-version & `composer-patches`/hotfix detection, `.soveca/vex-policy.yaml`) & OpenVEX / CycloneDX VEX / CSAF 2.0 exporters | GA |
| `soveca-attest` | Dual-Mode Sigstore Bundle v0.3 (`Ed25519` & `ECDSA P-256`), DSSE v1 PAE signing, and 4-stage hardened `in-toto` v1 subject-digest binding verifier | GA |
| `soveca-cra` | Bilingual Annex VII dossiers (`md`/`json`/`html`, Annex I matrix, Annex V declaration), persistent hash-chained Art. 14 journal (with CSPRNG embargo salts), ENISA SRP 24h/72h/14d + CSAF 2.0 drafter, DelVO `2026/881` embargo gate, ECMA-428 `.well-known/cle.json`, `security.txt`, `.well-known/csaf/*` | GA |
| `soveca-api` | Decentralized `axum` REST server (`127.0.0.1:8443` default, loopback safety guard, OpenAPI 3.1.0, constant-time Bearer token auth, continuous KEV/EUVD webhook monitor, embedded `--ui` dashboard) | GA |
| `soveca-cli` | Single-binary CLI entrypoint (`soveca`) with full `check` compliance gate wiring all crates | GA |
| `deploy/` & `scripts/` | Non-root `Containerfile`, GitHub Actions (`ci.yml`, `release-slsa.yml`), GitLab CI, Forgejo/Woodpecker CI, shared-hosting `soveca-cron-check.sh`, `self-compliance.sh` | GA |
| `fuzz/` & `docs/` | 6 isolated `cargo-fuzz` LibFuzzer harnesses + [`docs/USER-GUIDE.md`](https://github.com/WPreier/SOVECA/blob/main/docs/USER-GUIDE.md), [`docs/API-REFERENCE.md`](https://github.com/WPreier/SOVECA/blob/main/docs/API-REFERENCE.md), [`docs/SECURITY-AUDIT.md`](https://github.com/WPreier/SOVECA/blob/main/docs/SECURITY-AUDIT.md) | GA |

---

## Quick Start

### Prerequisites
- Rust stable toolchain (`1.87+`, managed via `rust-toolchain.toml`)

### Build, Test & Self-Compliance
```bash
cargo test --workspace --locked
cargo build --release --locked --bin soveca
./scripts/self-compliance.sh
```

### Example Commands
```bash
# Inspect regulatory status or export/verify/import signed offline regulatory bundles
soveca reg status --json --strict-freshness --max-age-days 30
soveca reg export --key ./keys/soveca.key.pem --out ./reg-bundle.json.gz
soveca reg import ./reg-bundle.json.gz --pubkey ./keys/soveca.pub.pem

# Generate a deterministic BSI TR-03183-2 compliant SBOM across PHP, JS/Node, Python, Rust, Vendored Assets & CMS stacks
soveca sbom generate ./path/to/project --format cdx-json --out ./sbom.cdx.json
soveca sbom validate ./sbom.cdx.json --bsi-strict

# Synchronize local offline vulnerability cache & run 4-stage VEX reachability evaluation
soveca db sync --sbom ./sbom.cdx.json
soveca vex evaluate --sbom ./sbom.cdx.json --src ./path/to/project --format openvex --out ./vex.openvex.json

# Generate local Ed25519 keypair, sign SBOM/VEX as .sigstore.json, and verify all 4 cryptographic stages
soveca attest keygen --alg ed25519 --out-dir ./keys
soveca attest sign --target ./vex.openvex.json --key ./keys/soveca.key.pem --out ./vex.openvex.json.sigstore.json
soveca attest verify --target ./vex.openvex.json --bundle ./vex.openvex.json.sigstore.json --pubkey ./keys/soveca.pub.pem

# Compile full CRA Annex VII Dossier (DE or EN; md, json, or print-ready HTML) & publish .well-known files
soveca cra dossier --config soveca.yaml --lang de --format html --sbom ./sbom.cdx.json --vex ./vex.openvex.json --out ./cra-annex-vii.html
soveca cra publish-files --out ./public

# Record a tamper-evident Article 14 awareness timestamp & draft ENISA SRP report
soveca cra article14 log --cve CVE-2026-12345 --actively-exploited --journal .soveca/article14-journal.jsonl --salt
soveca cra article14 draft --cve CVE-2026-12345 --actively-exploited --lang de --stage all

# Run the all-in-one CI/CD compliance gate
soveca check --path ./path/to/project --config soveca.yaml --lang de --out ./cra-dist --publish-well-known

# Start the local REST API & optional embedded compliance dashboard (--ui)
soveca serve --ui
```

---

## Standardized CI/CD Exit Codes

| Exit Code | Meaning |
| --- | --- |
| **`0`** | Compliant: SBOM valid, no policy violations, signatures and legal state verified |
| **`1`** | Compliance / Security Policy Violation (or active DelVO `2026/881` embargo block) |
| **`2`** | SBOM Quality Defect (missing mandatory fields, missing SHA-512, or BSI TR-03183-2 violation) |
| **`3`** | Cryptographic Verification Failure / Subject Digest Mismatch |
| **`4`** | Runtime, I/O, Configuration, or Freshness TTL Error |

---

## Security & Vulnerability Disclosure

See [SECURITY.md](https://github.com/WPreier/SOVECA/blob/main/SECURITY.md) and [`docs/SECURITY-AUDIT.md`](https://github.com/WPreier/SOVECA/blob/main/docs/SECURITY-AUDIT.md), or contact [preier@ppc.at](mailto:preier@ppc.at) (`+43 664 8585826`).

## License & Attribution

Licensed under the **Apache License, Version 2.0** ([LICENSE](https://github.com/WPreier/SOVECA/blob/main/LICENSE), [NOTICE](https://github.com/WPreier/SOVECA/blob/main/NOTICE)).  
Copyright 2026 **Wolfgang Preier** ([https://www.ppc.at](https://www.ppc.at)) · Co-Author: **Antigravity**.
