# SOVECA — Open CRA & VEX Compliance Engine (OCVCE)

[![CI](https://github.com/WPreier/SOVECA/actions/workflows/ci.yml/badge.svg)](https://github.com/WPreier/SOVECA/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/WPreier/SOVECA/blob/main/LICENSE)

**SOVECA** is a 100% decentralized, local-first, memory-safe **Rust** toolkit that automates **SBOM generation**, **VEX triage**, **cryptographic attestation**, and **EU Cyber Resilience Act (CRA)** compliance for web, CMS, e-commerce, and helpdesk software stacks (PHP, JavaScript/Node.js, Python).

- **Current Version:** `0.4.0` (Phase 3 Complete: Decentralized REST API & Embedded Web UI + Full CRA Annex VII Dossiers + Article 14 SRP Drafter + ECMA-428 CLE + Signed Regulatory Bundles + CI/CD Templates)
- **License:** [Apache License 2.0](https://github.com/WPreier/SOVECA/blob/main/LICENSE) (`SPDX-License-Identifier: Apache-2.0`)
- **Manufacturer (EU CRA) & Lead Author:** Wolfgang Preier, Sportplatzgasse 3, 7441 Pilgersdorf, Austria — [https://www.ppc.at](https://www.ppc.at) · [preier@ppc.at](mailto:preier@ppc.at) · `+43 664 8585826`
- **Co-Author:** Antigravity

---

## Core Design Principles

1. **100% Decentralized & Local-First:** All scanning, SBOM validation, VEX evaluation, cryptographic subject verification, CRA dossier rendering, and the optional embedded Web UI run locally, in your own CI/CD runner, on shared/managed hosting via SSH/Cron, or completely air-gapped. Lockfiles and source trees are never uploaded to third-party SaaS APIs.
2. **Memory Safety (`unsafe_code = "forbid"`):** Built as a modular Rust Cargo workspace with workspace-wide prohibition of `unsafe` code and zero external C-toolchain requirements.
3. **Strict Normative Separation & Precedence:** Implements **BSI TR-03183-2** separation between SBOMs and vulnerability documents, plus a 4-tier Lex-Superior hierarchy (*Rank 1 EU Regulations > Rank 2 EU Directives & National Law > Rank 3 Harmonized EU Standards > Rank 4 Technical Guidelines*).
4. **Hardened Integrity:** Attestation verification validates both envelopes and mandatory SHA-256 / SHA-512 `in-toto` v1 subject digests against physical target files.

---

## Workspace Architecture (`crates/` & `deploy/`)

| Crate / Directory | Responsibility | Status (`0.4.0`) |
| --- | --- | --- |
| `soveca-core` | Canonical `InternalBom`, `InternalVex`, CRA models, digests, `soveca.yaml` parser (incl. opt-in `ppc_seals` config), CI/CD `ExitCode` (`0`–`4`) | Implemented & Tested |
| `soveca-regcorpus` | 14-document regulatory baseline, 4-tier Lex-Superior conflict resolver, signed `.json`/`.gz` regulatory bundles (`reg export/verify/import/sync`), freshness TTL monitor | Implemented & Tested |
| `soveca-sbom` | Polyglot `ProjectScanner` (PHP, JS/Node, Python), WordPress/WooCommerce & Shopware 6 adapters, CycloneDX 1.7 JSON/XML & SPDX 3.0.1 JSON-LD exporters, BSI TR-03183-2 / CISA 2026 strict validator | Implemented & Tested |
| `soveca-vulndb` | Pure-Rust ACID `LocalVulnDb` (`redb`), feed parsers & sync (`OSV`, `ENISA EUVD`, `CIRCL GCVE`, `CISA KEV`, `EPSS`, `GHSA`, `FriendsOfPHP`), SHA-256/SHA-512 verified gzipped air-gapped snapshots, SemVer/range matcher | Implemented & Tested |
| `soveca-vex` | 4-stage VEX engine (`petgraph` call-graph reachability for PHP/JS/Python with conservative dynamic-dispatch fallback, `composer-patches` detection, `.soveca/vex-policy.yaml`) & OpenVEX v0.2.0 / CycloneDX 1.7 VEX / OASIS CSAF 2.0 VEX exporters | Implemented & Tested |
| `soveca-attest` | Dual-Mode Sigstore Bundle v0.3 (`Ed25519` & `ECDSA P-256`), DSSE v1 PAE signing, and 4-stage hardened `in-toto` v1 subject-digest binding verifier | Implemented & Tested |
| `soveca-cra` | Full bilingual Annex VII dossiers (`md`/`json`/`html`, Annex I matrix, Annex V declaration), persistent Art. 14 journal (with CSPRNG embargo salts), ENISA SRP 24h/72h/14d + CSAF 2.0 drafter, DelVO `2026/881` embargo gate, ECMA-428 `.well-known/cle.json`, `security.txt`, `.well-known/csaf/*` | Implemented & Tested |
| `soveca-api` | Decentralized `axum` REST server (`127.0.0.1:8443` default, loopback safety guard, OpenAPI 3.1.0, optional Bearer token auth, continuous KEV/EUVD webhook monitor, embedded zero-external-asset `--ui` dashboard) | Implemented & Tested |
| `soveca-cli` | Single-binary CLI entrypoint (`soveca`) with full `check` compliance gate wiring all crates | Implemented & Tested |
| `deploy/` | Ready-to-use `Containerfile`, GitHub Actions, GitLab CI, Forgejo/Woodpecker CI & shared-hosting SSH/Cron templates | Ready |

---

## Quick Start

### Prerequisites
- Rust stable toolchain (`1.87+`, managed via `rust-toolchain.toml`)

### Build & Test
```bash
cargo test --workspace
cargo build --release --bin soveca
```

### Example Commands
```bash
# Inspect regulatory status or export/verify/import signed offline regulatory bundles
cargo run -p soveca-cli -- reg status --json --strict-freshness --max-age-days 30
cargo run -p soveca-cli -- reg export --key ./keys/soveca.key.pem --out ./reg-bundle.json.gz
cargo run -p soveca-cli -- reg import ./reg-bundle.json.gz --pubkey ./keys/soveca.pub.pem

# Generate a deterministic BSI TR-03183-2 compliant SBOM (CycloneDX 1.7 JSON/XML or SPDX 3.0.1 JSON-LD)
cargo run -p soveca-cli -- sbom generate ./path/to/project --format cdx-json --out ./sbom.cdx.json
cargo run -p soveca-cli -- sbom validate ./sbom.cdx.json --bsi-strict

# Synchronize local offline vulnerability cache & run 4-stage VEX reachability evaluation
cargo run -p soveca-cli -- db sync --sbom ./sbom.cdx.json
cargo run -p soveca-cli -- vex evaluate --sbom ./sbom.cdx.json --src ./path/to/project --format openvex --out ./vex.openvex.json

# Generate local Ed25519 keypair, sign SBOM/VEX as .sigstore.json, and verify all 4 cryptographic stages
cargo run -p soveca-cli -- attest keygen --alg ed25519 --out-dir ./keys
cargo run -p soveca-cli -- attest sign --target ./vex.openvex.json --key ./keys/soveca.key.pem --out ./vex.openvex.json.sigstore.json
cargo run -p soveca-cli -- attest verify --target ./vex.openvex.json --bundle ./vex.openvex.json.sigstore.json --pubkey ./keys/soveca.pub.pem

# Compile full CRA Annex VII Dossier (DE or EN; md, json, or print-ready HTML) & publish .well-known files
cargo run -p soveca-cli -- cra dossier --config examples/soveca.yaml --lang de --format html --sbom ./sbom.cdx.json --vex ./vex.openvex.json --out ./cra-annex-vii.html
cargo run -p soveca-cli -- cra publish-files --out ./public

# Record a tamper-evident Article 14 awareness timestamp (with optional embargo salt) & draft ENISA SRP report
cargo run -p soveca-cli -- cra article14 log --cve CVE-2026-12345 --actively-exploited --journal .soveca/article14-journal.jsonl --salt
cargo run -p soveca-cli -- cra article14 draft --cve CVE-2026-12345 --actively-exploited --lang de --stage all

# Run the all-in-one CI/CD compliance gate
cargo run -p soveca-cli -- check --path ./path/to/project --config examples/soveca.yaml --lang de --out ./cra-dist --publish-well-known

# Start the local REST API & optional embedded compliance dashboard (--ui)
cargo run -p soveca-cli -- serve --ui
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

See [SECURITY.md](https://github.com/WPreier/SOVECA/blob/main/SECURITY.md) or contact [preier@ppc.at](mailto:preier@ppc.at) (`+43 664 8585826`).

## License & Attribution

Licensed under the **Apache License, Version 2.0** ([LICENSE](https://github.com/WPreier/SOVECA/blob/main/LICENSE), [NOTICE](https://github.com/WPreier/SOVECA/blob/main/NOTICE)).  
Copyright 2026 **Wolfgang Preier** ([https://www.ppc.at](https://www.ppc.at)) · Co-Author: **Antigravity**.
