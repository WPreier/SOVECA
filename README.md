# SOVECA — Open CRA & VEX Compliance Engine (OCVCE)

[![CI](https://github.com/WPreier/SOVECA/actions/workflows/ci.yml/badge.svg)](https://github.com/WPreier/SOVECA/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/WPreier/SOVECA/blob/main/LICENSE)

**SOVECA** is a 100% decentralized, local-first, memory-safe **Rust** toolkit that automates **SBOM generation**, **VEX triage**, **cryptographic attestation**, and **EU Cyber Resilience Act (CRA)** compliance for web, CMS, e-commerce, and helpdesk software stacks (PHP, JavaScript/Node.js, Python).

- **Current Version:** `0.3.0` (Polyglot SBOM Engine + Federated Local VulnDB + 4-Stage VEX Reachability + Dual-Mode Sigstore Attestation)
- **License:** [Apache License 2.0](https://github.com/WPreier/SOVECA/blob/main/LICENSE) (`SPDX-License-Identifier: Apache-2.0`)
- **Manufacturer (EU CRA) & Lead Author:** Wolfgang Preier, Sportplatzgasse 3, 7441 Pilgersdorf, Austria — [https://www.ppc.at](https://www.ppc.at) · [preier@ppc.at](mailto:preier@ppc.at) · `+43 664 8585826`
- **Co-Author:** Antigravity

---

## Core Design Principles

1. **100% Decentralized & Local-First:** All scanning, SBOM validation, VEX evaluation, cryptographic subject verification, and CRA dossier rendering run locally, in your own CI/CD runner, on shared/managed hosting via SSH/Cron, or completely air-gapped. Lockfiles and source trees are never uploaded to third-party SaaS APIs.
2. **Memory Safety (`unsafe_code = "forbid"`):** Built as a modular Rust Cargo workspace with workspace-wide prohibition of `unsafe` code.
3. **Strict Normative Separation & Precedence:** Implements **BSI TR-03183-2** separation between SBOMs and vulnerability documents, plus a 4-tier Lex-Superior hierarchy (*Rank 1 EU Regulations > Rank 2 EU Directives & National Law > Rank 3 Harmonized EU Standards > Rank 4 Technical Guidelines*).
4. **Hardened Integrity:** Attestation verification validates both envelopes and mandatory SHA-256 / SHA-512 `in-toto` v1 subject digests against physical target files.

---

## Workspace Architecture (`crates/`)

| Crate | Responsibility | Status (`0.3.0`) |
| --- | --- | --- |
| `soveca-core` | Canonical `InternalBom`, `InternalVex`, CRA models, digests, `soveca.yaml` parser, CI/CD `ExitCode` (`0`–`4`) | Implemented & Tested |
| `soveca-regcorpus` | 14-document regulatory baseline, 4-tier Lex-Superior conflict resolver, freshness TTL monitor | Implemented & Tested |
| `soveca-sbom` | Polyglot `ProjectScanner` (PHP, JS/Node, Python), WordPress/WooCommerce & Shopware 6 adapters, CycloneDX 1.7 JSON/XML & SPDX 3.0.1 JSON-LD exporters, BSI TR-03183-2 / CISA 2026 strict validator | Implemented & Tested |
| `soveca-vulndb` | Pure-Rust ACID `LocalVulnDb` (`redb`), feed parsers & sync (`OSV`, `ENISA EUVD`, `CIRCL GCVE`, `CISA KEV`, `EPSS`, `GHSA`, `FriendsOfPHP`), SHA-256/SHA-512 verified gzipped air-gapped snapshots, SemVer/range matcher | Implemented & Tested |
| `soveca-vex` | 4-stage VEX engine (`petgraph` call-graph reachability for PHP/JS/Python with conservative dynamic-dispatch fallback, `composer-patches` detection, `.soveca/vex-policy.yaml`) & OpenVEX v0.2.0 / CycloneDX 1.7 VEX / OASIS CSAF 2.0 VEX exporters | Implemented & Tested |
| `soveca-attest` | Dual-Mode Sigstore Bundle v0.3 (`Ed25519` & `ECDSA P-256`), DSSE v1 PAE signing, and 4-stage hardened `in-toto` v1 subject-digest binding verifier | Implemented & Tested |
| `soveca-cra` | Bilingual Annex VII dossiers (`--lang de\|en`), hash-chained Art. 14 awareness log, DelVO `2026/881` embargo gate, `.well-known` generators | Implemented & Tested |
| `soveca-api` | Decentralized `axum` REST server (`127.0.0.1:8443` default, loopback safety guard) | Health & Reg Endpoints |
| `soveca-cli` | Single-binary CLI entrypoint (`soveca`) tying all workspace crates together | Implemented & Tested |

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
# Inspect embedded 4-tier regulatory baseline
cargo run -p soveca-cli -- reg status --json

# Generate a deterministic BSI TR-03183-2 compliant SBOM (CycloneDX 1.7 JSON/XML or SPDX 3.0.1 JSON-LD)
cargo run -p soveca-cli -- sbom generate ./path/to/project --format cdx-json --out ./sbom.cdx.json
cargo run -p soveca-cli -- sbom generate ./path/to/project --format cdx-xml --out ./sbom.cdx.xml
cargo run -p soveca-cli -- sbom generate ./path/to/project --format spdx-json --out ./sbom.spdx.json

# Validate any SBOM (CDX JSON/XML or SPDX 3.0.1 JSON-LD) strictly against BSI TR-03183-2 (Exit Code 2 on violations)
cargo run -p soveca-cli -- sbom validate ./sbom.cdx.json --bsi-strict

# Synchronize local offline vulnerability cache & export/import air-gapped snapshots
cargo run -p soveca-cli -- db sync --sbom ./sbom.cdx.json
cargo run -p soveca-cli -- db export --out ./vulndb-snapshot.json.gz
cargo run -p soveca-cli -- db import ./vulndb-snapshot.json.gz

# Run 4-stage VEX reachability evaluation (OpenVEX v0.2.0, CycloneDX 1.7 VEX, or OASIS CSAF 2.0 VEX)
cargo run -p soveca-cli -- vex evaluate --sbom ./sbom.cdx.json --src ./path/to/project --format openvex --out ./vex.openvex.json
cargo run -p soveca-cli -- vex evaluate --sbom ./sbom.cdx.json --src ./path/to/project --format csaf-vex --out ./vex.csaf.json

# Generate local Ed25519 keypair, sign VEX/SBOM as .sigstore.json, and verify all 4 cryptographic stages
cargo run -p soveca-cli -- attest keygen --alg ed25519 --out-dir ./keys
cargo run -p soveca-cli -- attest sign --target ./vex.openvex.json --key ./keys/soveca.key.pem --out ./vex.openvex.json.sigstore.json
cargo run -p soveca-cli -- attest verify --target ./vex.openvex.json --bundle ./vex.openvex.json.sigstore.json --pubkey ./keys/soveca.pub.pem

# Render a bilingual CRA Annex VII Technical Documentation summary (German or English)
cargo run -p soveca-cli -- cra dossier --config examples/soveca.yaml --lang de --sbom ./sbom.cdx.json

# Record a tamper-evident Article 14 awareness timestamp (computes 24h / 72h / 14d SRP deadlines)
cargo run -p soveca-cli -- cra article14 log --cve CVE-2026-12345 --actively-exploited

# Run the local REST API daemon (strict loopback 127.0.0.1:8443 by default)
cargo run -p soveca-cli -- serve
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
