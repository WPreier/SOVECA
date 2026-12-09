# Changelog

All notable changes to **SOVECA — Open CRA & VEX Compliance Engine (OCVCE)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
