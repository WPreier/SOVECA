# SOVECA Internal Security & Cryptographic Audit Report (`v1.0.0` Pre-GA)

- **Subject:** `WPreier/SOVECA` (`v1.0.0` workspace: 9 core crates + isolated `fuzz/` harness)
- **Date:** 2026-12-10 UTC
- **Scope:** Internal architectural, memory-safety, parser-resilience, cryptographic-verifier, and supply-chain audit prior to General Availability (`v1.0.0`). External independent third-party penetration testing remains an optional follow-up activity prior to December 11, 2027.

---

## 1. Memory Safety & Compiler Enforcements

- **Workspace-Wide `#![forbid(unsafe_code)]`:** Configured in `[workspace.lints.rust]` (`Cargo.toml`); zero `unsafe` blocks exist in SOVECA crates (`soveca-core`, `soveca-regcorpus`, `soveca-sbom`, `soveca-vulndb`, `soveca-vex`, `soveca-attest`, `soveca-cra`, `soveca-api`, `soveca-cli`).
- **Panic Hygiene:** `[workspace.lints.clippy]` sets `unwrap_used = "warn"` and `expect_used = "warn"` across all library, binary, and test targets, verified with `cargo clippy --workspace --all-targets -- -D warnings` (`0` warnings).
- **Zero C-Toolchain Dependency Surface:** Pure-Rust cryptography (`sha2`, `ed25519-dalek`, `p256`), storage (`redb`), graph reachability (`petgraph`), compression (`flate2`), HTTP/TLS (`axum`, `reqwest` with `native-tls`), and zero custom C bindings.

---

## 2. STRIDE Threat Controls & Parser Hardening

| Threat Vector | Mitigation Implemented in SOVECA `v1.0.0` | Automated Verification |
| --- | --- | --- |
| **Gzip Decompression Bombs (DoS)** | Bounded `GzDecoder::take(...)` readers: `32 MiB` limit on signed regulatory bundles (`soveca-regcorpus`) and `128 MiB` limit on air-gapped vulnerability snapshots (`soveca-vulndb`). | `gzip_decompression_bomb_guards_reject_oversized_archives` (`security_fuzz_regression.rs`) |
| **Oversized Asset / Manifest DoS** | `16 MiB` file limit + `10,000` file / `12` depth caps in `VendoredAssetScanner`; `64 MiB` guard on `.phar`; `4 MiB` cap on CMS manifests; `32 MiB` cap on `Cargo.lock`/`Cargo.toml`. | `adversarial_corpus_parsers_and_validators_never_panic` |
| **Catastrophic Backtracking (ReDoS)** | Zero backtracking regex engines in `soveca-sbom`; `VendoredAssetScanner` and Tier-2/Helpdesk parsers run in strict linear `O(N)` passes. | `redos_immunity_linear_time_on_pathological_js_buffers` (`1 MiB` < 2s) |
| **Path Traversal & Symlink Escapes** | `safe_join_within_root` rejects absolute paths and `..` segments in `requirements.txt` `-r` includes and Cargo workspace members; `symlink_metadata` skips symlinks in recursive directory walkers. | `safe_join_blocks_path_traversal` & `security_fuzz_regression.rs` |
| **Static Python/PHP Code Execution Risk** | All WordPress, TYPO3, Magento 2, Drupal, Joomla, PrestaShop, Nextcloud, FreeScout, osTicket, and Odoo (`__manifest__.py`) scanners parse manifests strictly as data with zero interpreter invocation. | Tier-2/Helpdesk E2E integration tests |
| **Subject-Spoofing (`CVE-2026-31830`) & Crypto Bypass** | 4-stage `verify_sigstore_bundle` validates DSSE PAE + Ed25519/ECDSA P-256 signature AND checks BOTH `sha256` and `sha512` `in-toto` v1 digests against physical artifact bytes (`ExitCode 3`). | `cryptographic_negative_matrix_enforces_exit_code_3` (including 1-bit flipped SHA-256 & SHA-512) |
| **Unauthorized API Access / XSS** | Loopback bind default (`127.0.0.1`), constant-time Bearer token check, HTML escaping in CRA Annex VII HTML exports, strict CSP header on `--ui`. | `soveca-api` & `soveca-cra` unit/security tests |
| **Premature 0-Day Vulnerability Disclosure** | DelVO `(EU) 2026/881` `EmbargoGate` blocks `.well-known` public release when unpatched active exploitation exists (`ExitCode 1`), while Article 14 journal entries support 32-byte `OsRng` CSPRNG salting. | `well_known::tests::embargo_gate_blocks_well_known_publish_when_unpatched` |

---

## 3. Supply-Chain & Reproducibility Controls

- **`deny.toml`:** Enforces approved OSI licenses (`Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib`, `BSL-1.0`, `CC0-1.0`), denies wildcard version constraints, and restricts crate sources strictly to `crates.io-index`.
- **Self-Compliance Dogfooding (`./scripts/self-compliance.sh`):** SOVECA `v1.0.0` builds from locked dependencies (`--locked`), scans its own `Cargo.lock`/workspace into deterministic CycloneDX 1.7 & SPDX 3.0.1 SBOMs validated with `--bsi-strict`, generates CRA Annex VII dossiers, and verifies `.sigstore.json` subject-digest attestations.
- **SLSA Level 3 & Deterministic Release Pipeline (`.github/workflows/release-slsa.yml`):** Pins `SOURCE_DATE_EPOCH`, passes `--remap-path-prefix`, and emits `actions/attest-build-provenance@v2` provenance across Linux `gnu` and static `musl` (`x86_64` & `aarch64`) targets.
- **Fuzzing Corpus (`fuzz/`):** 6 LibFuzzer targets (`fuzz_php_and_phar`, `fuzz_js_and_vendored`, `fuzz_python_and_cargo`, `fuzz_cms_adapters`, `fuzz_sbom_validator`, `fuzz_crypto_and_yaml`) isolated in an independent Cargo workspace so nightly fuzz runs do not alter root `Cargo.lock`.
