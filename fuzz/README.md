# SOVECA Fuzzing Harness (`cargo-fuzz` / LibFuzzer)

This standalone workspace crate provides 6 fuzzing targets exercising untrusted inputs across SOVECA's parsers, validators, CMS adapters, and cryptographic envelope decoders:

| Target | Covered Attack Surface |
| --- | --- |
| `fuzz_php_and_phar` | `composer.lock`, `installed.json`, `composer.json`, `.phar` size/format handling |
| `fuzz_js_and_vendored` | `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `VendoredAssetScanner` |
| `fuzz_python_and_cargo` | `pyproject.toml`, `uv.lock`, `poetry.lock`, `requirements.txt` (path-traversal), `Cargo.lock`/`Cargo.toml` |
| `fuzz_cms_adapters` | Tier-1, Tier-2 & Helpdesk CMS manifests (`TYPO3`, `Magento 2`, `Drupal`, `Odoo`, `Zammad`) |
| `fuzz_sbom_validator` | Auto-detecting `validate_sbom` (CycloneDX JSON/XML & SPDX 3.0.1 JSON-LD, `--bsi-strict`) |
| `fuzz_crypto_and_yaml` | `.sigstore.json` / `SignedRegulatoryBundle` verification, `soveca.yaml`, `.soveca/vex-policy.yaml` |

## Running Locally

```bash
cargo install cargo-fuzz
rustup toolchain install nightly
cd fuzz
cargo +nightly fuzz run fuzz_sbom_validator -- -max_total_time=60
```

Because `fuzz/` defines its own `[workspace]`, LibFuzzer nightly builds never alter the root `Cargo.lock` used for deterministic release builds.
