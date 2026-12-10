# SOVECA User Guide (`v1.0.0`)

**SOVECA (Open CRA & VEX Compliance Engine)** is a local-first, single-binary Rust toolkit for automated **SBOM generation**, **VEX reachability triage**, **cryptographic attestation**, and **EU Cyber Resilience Act (CRA)** compliance across polyglot web, CMS, e-commerce, and helpdesk stacks.

---

## 1. Installation & Quick Start

Build the static binary from source using Rust `1.87+`:

```bash
cargo build --locked --release --bin soveca
./target/release/soveca --version
```

Every `soveca` command operates locally against files in your workspace or CI runner — source code, lockfiles, and internal audit trails are never sent to external SaaS services.

---

## 2. Configuration (`soveca.yaml`)

Initialize a project manifest in your repository root (`soveca.yaml` or copy [`examples/soveca.yaml`](https://github.com/WPreier/SOVECA/blob/main/examples/soveca.yaml)):

- **`product`**: Product name, SemVer, SPDX license (`Apache-2.0`), CRA category (`standard`, `important_class_1`, `important_class_2`, `critical`), support period (`60` months minimum per CRA Art. 13(8)), EoL date, and manufacturer identity (EU CRA Art. 13(15)).
- **`regulatory`**: Legal bundle TTL (`max_age_days`), `strict_freshness` CI mode, and 4-tier Lex-Superior hierarchy (`eu_reg > eu_dir_national > harmonized_eu > bsi_tr_03183`).
- **`sbom`**: Strict BSI TR-03183-2 separation (`bsi_tr_03183_strict: true`), dev-dependency exclusion (`include_dev_dependencies: false`), and stack adapters (`auto`).
- **`vex`**: Output formats (`openvex`, `cyclonedx-vex`, `csaf-2.0`), pure-Rust call-graph reachability options, `.soveca/vex-policy.yaml` human overlay path, and CI policy thresholds (`exploited_kev_or_euvd: true`).
- **`attestation`**: `local-key` or `keyless-oidc` signing mode, plus optional opt-in `ppc_seals` transparency anchoring (`enabled: false` by default).

---

## 3. Supported Ecosystems & Stack Adapters (`v1.0.0`)

`ProjectScanner` automatically detects and combines all applicable ecosystems in a single pass:

| Category | Supported Ecosystems / Stacks | Key Evidence Sources |
| --- | --- | --- |
| **PHP** | Composer & Core PHP | `composer.lock`, `vendor/composer/installed.json` (v1/v2), `composer.json` (`ext-*`, `cweagans/composer-patches`), `.phar` archives (64 MiB guard) |
| **JavaScript / Node.js** | npm, pnpm, Yarn, Bun | `package-lock.json` (v1–v3 + SRI SHA-512), `pnpm-lock.yaml`, `yarn.lock` (Classic/Berry), `bun.lock`, `package.json` |
| **Python** | uv, Poetry, pip, Wheels | `uv.lock`, `poetry.lock`, `pyproject.toml`, `requirements.txt` (path-traversal guarded `-r`), `*.dist-info/METADATA` |
| **Rust Cargo** | Cargo Workspaces & Crates | `Cargo.lock` (v3/v4 checksums & dependency edges), workspace & member `Cargo.toml` Runtime/Dev scope BFS |
| **Vendored Frontend Assets** | Un-lockfiled JS & CSS | 3-layer detection: built-in/`.soveca/vendored-hashes.json` SHA-256 DB, 8 KiB header banner/SPDX parser, minified signatures & filename fallback |
| **CMS & E-Commerce (Tier 1 & 2)** | WordPress, WooCommerce, Shopware 6, TYPO3, Magento 2, Drupal 10/11, Joomla, PrestaShop, Nextcloud | Core version files, active/inactive module gates (`PackageStates.php`, `app/etc/config.php`), store apps/manifests, security `.patch` hotfixes |
| **Helpdesk & Business** | FreeScout, Zammad, osTicket, Odoo | App configs, `Modules/*/module.json`, `Gemfile.lock` Ruby gems, `.szpm`, `include/plugins/*/plugin.php`, static `__manifest__.py` dict parsing |

---

## 4. Core CLI Workflows

### A. SBOM Generation & Strict BSI Validation
```bash
export SOURCE_DATE_EPOCH=1765324800
soveca sbom generate . --config soveca.yaml --format cdx-json --out ./sbom.cdx.json
soveca sbom generate . --config soveca.yaml --format cdx-xml  --out ./sbom.cdx.xml
soveca sbom generate . --config soveca.yaml --format spdx-json --out ./sbom.spdx.json
soveca sbom validate ./sbom.cdx.json --bsi-strict
```

### B. Federated Vulnerability Cache & 4-Stage VEX Evaluation
```bash
soveca db sync --sbom ./sbom.cdx.json
soveca db export --out ./vulndb-snapshot.json.gz     # Air-gapped transport
soveca db import ./vulndb-snapshot.json.gz          # 128 MiB guard + SHA-256/SHA-512 check

soveca vex evaluate \
  --sbom ./sbom.cdx.json \
  --src . \
  --policy .soveca/vex-policy.yaml \
  --format openvex \
  --fail-on-affected \
  --out ./vex.openvex.json
```

Stage 1 automatically sets inactive CMS/shop modules (`[cms-state:inactive]`, e.g. disabled TYPO3 extensions or Magento 2 modules) and excluded dev dependencies to `not_affected`.

### C. Dual-Mode Cryptographic Attestation
```bash
soveca attest keygen --alg ed25519 --out-dir ./keys
soveca attest sign --target ./sbom.cdx.json --key ./keys/soveca.key.pem --out ./sbom.cdx.json.sigstore.json
soveca attest verify --target ./sbom.cdx.json --bundle ./sbom.cdx.json.sigstore.json --pubkey ./keys/soveca.pub.pem
```

### D. CRA Annex VII Dossiers, Art. 14 SRP & `.well-known` Publication
```bash
soveca cra dossier --config soveca.yaml --lang en --format html --sbom ./sbom.cdx.json --vex ./vex.openvex.json --out ./cra-annex-vii.html
soveca cra article14 log --cve CVE-2026-12345 --actively-exploited --journal .soveca/article14-journal.jsonl --salt
soveca cra article14 draft --cve CVE-2026-12345 --actively-exploited --lang de --stage all
soveca cra publish-files --out ./public
```

### E. All-in-One CI/CD Gate & Self-Compliance
```bash
soveca check --path . --config soveca.yaml --lang en --sign-key ./keys/soveca.key.pem --publish-well-known --out ./cra-dist
./scripts/self-compliance.sh
```

---

## 5. Exit Code Contract

| Code | Constant | Meaning |
| --- | --- | --- |
| `0` | `Compliant` | Valid SBOM, verified cryptography, clean regulatory state, no policy violations |
| `1` | `PolicyViolation` | `affected` vulnerabilities violate `--fail-on-affected` or DelVO `2026/881` embargo gate triggers |
| `2` | `SbomQualityDefect` | Missing mandatory fields, missing SHA-512 digest, or embedded `vulnerabilities[]` under `--bsi-strict` |
| `3` | `CryptoVerificationError` | Invalid DSSE signature, swapped/mismatched SHA-256/SHA-512 `in-toto` subject, tampered journal, or corrupted bundle |
| `4` | `RuntimeOrConfigError` | Invalid arguments, unreadable file, bad YAML/JSON, or stale regulatory bundle under `--strict-freshness` |
