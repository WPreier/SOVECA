#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1765324800}"
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
OUT_ROOT="${TARGET_DIR}/self-compliance"

rm -rf "$OUT_ROOT"
mkdir -p "$OUT_ROOT/keys" "$OUT_ROOT/bundle-en" "$OUT_ROOT/bundle-de" "$OUT_ROOT/determinism"

echo "[1/5] Building soveca CLI binary (--locked)..."
cargo build --locked --bin soveca
BIN="$TARGET_DIR/debug/soveca"

echo "[2/5] Verifying deterministic self-SBOM generation (cdx-json, cdx-xml, spdx-json)..."
for spec in "cdx-json:cdx.json" "cdx-xml:cdx.xml" "spdx-json:spdx.json"; do
  fmt="${spec%%:*}"
  ext="${spec##*:}"
  out1="$OUT_ROOT/determinism/self-1.$ext"
  out2="$OUT_ROOT/determinism/self-2.$ext"
  "$BIN" sbom generate . --config soveca.yaml --format "$fmt" --out "$out1"
  "$BIN" sbom generate . --config soveca.yaml --format "$fmt" --out "$out2"
  h1="$(sha256sum "$out1" | awk '{print $1}')"
  h2="$(sha256sum "$out2" | awk '{print $1}')"
  if [ "$h1" != "$h2" ]; then
    echo "ERROR: non-deterministic self-SBOM for format $fmt ($h1 != $h2)" >&2
    exit 1
  fi
  "$BIN" sbom validate "$out1" --bsi-strict
done

echo "[3/5] Generating ephemeral Ed25519 signing keypair..."
"$BIN" attest keygen --alg ed25519 --out-dir "$OUT_ROOT/keys"

echo "[4/5] Running full bilingual CRA check & signing pipeline..."
"$BIN" check \
  --path . \
  --config soveca.yaml \
  --lang en \
  --sign-key "$OUT_ROOT/keys/soveca.key.pem" \
  --publish-well-known \
  --out "$OUT_ROOT/bundle-en"

"$BIN" check \
  --path . \
  --config soveca.yaml \
  --lang de \
  --sign-key "$OUT_ROOT/keys/soveca.key.pem" \
  --out "$OUT_ROOT/bundle-de"

echo "[5/5] Verifying 4-stage Sigstore subject-digest binding..."
"$BIN" attest verify \
  --target "$OUT_ROOT/bundle-en/sbom.cdx.json" \
  --bundle "$OUT_ROOT/bundle-en/sbom.cdx.json.sigstore.json" \
  --pubkey "$OUT_ROOT/keys/soveca.pub.pem"

echo "SOVECA self-compliance dogfooding gate passed cleanly (OUT_ROOT=$OUT_ROOT)."
