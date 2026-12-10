#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Decentralized SSH / Cron compliance check for shared or managed PHP hosting (no Docker or root required)

set -euo pipefail

SOVECA_BIN="${SOVECA_BIN:-$HOME/bin/soveca}"
WEBROOT="${1:-$HOME/htdocs}"
CONFIG_FILE="${2:-$HOME/soveca.yaml}"
OUT_DIR="${3:-$HOME/cra-reports/$(date -u +%Y-%m-%d)}"

if [ ! -x "$SOVECA_BIN" ]; then
  echo "error: SOVECA binary not found or not executable at '$SOVECA_BIN'" >&2
  exit 4
fi

mkdir -p "$OUT_DIR"

"$SOVECA_BIN" reg status --max-age-days 30
"$SOVECA_BIN" check \
  --path "$WEBROOT" \
  --config "$CONFIG_FILE" \
  --lang de \
  --out "$OUT_DIR"

echo "OK: CRA Annex VII dossier & BSI TR-03183-2 SBOM written to $OUT_DIR"
