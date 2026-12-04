#!/usr/bin/env bash
# Генерирует запросы Splunk SPL из rules/ в conversions/splunk/.
# Использование: scripts/convert.sh [выходной_каталог]
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-conversions/splunk}"
mkdir -p "$OUT"
rm -f "$OUT"/*.spl
for f in rules/*.yml; do
  name="$(basename "$f" .yml)"
  sigma convert -t splunk -p splunk_windows --skip-unsupported "$f" > "$OUT/$name.spl"
done
