#!/usr/bin/env bash
set -euo pipefail

echo "Running payload fixture audit..."
for fixture in tests/fixtures/*.json; do
  llm-payload-sentinel --file "${fixture}" --parse-json --fail-on-invalid
done
echo "Payload fixture audit complete."
