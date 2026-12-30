#!/usr/bin/env bash
set -u; cd "$(dirname "$0")/.."
echo "=== BAD agent PR (expect FAIL) ==="
python3 -m chainguard --diff demo/bad-pr.diff --format markdown; echo "exit=$?"
echo; echo "=== FIXED PR (expect PASS) ==="
python3 -m chainguard --diff demo/good-pr.diff --format markdown; echo "exit=$?"
