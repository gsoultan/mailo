#!/bin/sh
# Regenerates tests/data/handlebars.jsonl: every case in main.go rendered by
# raymond v2.0.2, which panmail uses. Needs Go. SEED and N give other random
# cases, for a longer comparison.
set -eu
cd "$(dirname "$0")"
go run . > "${OUT:-../tests/data/handlebars.jsonl}"
