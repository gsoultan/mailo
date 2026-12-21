#!/bin/sh
# Regenerates tests/data/gotpl.jsonl: Go's text/template and html/template
# run by Go itself, with panmail's template functions (PANMAIL, default
# ../../../../../panmail) registered as its renderer registers them.
set -eu
cd "$(dirname "$0")"
PANMAIL="${PANMAIL:-../../../../../panmail}"
cp "$PANMAIL/internal/email/usecases/template_time.go" usecases/panmail_time.go
TZ=UTC go run . > ../../tests/data/gotpl.jsonl
