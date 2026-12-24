#!/bin/sh
# Regenerates tests/data/dates.jsonl: panmail's formatDate and inZone, and
# Go's time.Format and time.Parse, run by Go itself. Needs Go and a panmail
# checkout (PANMAIL, default ../../../../../panmail) for template_time.go.
set -eu
cd "$(dirname "$0")"
PANMAIL="${PANMAIL:-../../../../../panmail}"
sed -e 's/^package usecases/package main/' "$PANMAIL/internal/email/usecases/template_time.go" > panmail_time.go
# The local zone is UTC, as the Rust port takes it.
TZ=UTC go run . > ../../tests/data/dates.jsonl
