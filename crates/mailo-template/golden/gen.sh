#!/bin/sh
# Regenerates tests/data/raymond.jsonl: every case rendered by raymond
# v2.0.2 itself. Needs Go; takes raymond's test tables from the module
# cache and the mustache spec (v1.1.3) from GitHub.
set -eu
cd "$(dirname "$0")"
go mod download github.com/aymerick/raymond
R="$(go env GOMODCACHE)/github.com/aymerick/raymond@v2.0.2+incompatible"
for f in basic blocks builtins data helpers partials subexpressions whitespace; do
  # The test tables, without the test functions, as package main.
  sed -e 's/^package handlebars/package main/' -e '/^import "testing"$/d' -e '/^\t"testing"$/d' \
    "$R/handlebars/${f}_test.go" | awk '/^func Test/ { exit } { print }' > "tables_$f.go"
done
mkdir -p specs
for f in comments delimiters interpolation inverted sections; do
  curl -sSf -o "specs/$f.json" "https://raw.githubusercontent.com/mustache/spec/v1.1.3/specs/$f.json"
done
# Drop the imports the tables no longer use.
go run golang.org/x/tools/cmd/goimports@v0.30.0 -w tables_*.go
go run . > ../tests/data/raymond.jsonl
