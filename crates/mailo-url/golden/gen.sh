#!/bin/sh
# Regenerate tests/data/url.txt with the Go gsmail builds with.
set -e
cd "$(dirname "$0")"
GOTOOLCHAIN=go1.27.5 go run . > ../tests/data/url.txt
