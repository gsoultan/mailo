#!/bin/sh
# Regenerate tests/data/outlook.txt from gsmail's own outlook package, with
# the Go gsmail builds with. GSMAIL points at a gsmail checkout.
set -e
cd "$(dirname "$0")"
GSMAIL=${GSMAIL:-../../../../gsmail}
mkdir -p outlook bufpool
sed 's#github.com/gsoultan/gsmail/internal/bufpool#mailo-html-golden/bufpool#' "$GSMAIL/outlook/outlook.go" > outlook/outlook.go
cp "$GSMAIL/internal/bufpool/bufpool.go" bufpool/
sed -n '/^func IsHTML/,/^}/p;/^func containsTag/,/^}/p;/^func isTagTerminator/,/^}/p;/^func matchAt/,/^}/p' "$GSMAIL/utils.go" > outlook/ishtml.go.part
{ echo 'package outlook'; echo; sed -n '/^type htmlTag struct/,/^}/p' "$GSMAIL/utils.go"; sed -n '/^	htmlTags = \[\]htmlTag{/,/^	}/p' "$GSMAIL/utils.go" | sed '1s/^	htmlTags =/var htmlTags =/'; cat outlook/ishtml.go.part; } > outlook/ishtml.go
rm outlook/ishtml.go.part
echo 'package outlook

// Exported for the generator.
func SafeURL(s string) string { return safeURL(s) }' > outlook/export.go
GOTOOLCHAIN=go1.27.5 go run . > ../tests/data/outlook.txt
