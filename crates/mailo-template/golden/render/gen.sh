#!/bin/sh
# Regenerates tests/data/render.jsonl: panmail's own template renderer
# (internal/email/usecases/template_renderer.go and template_time.go, with
# pkg/cache) run by Go itself, raymond and all. Needs Go and a panmail
# checkout (PANMAIL, default ../../../../../panmail).
set -eu
cd "$(dirname "$0")"
PANMAIL="${PANMAIL:-../../../../../panmail}"
mkdir -p usecases cache
for f in template_renderer.go template_time.go; do
  sed -e 's#github.com/gsoultan/panmail/pkg/cache#mailo-template-golden-render/cache#' \
    "$PANMAIL/internal/email/usecases/$f" > "usecases/$f"
done
cp "$PANMAIL/pkg/cache/ttl_cache.go" cache/
cp data.json ../../tests/data/render_data.json
TZ=UTC go run . > ../../tests/data/render.jsonl
