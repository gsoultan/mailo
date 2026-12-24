// Command render writes the golden corpus for mailo-template's Renderer:
// each case rendered by panmail's own renderer (Handlebars through
// raymond first, Go's templates for method calls and as the fallback).
package main

import (
	"encoding/json"
	"math/rand"
	"os"
	"strings"

	"mailo-template-golden-render/usecases"
)

var cases = []string{
	// Handlebars, the usual path.
	``, `plain`, `Hello {{first}}!`, `{{name}}`, `{{{name}}}`, `{{html}}`, `{{user.name}} in {{user.address.city}}`,
	`{{#if flag}}yes{{else}}no{{/if}}`, `{{#each strs}}[{{this}}]{{/each}}`, `{{#each items}}{{sku}}:{{qty}};{{/each}}`,
	`{{#with user}}{{name}}{{/with}}`, `{{missing}}`, `{{count}} {{price}} {{big}} {{small}} {{flag}} {{nul}}`,
	`{{#unless off}}u{{/unless}}`, `{{lookup user "name"}}`, `{{url}}`, `{{js}}`, `{{uni}} {{weird}}`,
	`{{! comment }}x`, `{{#each strs}}{{@index}}{{/each}}`, `{{order.Format}}`, `{{order.In}}`,
	`Total: {{price}} USD`, `{{#if missing}}a{{/if}}b`, `{{equal first "Ana"}}`,
	// Go syntax, the fallback.
	`Hello {{.first}}!`, `{{.name}}`, `{{.user.name}}`, `{{range .strs}}[{{.}}]{{end}}`, `{{if .flag}}y{{else}}n{{end}}`,
	`{{printf "%05.1f" .price}}`, `{{len .strs}}`, `{{.missing}}`, `{{index .strs 1}}`, `{{template "x"}}`,
	`<a href="{{.url}}">{{.name}}</a>`, `<script>var x = {{.name}};</script>`, `<a href="{{.url}}`,
	`{{define "x"}}X{{end}}{{template "x"}}`, `{{.first | printf "%q"}}`, `{{with .user}}{{.name}}{{end}}`,
	// Method calls.
	`{{ created_at.Format "2006-01-02" }}`, `{{ .created_at.Format "Jan 2, 2006 15:04" }}`, `{{created_at.format "02/01/2006"}}`,
	`{{ created_at.Format 'YYYY-MM-DD' }}`, "{{ created_at.Format `2006` }}", `{{ created_at.Format "date" }}`,
	`{{ created_at.Format "datetime" }}`, `{{ created_at.Format "time" }}`, `{{ created_at.Format "15:04" "Asia/Jakarta" }}`,
	`{{ created_at.Format "15:04 MST" 'Asia/Tokyo' }}`, `{{ created_at.Format .layout }}`, `{{ created_at.Format .layout .zone }}`,
	`{{ created_at.Format $.layout }}`, `{{ start_at.In "Asia/Jakarta" }}`, `{{ .start_at.In "UTC" }}`,
	`{{ (created_at.In "Asia/Jakarta").Format "15:04 MST" }}`, `{{ (.created_at.In "America/New_York").Format "Mon Jan 2 15:04" }}`,
	`{{ created_at.In (time.LoadLocation "Asia/Jakarta") }}`, `{{ created_at.In ( time.LoadLocation 'Europe/Paris' ) }}`,
	`{{ (created_at.In (time.LoadLocation "Asia/Jakarta")).Format "15:04" }}`, `{{ (created_at.In "Asia/Jakarta").Year }}`,
	`{{ (created_at.In "Asia/Jakarta").Month }}`, `{{ (created_at.In "Asia/Jakarta").Weekday }}`, `{{ (created_at.In "Asia/Jakarta").Unix }}`,
	`{{ epoch.Format "2006-01-02T15:04:05Z07:00" }}`, `{{ ts.Format "2006" }}`, `{{ nope.Format "2006" }}`, `{{ bad_date.Format "2006" }}`,
	`{{ first.Format "2006" }}`, `{{ created_at.In "Mars/Base" }}`, `{{ created_at.In "" }}`, `{{ order.placed_at.Format "Jan 2" }}`,
	`{{ created_at.Format "2006" "Nowhere/Zone" }}`, `{{ created_at.Format "" }}`, `{{ user.Format "2006" }}`, `{{ nul.Format "2006" }}`,
	`Order placed {{ order.placed_at.Format "Jan 2" }} for {{.first}}`, `Order placed {{ order.placed_at.Format "Jan 2" }} for {{first}}`,
	`{{#if flag}}{{ created_at.Format "2006" }}{{/if}}`, `{{#each strs}}{{this}}{{/each}} {{ created_at.Format "2006" }}`,
	`{{#if flag}}{{ nope.Format "2006" }}{{/if}}`, `{{#if flag}}{{/if}}{{ created_at.Format "2006"`, `{{ created_at.Format }}`,
	`See .Format in prose, and .In too: {{first}}`, `{{ .first }} .Format "x"`, `{{ created_at.Format "2006" | printf "%s!" }}`,
	`{{ printf "%s" (created_at.Format "2006") }}`, `{{ $d := created_at.Format "2006" }}{{ $d }}`,
	`{{ range .strs }}{{ $.created_at.Format "06" }}{{ end }}`, `{{ if .flag }}{{ created_at.Format "2006" }}{{ end }}`,
	`<p title="{{ created_at.Format "Jan 2" }}">{{ created_at.Format "2006" }}</p>`, `<script>let d = {{ created_at.In "UTC" }};</script>`,
	`<script>let d = {{ created_at.Format "2006" }};</script>`, `<a href="/d/{{ created_at.Format "2006/01" }}">x</a>`,
	`{{ created_at.In "Asia/Jakarta" "x" }}`, `{{ created_at.Format "2006" "UTC" "x" }}`, `{{ (created_at.In "UTC").Nope }}`,
	`{{ created_at.Information }}`, `{{ created_at.Index "x" }}`, `{{{ created_at.Format "2006" }}}`, `{{{{raw}}}}`,
	`{{ x.Format "a" }}{{ y.In "b" }}`, `{{ created_at.Format "2006" }}{{ created_at.In "UTC" }}`,
	// Neither engine.
	`{{`, `{{#if}}`, `{{/if}}`, `{{#each}}{{/each}}`, `{{.first`, `{{end}}`, `}}{{`, `{{#if flag}}{{.first}}{{/if}}`,
	`{{> partial}}`, `{{range}}`, `{{.Missing.Format}}`,
}

var fragments = []string{
	`Hi `, `{{first}}`, `{{.first}}`, `{{name}}`, `{{.name}}`, `{{#if flag}}`, `{{/if}}`, `{{if .flag}}`, `{{end}}`,
	`{{ created_at.Format "2006-01-02" }}`, `{{ created_at.Format 'date' 'Asia/Jakarta' }}`, `{{ start_at.In "Asia/Tokyo" }}`,
	`{{ (created_at.In "UTC").Format "15:04" }}`, `{{ nope.Format "2006" }}`, `{{ order.Format }}`, ` .Format "x" `,
	`<a href="`, `">`, `</a>`, `<script>`, `</script>`, `{{#each strs}}`, `{{/each}}`, `{{this}}`, `{{range .strs}}`, `{{.}}`,
	`{{else}}`, `{{{name}}}`, `{{user.name}}`, `{{.user.name}}`, ` & `, `<b>`, `{{`, `}}`, `{{.missing}}`, `{{missing}}`,
	`{{ created_at.In (time.LoadLocation "Europe/Berlin") }}`, `{{ .bad_date.Format "2006" }}`, `'`, `"`, "\n",
}

type result struct {
	T string `json:"t"`
	H bool   `json:"h,omitempty"`
	O *string `json:"o,omitempty"`
	E *string `json:"e,omitempty"`
}

func main() {
	raw, err := os.ReadFile("data.json")
	if err != nil {
		panic(err)
	}
	var data any
	if err := json.Unmarshal(raw, &data); err != nil {
		panic(err)
	}
	all := append([]string{}, cases...)
	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 2000; i++ {
		var b strings.Builder
		for n := rng.Intn(6) + 1; n > 0; n-- {
			b.WriteString(fragments[rng.Intn(len(fragments))])
		}
		all = append(all, b.String())
	}
	r := usecases.NewTemplateRenderer()
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	for _, src := range all {
		for _, html := range []bool{false, true} {
			res := result{T: src, H: html}
			out, err := r.Render(src, data, html)
			if err != nil {
				e := err.Error()
				res.E = &e
			} else {
				res.O = &out
			}
			if err := enc.Encode(res); err != nil {
				panic(err)
			}
		}
	}
}
