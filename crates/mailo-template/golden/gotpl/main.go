// Command gotpl writes the golden corpus for mailo-template's port of Go's
// text/template and html/template: each case parsed and executed by Go
// itself with panmail's functions registered, as panmail's renderer does.
package main

import (
	"bytes"
	"encoding/json"
	htmltemplate "html/template"
	"math/rand"
	"os"
	"strings"
	texttemplate "text/template"

	"mailo-template-golden-gotpl/usecases"
)

var cases = []string{
	// Text, fields, missing values.
	``, `plain text`, `{{.first}}`, `{{.name}}`, `Hello {{.first}}!`, `{{.missing}}`, `{{.nul}}`,
	`{{.user.name}}`, `{{.user.address.city}}`, `{{.missing.deep}}`, `{{.nul.deep}}`, `{{.first.x}}`,
	`{{.count}}`, `{{.price}}`, `{{.big}}`, `{{.million}}`, `{{.small}}`, `{{.zero}}`, `{{.neg}}`, `{{.flag}}`,
	`{{.off}}`, `{{.empty}}`, `{{.items}}`, `{{.user}}`, `{{.strs}}`, `{{.nums}}`, `{{.mixed}}`, `{{.emptyobj}}`,
	`{{.emptyarr}}`, `{{.}}`, `{{$}}`, `{{.uni}}`, `{{.weird}}`, `{{.html}}`, `{{.url}}`, `{{.js}}`,
	`{{ .first }}`, `{{- .first -}}`, "a  {{- .first -}}  b", "a\n{{- .first}}\n", `{{/* c */}}x`, "{{- /* c */ -}} x",
	`{{.items.sku}}`, `{{.strs.x}}`, `{{.count.x}}`,
	// Literals and constants.
	`{{1}}`, `{{1.5}}`, `{{1e3}}`, `{{0x1F}}`, `{{'a'}}`, `{{"s"}}`, "{{`raw`}}", `{{true}}`, `{{nil}}`, `{{-3}}`,
	`{{1_000}}`, `{{0b101}}`, `{{0o17}}`, `{{017}}`, `{{1i}}`, `{{9223372036854775807}}`, `{{9223372036854775808}}`,
	`{{"a\tb"}}`, `{{"\u00e9"}}`, `{{'\n'}}`, `{{.5}}`, `{{1.}}`, `{{1e100}}`,
	// Variables.
	`{{$x := .first}}{{$x}}`, `{{$x := 1}}{{$x = 2}}{{$x}}`, `{{$y}}`, `{{$x := .user}}{{$x.name}}`, `{{$.first}}`,
	`{{with .user}}{{$.first}} {{.name}}{{end}}`, `{{$x := "a"}}{{if true}}{{$x = "b"}}{{end}}{{$x}}`,
	// if / else / with / range.
	`{{if .flag}}yes{{end}}`, `{{if .off}}yes{{else}}no{{end}}`, `{{if .missing}}y{{else}}n{{end}}`, `{{if .nul}}y{{else}}n{{end}}`,
	`{{if .empty}}y{{else}}n{{end}}`, `{{if .zero}}y{{else}}n{{end}}`, `{{if .emptyarr}}y{{else}}n{{end}}`, `{{if .emptyobj}}y{{else}}n{{end}}`,
	`{{if .off}}a{{else if .flag}}b{{else}}c{{end}}`, `{{with .user}}{{.name}}{{end}}`, `{{with .missing}}x{{else}}none{{end}}`,
	`{{with .off}}x{{else with .user}}{{.name}}{{end}}`, `{{with $x := .user}}{{$x.name}}{{end}}`,
	`{{range .strs}}[{{.}}]{{end}}`, `{{range $i, $s := .strs}}{{$i}}={{$s}};{{end}}`, `{{range $s := .strs}}{{$s}}{{end}}`,
	`{{range .items}}{{.sku}} x{{.qty}} {{range .tags}}#{{.}}{{else}}(none){{end}}; {{end}}`, `{{range .emptyarr}}x{{else}}empty{{end}}`,
	`{{range .missing}}x{{else}}empty{{end}}`, `{{range $k, $v := .user}}{{$k}}={{$v}};{{end}}`, `{{range .user}}{{.}};{{end}}`,
	`{{range 3}}{{.}}{{end}}`, `{{range $i := 3}}{{$i}}{{end}}`, `{{range .count}}{{.}}{{end}}`, `{{range .first}}{{.}}{{end}}`,
	`{{range .strs}}{{if eq . "b"}}{{break}}{{end}}{{.}}{{end}}`, `{{range .strs}}{{if eq . "b"}}{{continue}}{{end}}{{.}}{{end}}`,
	`{{range $i, $e := .mixed}}{{$i}}:{{$e}} {{end}}`, `{{range $i, $x := 3}}{{end}}`, `{{range .nums}}{{printf "%.1f" .}} {{end}}`,
	`{{range .emptyobj}}x{{else}}e{{end}}`, `{{range $i, $e := .strs}}{{$i}}{{end}}{{$i}}`,
	// define / template / block.
	`{{define "x"}}X{{.}}X{{end}}{{template "x" .first}}`, `{{template "nope"}}`, `{{block "b" .user}}{{.name}}{{end}}`,
	`{{define "r"}}{{if .}}{{template "r" (slice . 1)}}{{.}}{{end}}{{end}}{{template "r" "abc"}}`, `{{define "x"}}a{{end}}{{define "x"}}b{{end}}`,
	`{{template "x"}}{{define "x"}}in{{end}}`, `{{define "x"}}{{.}}{{end}}{{template "x"}}`,
	// Functions.
	`{{len .strs}}`, `{{len .first}}`, `{{len .user}}`, `{{len .count}}`, `{{len .missing}}`, `{{len .nul}}`,
	`{{index .strs 1}}`, `{{index .strs 5}}`, `{{index .user "name"}}`, `{{index .user "nope"}}`, `{{index .items 0 "sku"}}`,
	`{{index .first 0}}`, `{{index .strs -1}}`, `{{index .strs "a"}}`, `{{index .missing 0}}`, `{{index .count 0}}`, `{{index .strs 1.5}}`,
	`{{slice .strs 1}}`, `{{slice .strs 1 2}}`, `{{slice .first 1}}`, `{{slice .first 1 2}}`, `{{slice .strs 2 1}}`, `{{slice .count 1}}`,
	`{{not .flag}}`, `{{not .missing}}`, `{{and .flag .first}}`, `{{and .off .first}}`, `{{or .off .first}}`, `{{or .missing .empty}}`,
	`{{and}}`, `{{or 1}}`, `{{.flag | and true}}`, `{{.first | or false}}`,
	`{{eq .first "Ana"}}`, `{{eq .count 3}}`, `{{eq .count 3.0}}`, `{{eq .flag true}}`, `{{eq .first "x" "Ana"}}`, `{{eq .missing nil}}`,
	`{{eq .user .user}}`, `{{eq .strs .strs}}`, `{{eq 1 2}}`, `{{eq "a" 1}}`, `{{ne .first "Ana"}}`, `{{lt 1 2}}`, `{{lt .price 10.0}}`,
	`{{lt .count 10}}`, `{{le 2 2}}`, `{{gt "b" "a"}}`, `{{ge 1 2}}`, `{{lt true false}}`, `{{lt .user 1}}`, `{{eq}}`, `{{eq 1}}`,
	`{{html .name}}`, `{{html .html}}`, `{{html .missing}}`, `{{html 1 2 "x"}}`, `{{js .js}}`, `{{js .uni}}`, `{{js .weird}}`,
	`{{urlquery .url}}`, `{{urlquery .uni}}`, `{{.name | html}}`, `{{print}}`, `{{print 1 2}}`, `{{print "a" "b"}}`, `{{print 1 "a" 2}}`,
	`{{print .nul .missing}}`, `{{println "a" 1}}`, `{{print .user}}`, `{{print .mixed}}`,
	`{{call .first}}`, `{{call .missing}}`, `{{nofunc 1}}`, `{{.first 1}}`, `{{.user.name 1}}`, `{{"x" | .first}}`, `{{1 | 2}}`,
	// printf.
	`{{printf "%d" 3}}`, `{{printf "%5d|%-5d|%05d" 42 42 42}}`, `{{printf "%x %X %o %b %O" 255 255 8 5 8}}`, `{{printf "%#x %#o %#b" 255 8 5}}`,
	`{{printf "%+d % d" 5 5}}`, `{{printf "%c %q %U %#U" 65 65 65 233}}`, `{{printf "%s" .first}}`, `{{printf "%q" .name}}`,
	`{{printf "%10s|%-10s|%.2s" .first .first .first}}`, `{{printf "%x" .first}}`, `{{printf "% x" .first}}`, `{{printf "%#q" .first}}`,
	`{{printf "%v" .price}}`, `{{printf "%f %.2f %e %E %g %G" .price .price .price .price .price .price}}`, `{{printf "%8.3f|%-8.2f|%08.2f" .price .price .price}}`,
	`{{printf "%v %v %v" .big .small .million}}`, `{{printf "%g %.3g %.10g" .small 1234.5678 .big}}`, `{{printf "%e" 0.0}}`, `{{printf "%.0f" 2.5}}`,
	`{{printf "%d" .count}}`, `{{printf "%s" .count}}`, `{{printf "%d" .first}}`, `{{printf "%t %t" .flag 1}}`, `{{printf "%v" .user}}`,
	`{{printf "%+v" .items}}`, `{{printf "%#v" .user}}`, `{{printf "%#v" .strs}}`, `{{printf "%#v" .first}}`, `{{printf "%#v" .count}}`,
	`{{printf "%T %T %T %T %T %T" .first .count .user .strs .nul 1}}`, `{{printf "%v %d" .nul .nul}}`, `{{printf "%d %d" 1}}`,
	`{{printf "%d" 1 2}}`, `{{printf "%[2]d %[1]d" 1 2}}`, `{{printf "%[3]d" 1 2}}`, `{{printf "%*d" 5 1}}`, `{{printf "%.*f" 2 3.14159}}`,
	`{{printf "%"}}`, `{{printf "100%%"}}`, `{{printf "%z" 1}}`, `{{printf "%!" 1}}`, `{{printf "%5.1q" "abc"}}`, `{{printf "%s %s" .strs .mixed}}`,
	`{{printf "%v" .mixed}}`, `{{printf "%d" .nums}}`, `{{printf "%s" .user}}`, `{{printf "%6.2v" .price}}`, `{{printf "%x" 3.5}}`,
	`{{printf "%v" 1e21}}`, `{{printf "%v" 123456789.0}}`, `{{printf "%v" 0.0001}}`, `{{printf "%v" 0.00001}}`, `{{printf "%.3e" 123456.789}}`,
	`{{printf "%#g" 1.0}}`, `{{printf "%#.3x" 255}}`, `{{printf "%-08d|" -5}}`, `{{printf "%+.2e" -0.000123}}`, `{{printf "%s" nil}}`,
	`{{printf 1}}`, `{{printf}}`, `{{printf "%v" 'x'}}`, `{{printf "%c" 'é'}}`, `{{printf "%q" 'é'}}`, `{{printf "%+q" "é"}}`,
	// Dates.
	`{{formatDate .created_at "date"}}`, `{{formatDate .created_at "DD/MM/YYYY HH:mm" "Asia/Jakarta"}}`, `{{formatDate .ts "long"}}`,
	`{{formatDate .missing "date"}}`, `{{formatDate .first "date"}}`, `{{formatDate .user "date"}}`, `{{formatDate .created_at "date" "Nope/Zone"}}`,
	`{{formatDate .created_at 1}}`, `{{formatDate .created_at}}`, `{{formatDate "2026-01-02" "short"}}`, `{{formatDate 1764581400 "iso"}}`,
	`{{formatDate .created_at .first}}`, `{{formatDate .created_at .count}}`, `{{formatDate .created_at .missing}}`,
	`{{(inZone .created_at "Asia/Jakarta").Format "DD MMM YYYY HH:mm ZZZ"}}`, `{{inZone .created_at "Asia/Jakarta"}}`,
	`{{(inZone .created_at "America/New_York").Year}}`, `{{(inZone .created_at "UTC").Month}}`, `{{(inZone .created_at "UTC").Weekday}}`,
	`{{(inZone .created_at "UTC").Day}} {{(inZone .created_at "UTC").Hour}} {{(inZone .created_at "UTC").Unix}} {{(inZone .created_at "UTC").YearDay}}`,
	`{{$t := inZone .created_at "Asia/Jakarta"}}{{$t.Format "date"}} {{$t.Hour}}`, `{{(inZone .created_at "UTC").Nope}}`,
	`{{(inZone .created_at "UTC").Format}}`, `{{(inZone .created_at "UTC").Format 1}}`, `{{inZone .missing "UTC"}}`, `{{inZone .created_at "Bad/Zone"}}`,
	`{{(inZone .created_at "UTC").String}}`, `{{printf "%v|%s|%q" (inZone .created_at "UTC") (inZone .created_at "UTC") (inZone .created_at "UTC")}}`,
	`{{with inZone .created_at "Asia/Jakarta"}}{{.Format "time"}}{{end}}`, `{{formatDate (inZone .created_at "UTC") "date"}}`,
	`{{.created_at | formatDate}}`, `{{"date" | formatDate .created_at}}`,
	// Parse errors.
	`{{`, `{{.first`, `{{.first}`, `{{end}}`, `{{else}}`, `{{if}}`, `{{if .x}}`, `{{range}}{{end}}`, `{{with}}{{end}}`, `{{template}}`,
	`{{template .x}}`, `{{define}}{{end}}`, `{{define "x"}}`, `{{.first | }}`, `{{| .first}}`, `{{$x = 1}}`, `{{$x := }}`, `{{"unterminated}}`,
	"{{`raw}}", `{{'ab'}}`, `{{1a}}`, `{{.a.}}`, `{{..}}`, `{{.first.}}`, `{{(1}}`, `{{1)}}`, `{{()}}`, `{{.first 'x}}`, `{{break}}`,
	`{{continue}}`, `{{range .strs}}{{break 1}}{{end}}`, `{{if .a}}{{else}}{{else}}{{end}}`, `{{/* unclosed`, `{{/* x */ .first}}`,
	`{{1 . 2}}`, `{{.first | 1}}`, `{{$x, $y := .strs}}`, `{{range $a, $b, $c := .strs}}{{end}}`, `{{"a".x}}`, `{{nil.x}}`, `{{1.x}}`,
	"{{.first}}\n{{.x\n}}", "line1\nline2 {{end}}", "{{if .flag}}\n{{range .x}}\n{{end}}", `{{#if .flag}}x{{/if}}`, `{{> partial}}`,
	`{{@index}}`, `{{this}}`, `{{.first ~}}`, `{{ .first -}}`, `{{-.first}}`, `{{$}}{{$.}}`, `{{.Format "date"}}`, `{{created_at.Format "x"}}`,
	`Hi {{name}}`, `{{name}}`, `{{.x}}{{else}}`, `{{range .strs}}{{end}}{{end}}`, `{{with .x}}{{else if .y}}{{end}}`,
	// html/template contexts.
	`<p>{{.name}}</p>`, `<a href="{{.url}}">x</a>`, `<a href="/p?q={{.name}}">x</a>`, `<a href={{.url}}>x</a>`, `<a title='{{.html}}'>x</a>`,
	`<a href="javascript:{{.js}}">x</a>`, `<a href="{{.js}}">x</a>`, `<img src="{{.first}}.png">`, `<script>var x = {{.first}};</script>`,
	`<script>var x = "{{.html}}";</script>`, `<script>var u = {{.user}}; var n = {{.count}}; var b = {{.flag}}; var s = {{.strs}};</script>`,
	`<script>var m = {{.missing}};</script>`, `<style>p { color: {{.first}}; }</style>`, `<p style="color: {{.html}}">x</p>`,
	`<!-- {{.first}} -->x`, `<textarea>{{.html}}</textarea>`, `<title>{{.html}}</title>`, `<p {{.first}}="x">`, `<p class={{.name}}>`,
	`<a onclick="f({{.first}})">x</a>`, `<a href="{{.url}}#{{.name}}">x</a>`, `<a href="mailto:{{.first}}">x</a>`, `<div data-x="{{.html}}">`,
	`<p>{{.missing}}</p>`, `<p>{{.nul}}</p>`, `<p>{{.items}}</p>`, `<p>{{.count}} {{.price}} {{.flag}}</p>`, `<p title="{{.missing}}">`,
	`<p>{{printf "%s" .html}}</p>`, `<p>{{html .html}}</p>`, `<p>{{.html | html}}</p>`, `<p>{{urlquery .url}}</p>`, `<p>{{js .js}}</p>`,
	`<a href="{{.url | urlquery}}">x</a>`, `{{if .flag}}<a href="{{else}}<b title="{{end}}x">`, `<a href="{{if .flag}}{{.url}}{{end}}">`,
	`<script>{{range .strs}}f({{.}});{{end}}</script>`, `<p>{{range .strs}}<b>{{.}}</b>{{end}}</p>`, `<a href="{{.first}}`, `<script>var x = "{{.first}}`,
	`<p>{{formatDate .created_at "date"}}</p>`, `<p title="{{formatDate .created_at "human"}}">`, `<script>var d = {{formatDate .created_at "iso"}};</script>`,
	`<p>{{(inZone .created_at "Asia/Jakarta").Format "date"}}</p>`, `<p>{{inZone .created_at "UTC"}}</p>`, `<script>var t = {{inZone .created_at "UTC"}};</script>`,
	`<A HREF="{{.url}}">`, `<a href = "{{.url}}">`, `<a href='{{.url}}'>`, `<img srcset="{{.url}} 2x">`, `<p>{{.weird}}</p>`, `<p>{{.uni}}</p>`,
	`<a href="http://{{.first}}.com/{{.name}}?a={{.url}}">x</a>`, `<a href="{{.url}}?a={{.name}}&b={{.uni}}">`, `<p>{{.first}}<!-- c --></p>`,
	`<script>// {{.first}}
var a = 1;</script>`, `<script>/* {{.first}} */</script>`, `<script>var re = /{{.first}}/;</script>`, "<script>var s = `{{.first}}`;</script>",
	`<style>a { background: url({{.url}}); }</style>`, `<style>/* {{.first}} */</style>`, `<style>p { font-family: "{{.html}}"; }</style>`,
	`<script type="text/template"><p>{{.html}}</p></script>`, `<script type="application/json">{{.user}}</script>`, `<svg><text>{{.html}}</text></svg>`,
	`<input value="{{.html}}">`, `<input value={{.html}}>`, `<button disabled={{.flag}}>`, `<iframe srcdoc="{{.html}}">`,
	`{{define "x"}}<b>{{.}}</b>{{end}}<p>{{template "x" .name}}</p>`, `{{define "x"}}<a href="{{.}}">{{end}}{{template "x" .url}}`,
	`<p>{{.name}}`, `<a href="x`, `<a title="{{.first}}`, `<script>`, `<p title="{{if .flag}}a{{end}}">`, `<p {{if .flag}}checked{{end}}>`,
	`<{{.first}}>`, `<a {{.first}}>`, `<p>{{.first}}</P>`, `<a href="{{"javascript:alert(1)"}}">`, `<a href="{{"/ok"}}">`,
}

var fragments = []string{
	"text ", "<p>", "</p>", `<a href="`, `">`, "{{.first}}", "{{.name}}", "{{.missing}}", "{{.count}}", "{{.price}}", "{{.user.name}}",
	"{{if .flag}}", "{{if .off}}", "{{else}}", "{{end}}", "{{range .strs}}", "{{range .items}}", "{{with .user}}", "{{.}}", "{{.sku}}",
	"{{$x := .first}}", "{{$x}}", "{{len .strs}}", "{{index .strs 1}}", `{{printf "%v-%d" .count 3}}`, `{{eq .first "Ana"}}`,
	"{{.first | html}}", "{{js .first}}", `{{formatDate .created_at "date"}}`, "{{break}}", "{{- ", " -}}", "{{", "}}", "(", ")",
	"|", " ", "\n", `<script>`, `</script>`, `<b title='`, `'>`, "{{not .flag}}", "{{and .flag .count}}", "{{or .missing .first}}",
	"{{.nul}}", "{{.mixed}}", `{{print .strs "x" 1}}`, "{{$}}", "{{$.first}}", "{{range $i, $v := .nums}}{{$i}}{{$v}}{{end}}",
}

func run(src string, data any, html bool) map[string]any {
	r := map[string]any{"t": src}
	if html {
		r["h"] = true
	}
	var buf bytes.Buffer
	if html {
		t, err := htmltemplate.New("tpl").Funcs(usecases.Funcs).Parse(src)
		if err != nil {
			r["pe"] = err.Error()
			return r
		}
		if err := t.Execute(&buf, data); err != nil {
			r["e"] = err.Error()
			return r
		}
	} else {
		t, err := texttemplate.New("tpl").Funcs(usecases.Funcs).Parse(src)
		if err != nil {
			r["pe"] = err.Error()
			return r
		}
		if err := t.Execute(&buf, data); err != nil {
			r["e"] = err.Error()
			return r
		}
	}
	r["o"] = buf.String()
	return r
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
	rng := rand.New(rand.NewSource(11))
	for i := 0; i < 3000; i++ {
		var b strings.Builder
		for n := rng.Intn(7) + 1; n > 0; n-- {
			b.WriteString(fragments[rng.Intn(len(fragments))])
		}
		all = append(all, b.String())
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	for _, src := range all {
		for _, html := range []bool{false, true} {
			if err := enc.Encode(run(src, data, html)); err != nil {
				panic(err)
			}
		}
	}
}
