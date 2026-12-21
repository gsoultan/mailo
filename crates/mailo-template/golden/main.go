// Command hbgold writes the golden corpus for mailo-template's Handlebars
// engine: each case is rendered by raymond v2.0.2 itself, with data that has
// been through JSON (as panmail's structpb data has), in HTML mode and in
// panmail's plain-text mode (strings marked SafeString).
package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aymerick/raymond"
)

type Test struct {
	name     string
	input    string
	data     interface{}
	privData map[string]interface{}
	helpers  map[string]interface{}
	partials map[string]string
	output   interface{}
}

// markSafeForPlainText is panmail's, from template_renderer.go.
func markSafeForPlainText(value any) any {
	switch v := value.(type) {
	case string:
		return raymond.SafeString(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[k] = markSafeForPlainText(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = markSafeForPlainText(item)
		}
		return out
	default:
		return value
	}
}

type result struct {
	Out   *string `json:"o,omitempty"`
	Err   bool    `json:"e,omitempty"`
	Parse bool    `json:"pe,omitempty"`
}

type record struct {
	Name   string  `json:"n"`
	Tpl    string  `json:"t"`
	Data   string  `json:"-"`
	DataID int     `json:"d"`
	HTML   *result `json:"h"`
	Text   *result `json:"p"`
}

func once(tpl string, data any) (res result) {
	t, err := raymond.Parse(tpl)
	if err != nil {
		return result{Parse: true}
	}
	defer func() {
		if r := recover(); r != nil {
			res = result{Err: true}
		}
	}()
	out, err := t.Exec(data)
	if err != nil {
		return result{Err: true}
	}
	return result{Out: &out}
}

// render runs a case enough times to catch Go's random map order, and
// reports nil when the output is not deterministic.
func render(tpl string, data any) *result {
	first := once(tpl, data)
	for i := 0; i < 24; i++ {
		r := once(tpl, data)
		if r.Err != first.Err || r.Parse != first.Parse || (r.Out == nil) != (first.Out == nil) || (r.Out != nil && *r.Out != *first.Out) {
			return nil
		}
	}
	return &first
}

var records []record

func add(name, tpl string, raw any) {
	enc, err := json.Marshal(raw)
	if err != nil {
		return
	}
	var data any
	if err := json.Unmarshal(enc, &data); err != nil {
		return
	}
	h := render(tpl, data)
	p := render(tpl, markSafeForPlainText(data))
	if h == nil || p == nil {
		return
	}
	records = append(records, record{Name: name, Tpl: tpl, Data: string(enc), HTML: h, Text: p})
}

func addTests(group string, tests []Test) {
	for _, t := range tests {
		if len(t.helpers) > 0 || len(t.partials) > 0 || t.privData != nil {
			continue
		}
		add(group+": "+t.name, t.input, t.data)
	}
}

func addSpecs() {
	files, _ := filepath.Glob("specs/*.json")
	sort.Strings(files)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			panic(err)
		}
		var spec struct {
			Tests []struct {
				Name     string         `json:"name"`
				Template string         `json:"template"`
				Data     any            `json:"data"`
				Partials map[string]any `json:"partials"`
			} `json:"tests"`
		}
		if err := json.Unmarshal(b, &spec); err != nil {
			panic(err)
		}
		for _, t := range spec.Tests {
			if len(t.Partials) > 0 {
				continue
			}
			add("mustache "+filepath.Base(f)+": "+t.Name, t.Template, t.Data)
		}
	}
}

// ---- handwritten cases -------------------------------------------------

var mailData = map[string]any{
	"name":    "Tom & Jerry",
	"first":   "Ana",
	"quote":   `She said "hi" <b>'now'</b>`,
	"count":   0,
	"total":   1234.5,
	"big":     1e21,
	"small":   1e-7,
	"neg":     -2,
	"ok":      true,
	"no":      false,
	"empty":   "",
	"nothing": nil,
	"url":     "https://example.com/?a=1&b=2",
	"items": []any{
		map[string]any{"sku": "A-1", "qty": 2, "price": 9.99, "tags": []any{"new", "sale"}},
		map[string]any{"sku": "B<2>", "qty": 1, "price": 100, "tags": []any{}},
		map[string]any{"sku": "C&3", "qty": 0, "price": 0.5, "note": nil},
	},
	"strs":    []any{"a", "b'c", "<d>"},
	"nested":  []any{[]any{1, 2}, []any{3}, []any{}},
	"one":     map[string]any{"only": "1 & 2"},
	"user":    map[string]any{"name": "Bo", "address": map[string]any{"city": "Jakarta <ID>", "zip": "10110"}},
	"flags":   map[string]any{"a": true},
	"mixed":   []any{"s", 1.5, true, nil, map[string]any{"k": "v"}, []any{"x", 2}},
	"objs":    map[string]any{"b": 2, "a": "x", "c": []any{true, nil}, "d": map[string]any{"z": 1e6}},
	"numbers": []any{0, 1, 1e6, 1234567, 0.0001, 0.00001, -0.5, 1e100},
	"if":      "a field named if",
	"this":    "a field named this",
	"lookup":  "a field named lookup",
	"foo bar": "spaced key",
	"0":       "zero key",
}

var handwritten = []string{
	"Hello {{name}}!",
	"Hello {{{name}}}!",
	"Hello {{&name}}!",
	"{{quote}}|{{{quote}}}",
	"{{count}} {{total}} {{big}} {{small}} {{neg}} {{ok}} {{no}} [{{empty}}] [{{nothing}}] [{{missing}}]",
	"{{url}}",
	"{{#each items}}{{@index}}:{{sku}} x{{qty}} @ {{price}}{{#if @first}} (first){{/if}}{{#if @last}} (last){{/if}}\n{{/each}}",
	"{{#each items}}{{#each tags}}{{this}}{{#unless @last}}, {{/unless}}{{else}}none{{/each}};{{/each}}",
	"{{#each items as |item i|}}{{i}}={{item.sku}}/{{@index}}/{{@../index}} {{/each}}",
	"{{#each strs}}[{{.}}]{{/each}}",
	"{{#each nested}}({{#each this}}{{this}}{{/each}}){{/each}}",
	"{{#each one}}{{@key}}={{this}}{{/each}}",
	"{{#each user}}{{@key}}{{/each}}",
	"{{#with user}}{{name}} in {{address.city}} ({{../name}}){{/with}}",
	"{{#with user.address as |a|}}{{a.city}}-{{a.zip}}{{/with}}",
	"{{#with missing}}yes{{else}}no{{/with}}",
	"{{#if ok}}yes{{else}}no{{/if}} {{#if no}}yes{{else}}no{{/if}} {{#unless ok}}u{{else}}nu{{/unless}}",
	"{{#if count}}c{{else if total}}t{{else}}n{{/if}}",
	"{{#if empty}}e{{else if nothing}}n{{else if items}}i{{/if}}",
	"{{#if count includeZero=true}}z{{else}}nz{{/if}}",
	"{{#each items}}{{#if @index includeZero=true}}[{{@index}}]{{/if}}{{/each}}",
	"{{#items}}<{{sku}}>{{/items}}",
	"{{^items}}none{{/items}}{{^missing}}none{{/missing}}",
	"{{#one}}{{only}}{{/one}}",
	"{{#ok}}{{name}}{{/ok}}",
	"{{#name}}{{this}}{{/name}}",
	"{{items}}",
	"{{strs}}",
	"{{one}}",
	"{{user}}",
	"{{mixed}}",
	"{{objs}}",
	"{{numbers}}",
	"{{#with items}}{{sku}}{{/with}}",
	"{{#with items}}{{#each sku}}{{this}},{{/each}}{{/with}}",
	"{{#with items}}{{#if note}}has{{else}}not{{/if}}{{/with}}",
	"{{items.0.sku}} {{items.[1].sku}} {{items.5.sku}} {{strs.2}}",
	"{{[foo bar]}} {{[0]}} {{this.[foo bar]}}",
	"{{lookup user \"name\"}} {{lookup items 1}} {{lookup strs 0}} {{lookup missing \"x\"}}",
	"{{lookup user.address \"city\"}}",
	"{{#with (lookup items 0)}}{{sku}}{{/with}}",
	"{{#if (equal first \"Ana\")}}hi Ana{{else}}who?{{/if}}",
	"{{#if (equal count 0)}}zero{{/if}}",
	"{{#equal first \"Ana\"}}match{{/equal}}{{#equal first \"Bob\"}}match{{/equal}}",
	"{{log name}}after",
	"{{@root.name}} {{#each items}}{{@root.first}}{{/each}}",
	"{{#each items}}{{../name}}|{{/each}}",
	"{{this.name}} {{./name}}",
	"{{\"name\"}} {{\"first\"}} {{1}} {{true}}",
	"{{if}}",
	"{{lookup}}",
	"{{#each}}x{{/each}}",
	"{{#if ok extra}}x{{/if}}",
	"{{#with user as |u|}}{{#each u.address as |v k|}}{{k}}={{v}};{{/each}}{{/with}}",
	"{{! a comment }}x{{!-- another {{name}} --}}y",
	"  {{#if ok}}\n  line\n  {{/if}}\n",
	"{{#each strs}}\n  - {{this}}\n{{/each}}\n",
	"a {{~name~}} b",
	"a\n{{~#if ok~}}\n  b\n{{~/if~}}\nc",
	"{{#if ok}}\n{{else}}\n{{/if}}",
	"\\{{name}} \\\\{{name}}",
	"{{{{raw}}}} {{name}} {{{{/raw}}}}",
	"{{> partial}}",
	"{{#each items}}{{@key}}{{/each}}",
	"{{@index}}{{@first}}",
	"{{#each items}}{{#with this}}{{@index}}{{/with}}{{/each}}",
	"{{#each numbers}}{{this}} {{/each}}",
	"{{name.length}}",
	"{{.}}",
	"{{#each items}}{{qty}}{{#if qty}}+{{/if}}{{/each}}",
	"<p>Hi {{first}},</p>\n<table>\n{{#each items}}\n  <tr><td>{{sku}}</td><td>{{qty}}</td></tr>\n{{/each}}\n</table>\n",
	"{{#unless items}}empty{{else}}{{#each items}}{{sku}} {{/each}}{{/unless}}",
	"{{first}}{{",
	"{{#if ok}}unclosed",
	"{{/if}}",
	"{{#if ok}}x{{/each}}",
	"Hello {{.Name}}",
	"{{ name }}{{   first   }}",
	"{{name\n}}",
	"{{#each items}}{{this.sku}}{{else}}none{{/each}}",
	"{{#each missing}}x{{else}}none{{/each}}",
	"{{#each count}}x{{else}}none{{/each}}",
	"{{#each ok}}x{{else}}none{{/each}}",
	"{{#each name}}x{{else}}none{{/each}}",
	"{{#with count}}x{{else}}none{{/with}}",
	"{{#with ok}}{{this}}{{/with}}",
	"{{#with name}}{{this}}{{/with}}",
	"{{#with nested}}{{0}}{{/with}}",
	"{{#with strs}}[{{1}}]{{/with}}",
	"{{-1}} {{1.5}} {{\"-1\"}}",
	"{{#with strs}}{{lookup this 1}}{{/with}}",
	"{{lookup strs \"1\"}} {{lookup strs \"01\"}} {{lookup strs \"9\"}}",
	"{{#each objs.c}}[{{this}}]{{/each}}",
	"{{#each mixed}}{{this}}|{{/each}}",
	"{{#each mixed}}{{#if this}}T{{else}}F{{/if}}{{/each}}",
	"{{#each items as |item|}}{{#each item.tags as |tag|}}{{item.sku}}:{{tag}} {{/each}}{{/each}}",
	"{{#each items as |a b|}}{{b}}{{/each}}",
	"{{#with one as |o|}}{{o.only}}{{o}}{{/with}}",
	"{{#with user}}{{#with address}}{{city}}/{{../name}}/{{../../first}}{{/with}}{{/with}}",
	"{{#each items}}{{#each tags}}{{@../index}}.{{@index}} {{/each}}{{/each}}",
	"{{#if (lookup user \"name\")}}named{{/if}}",
	"{{lookup (lookup user \"address\") \"zip\"}}",
	"{{#with (lookup user \"address\")}}{{zip}}{{/with}}",
	"{{if.length}}{{this.if}}",
	"{{#if this}}root truthy{{/if}}",
	"{{else}}",
	"{{#if ok}}a{{^}}b{{/if}}{{#if no}}a{{^}}b{{/if}}",
	"{{#each items}}{{sku}}{{^}}none{{/each}}",
	"{{#if ok}}{{else if no}}{{else}}{{/if}}x",
	"{{#if ok~}}  x  {{~/if}}",
	"{{~#if ok}} y {{/if~}} z",
	"{{name}} {{{name}}} {{{{raw}}}}{{{{/raw}}}}",
	"{{true}}{{false}}{{null}}{{undefined}}",
	"{{#if true}}t{{/if}}{{#if 0}}z{{/if}}{{#if \"\"}}e{{/if}}{{#if \"x\"}}x{{/if}}",
	"{{#unless 0 includeZero=true}}nz{{else}}z{{/unless}}",
	"{{#if 0 includeZero=true}}z{{/if}}",
	"{{#if 0.0 includeZero=true}}z{{else}}nz{{/if}}",
	"{{#each strs}}{{@key}}-{{@last}}-{{@first}} {{/each}}",
	"{{#each one}}{{@key}}-{{@index}}-{{@first}}-{{@last}}{{/each}}",
	"{{@foo}}{{@name}}{{#each items}}{{@sku}}{{/each}}",
	"{{#each items}}{{#each ../strs}}{{this}}{{/each}}{{/each}}",
	"{{#each items}}{{lookup ../strs @index}}{{/each}}",
	"{{#each strs as |s|}}{{#each ../items as |it|}}{{s}}{{it.qty}} {{/each}}{{/each}}",
	"{{#with user as |u|}}{{#with u.address}}{{u.name}}{{city}}{{/with}}{{/with}}",
	"{{#each items}}{{#with tags as |t|}}{{t}}{{t.0}}{{/with}}{{/each}}",
	"{{#with 1}}{{this}}{{/with}}{{#with \"s\"}}{{this}}{{/with}}",
	"{{#with items as |x|}}{{x.sku}}{{/with}}",
	"{{(lookup user \"name\")}}",
	"{{#with (equal 1 1)}}{{this}}{{/with}}",
	"{{equal 1 1}}",
	"{{#each (lookup objs \"c\")}}{{this}}{{/each}}",
	"Totals: {{#each items}}{{price}}{{#unless @last}} + {{/unless}}{{/each}}",
	"{{#each nested as |row r|}}{{#each row as |cell c|}}{{r}}{{c}}={{cell}} {{/each}}{{/each}}",
	"{{#each items}}{{#each tags}}{{../sku}}:{{this}} {{/each}}{{/each}}",
	"{{#each items}}{{@root.one.only}}{{/each}}",
	"x {{!-- comment --}}\n{{name}}",
	"{{!--\n  standalone comment\n--}}\nline\n",
	"  {{! standalone }}\nline",
	"{{#with user}}\n  {{name}}\n{{/with}}\n",
	"\n{{#each strs}}\n{{this}}\n{{/each}}\n\n",
	"{{#if ok}}\r\n  crlf\r\n{{/if}}\r\n",
	"{{#if ok}}a{{else}}\n  b\n{{/if}}",
	"{{#if no}}\na\n{{else if ok}}\nb\n{{else}}\nc\n{{/if}}\n",
	"{{#if no}}\na\n  {{else if ok}}\n  b\n  {{else}}\nc\n{{/if}}\n",
	"{{#each items}}{{qty}}{{/each}}",
	"{{numbers.3}} {{numbers.6}} {{numbers.7}}",
	"{{objs.d}} {{objs.d.z}}",
	"émoji ✓ {{name}} 日本",
	"{{#each items}}{{#each this}}{{@key}}={{this}};{{/each}}|{{/each}}",
}

// ---- random cases ------------------------------------------------------

var paths = []string{
	"name", "first", "quote", "count", "total", "ok", "no", "empty", "nothing", "missing",
	"items", "strs", "nested", "one", "user", "user.name", "user.address.city", "items.[0].sku",
	"items.[1]", "strs.[1]", "this", ".", "../name", "../first", "@root.name", "@root.items.[0].qty",
	"@index", "@first", "@last", "@key", "@../index", "[foo bar]", "sku", "qty", "tags", "price",
	"only", "city", "x", "x.sku", "i", "mixed", "objs.c", "numbers", "numbers.[7]", "big", "small",
}

var texts = []string{"", " ", "a", "<b>", "&", "\n", "  \n", "x y", "'q'", "\"", "\r\n", "\t", "é"}

type gen struct {
	r *rand.Rand
}

func (g *gen) pick(xs []string) string { return xs[g.r.Intn(len(xs))] }

func (g *gen) param() string {
	switch g.r.Intn(10) {
	case 0:
		return fmt.Sprintf("%q", g.pick(texts))
	case 1:
		return fmt.Sprint(g.r.Intn(3) - 1)
	case 2:
		return "(lookup " + g.pick(paths) + " " + g.param() + ")"
	default:
		return g.pick(paths)
	}
}

func (g *gen) mustache() string {
	open, close := "{{", "}}"
	switch g.r.Intn(8) {
	case 0:
		open, close = "{{{", "}}}"
	case 1:
		open, close = "{{~", "~}}"
	case 2:
		open = "{{&"
	}
	switch g.r.Intn(10) {
	case 0:
		return open + "lookup " + g.param() + " " + g.param() + close
	case 1:
		return "{{!" + g.pick(texts) + "}}"
	default:
		return open + g.pick(paths) + close
	}
}

func (g *gen) block(depth int) string {
	ws := func() string {
		if g.r.Intn(3) == 0 {
			return g.pick([]string{"~", ""})
		}
		return ""
	}
	bp := ""
	if g.r.Intn(4) == 0 {
		bp = " as |x i|"
	}
	body := g.body(depth + 1)
	alt := ""
	if g.r.Intn(2) == 0 {
		alt = "{{" + ws() + "else" + ws() + "}}" + g.body(depth+1)
	}
	nl := func() string {
		if g.r.Intn(3) == 0 {
			return "\n"
		}
		return ""
	}
	var head, name string
	switch g.r.Intn(9) {
	case 0:
		name, head = "if", "if "+g.param()
		if g.r.Intn(3) == 0 {
			head += " includeZero=true"
		}
	case 1:
		name, head = "unless", "unless "+g.param()
	case 2:
		name, head = "with", "with "+g.param()+bp
	case 3, 4:
		name, head = "each", "each "+g.param()+bp
	case 5:
		name, head = "if", "if (equal "+g.param()+" "+g.param()+")"
	case 6:
		p := g.pick([]string{"items", "strs", "one", "user", "ok", "name", "missing", "nested", "count"})
		name, head = p, p
	case 7:
		p := g.pick([]string{"items", "strs", "ok", "missing", "empty"})
		return nl() + "{{" + ws() + "^" + p + ws() + "}}" + body + "{{" + ws() + "/" + p + ws() + "}}" + nl()
	default:
		name, head = "if", "if "+g.param()
		alt = "{{else if " + g.param() + "}}" + g.body(depth+1) + alt
	}
	return nl() + "{{" + ws() + "#" + head + ws() + "}}" + nl() + body + alt + nl() + "{{" + ws() + "/" + name + ws() + "}}" + nl()
}

func (g *gen) body(depth int) string {
	var b strings.Builder
	n := g.r.Intn(4)
	for i := 0; i < n; i++ {
		switch k := g.r.Intn(10); {
		case k < 3:
			b.WriteString(g.pick(texts))
		case k < 7 || depth >= 3:
			b.WriteString(g.mustache())
		default:
			b.WriteString(g.block(depth))
		}
	}
	return b.String()
}

func main() {
	addTests("basic", basicTests)
	addTests("blocks", blocksTests)
	addTests("builtins", builtinsTests)
	addTests("data", dataTests)
	addTests("helpers", helpersTests)
	addTests("subexpressions", subexpressionsTests)
	addTests("whitespace", whitespaceControlTests)
	addSpecs()
	for i, tpl := range handwritten {
		add(fmt.Sprintf("handwritten %d", i), tpl, mailData)
	}
	g := &gen{r: rand.New(rand.NewSource(1))}
	for i := 0; i < 2500; i++ {
		add(fmt.Sprintf("random %d", i), g.body(0), mailData)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	ids := map[string]int{}
	var datas []json.RawMessage
	for i := range records {
		id, ok := ids[records[i].Data]
		if !ok {
			id = len(datas)
			ids[records[i].Data] = id
			datas = append(datas, json.RawMessage(records[i].Data))
		}
		records[i].DataID = id
	}
	if err := enc.Encode(datas); err != nil {
		panic(err)
	}
	for _, r := range records {
		if err := enc.Encode(r); err != nil {
			panic(err)
		}
	}
	fmt.Fprintln(os.Stderr, len(records), "cases")
}
