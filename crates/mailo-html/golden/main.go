// Command golden writes tests/data/outlook.txt: gsmail's outlook package
// (and IsHTML) on hand-picked and random input. The first line lists the
// sample strings; each other line is a kind ("outlook:" carries the
// AlreadyConverted, IsOutlookCompatible and IsHTML bits), the arguments
// comma-separated (hex, or sN for sample string N), and the result hex-encoded
// (over 48 bytes: "#" FNV-1a 64 ":" length; "panic" where gsmail panics). Run gen.sh.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"

	"mailo-html-golden/outlook"
)

var w = bufio.NewWriter(os.Stdout)

func h(s string) string { return hex.EncodeToString([]byte(s)) }

// fnv is FNV-1a 64: long outputs are recorded by digest and length.
func fnv(s string) string {
	x := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		x ^= uint64(s[i])
		x *= 1099511628211
	}
	return fmt.Sprintf("#%016x:%d", x, len(s))
}

func rec(kind string, args []string, f func() string) {
	res := func() (r string) {
		defer func() {
			if recover() != nil {
				r = "panic"
			}
		}()
		out := f()
		if len(out) > 48 && kind != "outlook-full" {
			return fnv(out)
		}
		return h(out)
	}()
	enc := make([]string, len(args))
	for i, a := range args {
		if j, ok := strIndex[a]; ok && kind != "outlook-full" && !strings.HasPrefix(kind, "outlook:") {
			enc[i] = "s" + strconv.Itoa(j)
		} else {
			enc[i] = h(a)
		}
	}
	fmt.Fprintf(w, "%s\t%s\t%s\n", kind, strings.Join(enc, ","), res)
}

var docs = []string{
	"", "x", "<p>Hello</p>", "<td></td>", "<TD class=a>  \n </td>", "<td><td></td>", "<td>x</td><td> </td>",
	"<table><tr><td></td></tr></table>", "<TABLE border=1><tr><td>a</td></tr></TABLE>", "<table role=\"x\">",
	"<table/>", "<table />", "<img src=a.png>", "<IMG src=a.png/>", "<img border=1 src=a>", "<img/>",
	"<!-- <table> --><table>", "<!-- open <table>", "<html><body>x</body></html>",
	"<!DOCTYPE html><html lang=\"fr\"><head><title>t</title></head><body class=\"b\"><p>x</p></body></html>",
	"<HTML><HEAD></HEAD><BODY>x</BODY></HTML>", "<html xmlns:v=\"urn:schemas-microsoft-com:vml\"><body></body></html>",
	"<html><head></head></html>", "<html>", "<html", "<head>", "<head", "<head><html>", "<html<head>x",
	"<body>no html</body>", "<html><body>no close", "<html><head><body></head></body>", "<body><html></html></body>",
	"<html><!--gsmail:outlook--></html>", "<p><!--gsmail:outlook--></p>", "<td\n>\t</TD >", "<td>&nbsp;</td>",
	"<table><td>", "a < b > c", "<", ">", "<<td>></td>", "<td a='>'></td>", "<tdx></td>", "<thead></thead>",
	"<html><head>\n</head>\n<body>\n<table width=600><tr><td></td></tr></table>\n<img src=\"x\">\n</body>\n</html>",
	"<html>\x00<body>\xff\xfe</body>", "<td>\u00a0</td>", "<td>\v</td>", "<td>\f</td>",
}

var htmlPieces = []string{
	"<html", "<HTML", "<head", "<HEAD", "<body", "<BODY", ">", "</body>", "</BODY>", "</head>", "</html>", "<td",
	"<TD", "</td>", "</Td>", " ", "\n", "\t", "\f", "\v", "<table", "<TABLE", " role=\"x\"", " lang=\"de\"",
	"xmlns:v=", "xmlns:o=\"o\"", "<img", "<IMG", " border=\"1\"", "/", "/>", "<!--", "-->", "<!--gsmail:outlook-->",
	"text", "é", "<p", "<div", "<h1", "<h7", "<!doctype", "<", "a=b", "'", "\"", "<tr", "&nbsp;", "\x00",
	"urn:schemas-microsoft-com:vml", "mso-line-height-rule: exactly", "<!--[if gte mso 9]>",
}

var strs = []string{
	"", " ", "x", "Click me", "<b>bold</b>", "a&b", "'\"<>&", "\u00a0", " \t\n", "é✓😀", "https://example.com/a?b=c",
	"javascript:alert(1)", "JavaScript:x", "data:text/html,<b>", "/relative", "mailto:a@b.c", "tel:+1", "cid:x@y",
	"//evil.com/x", "a:b", "foo/bar:baz", " https://x.test ", "http://[::1]/", "http://a:1:2/", "ftp://x",
	"color:red", "color:red; expression(alert(1))", "COLOR:RED</style>", "behavior:url(x)", "-MOZ-BINDING:x",
	"javascr\u0130pt:x", "<scr\u0130pt", "\u212a", "100%", "600px", "center", "#fff", "Arial", "Segoe UI",
	"Times New Roman;", "Font's \"x\"", "line1\nline2", strings.Repeat("abc ", 50), strings.Repeat("é", 140),
}

var ints = []int{-5, -1, 0, 1, 3, 16, 40, 100, 600, 1 << 40, 9223372036854775807 / 50}

var strIndex = map[string]int{}

func pick[T any](rng *rand.Rand, xs []T) T { return xs[rng.Intn(len(xs))] }

func main() {
	defer w.Flush()
	rng := rand.New(rand.NewSource(5))
	for i, x := range strs {
		if _, dup := strIndex[x]; !dup {
			strIndex[x] = i
		}
	}
	tbl := make([]string, len(strs))
	for i, x := range strs {
		tbl[i] = h(x)
	}
	fmt.Fprintf(w, "strs\t%s\t-\n", strings.Join(tbl, ","))

	all := append([]string{}, docs...)
	for i := 0; i < 10000; i++ {
		var b strings.Builder
		for n := rng.Intn(12) + 1; n > 0; n-- {
			b.WriteString(pick(rng, htmlPieces))
		}
		all = append(all, b.String())
	}
	all = append(all, strings.Repeat("x", 1020)+"<p>", strings.Repeat("x", 1019)+"<p>", strings.Repeat("x", 1018)+"<p>")
	for _, d := range docs {
		rec("outlook-full", []string{d}, func() string { return string(outlook.ToOutlookHTML([]byte(d))) })
	}
	for _, d := range all {
		flags := ""
		for _, b := range []bool{outlook.AlreadyConverted([]byte(d)), outlook.IsOutlookCompatible([]byte(d)), outlook.IsHTML([]byte(d))} {
			flags += map[bool]string{true: "1", false: "0"}[b]
		}
		rec("outlook:"+flags, []string{d}, func() string { return string(outlook.ToOutlookHTML([]byte(d))) })
	}
	for _, s := range strs {
		rec("safeurl", []string{s}, func() string { return outlook.SafeURL(s) })
	}
	for i := 0; i < 1500; i++ {
		s1, s2, s3, s4 := pick(rng, strs), pick(rng, strs), pick(rng, strs), pick(rng, strs)
		n1, n2, n3, n4 := pick(rng, ints), pick(rng, ints), pick(rng, ints), pick(rng, ints)
		d := strconv.Itoa
		rec("safeurl", []string{s1 + s2}, func() string { return outlook.SafeURL(s1 + s2) })
		rec("table", []string{s1, s2, s3, s4}, func() string { return outlook.MSOTable(s1, s2, s3, s4) })
		rec("spacer", []string{d(n1)}, func() string { return outlook.MSOSpacer(n1) })
		rec("ghost", []string{s1, s2, s3}, func() string { return outlook.WrapInGhostTable(s1, s2, s3) })
		rec("msoonly", []string{s1}, func() string { return outlook.MSOOnly(s1) })
		rec("hide", []string{s1}, func() string { return outlook.HideFromMSO(s1) })
		rec("preheader", []string{s1}, func() string { return outlook.MSOPreheader(s1) })
		rec("pretrunc", []string{s1 + s2, d(n1 % 200)}, func() string { return outlook.MSOPreheaderTruncated(s1+s2, n1%200) })
		rec("emoji", []string{s1}, func() string { return outlook.MSOEmoji(s1) })
		rec("layout", []string{d(n1), s1, s2, s3, s4}, func() string { return outlook.MSOEmailLayout(n1, s1, s2, s3, s4) })
		cfg := outlook.ButtonConfig{Text: s1, Link: s2, Width: n1, Height: n2, Color: s3, BgColor: s4, BorderRadius: n3, FontSize: n4, FontFamily: pick(rng, strs), FontWeight: pick(rng, strs)}
		rec("button", []string{cfg.Text, cfg.Link, d(cfg.Width), d(cfg.Height), cfg.Color, cfg.BgColor, d(cfg.BorderRadius), d(cfg.FontSize), cfg.FontFamily, cfg.FontWeight},
			func() string { return outlook.MSOButton(cfg) })
		rec("image", []string{s1, s2, d(n1), d(n2), s3}, func() string { return outlook.MSOImage(s1, s2, n1, n2, s3) })
		fonts := []string{s1, s2, s3}[:rng.Intn(4)]
		rec("fonts", fonts, func() string { return outlook.MSOFontStack(fonts...) })
		rec("background", []string{s1, s2, d(n1), d(n2), s3}, func() string { return outlook.MSOBackground(s1, s2, n1, n2, s3) })
		cols := []string{s1, s2, s3}[:rng.Intn(4)]
		widths := []int{n1, n2}[:rng.Intn(3)]
		wargs := []string{}
		for _, x := range widths {
			wargs = append(wargs, d(x))
		}
		rec("columns", append([]string{strings.Join(wargs, " ")}, cols...), func() string { return outlook.MSOColumns(widths, cols...) })
		items := []string{s1, s2, s3}[:rng.Intn(4)]
		style := pick(rng, strs)
		rec("bullets", append([]string{s4, style}, items...), func() string { return outlook.MSOBulletList(items, s4, style) })
	}
}
