// Command golden writes tests/data/url.txt (hex input, tab, hex output or -): url.Parse and URL.String as
// Go 1.27 does them, for a hand-picked list and random combinations.
// Run with gen.sh (GOTOOLCHAIN=go1.27.5, the toolchain gsmail builds with).
package main

import (
	"bufio"
	"encoding/hex"
	"math/rand"
	"net/url"
	"os"
	"strings"
)

var cases = []string{
	"", "*", "/", "//", "///", "a", "http://example.com", "https://Example.COM/a b?x=1#f g",
	"HTTP://u:p@h:80/%2A", "%2A", "/%2A", "/%2a", "mailto:a@b.c", "mailto:", "tel:+1-555", "cid:img1@x",
	"javascript:alert(1)", "JavaScript:alert(1)", " http://a", "data:text/html,<b>", "vbscript:x",
	"http://[::1]/", "http://[::1%25eth0]:8/", "http://[::1%eth0]/", "http://[1.2.3.4]/", "http://[::ffff:1.2.3.4]/",
	"http://[fe80::1%25]/", "http://[::1]:x/", "http://[::1", "http://a[b]/", "http://a:1:2/", "ftp://a:1:2/",
	"http://a:/", "http://:80/", "http://a b/", "http://a%20b/", "http://a%41b/", "http://a%C3%A9/", "http://u@/",
	"http://@h/", "http://u:@h/", "http://u:p:q@h/", "http://u%40x@h/", "http://u x@h/", "http://ü@h/",
	":x", "a:b/c", "ab/c:d", "./a:b", "a/b:c", "x:y", "1a:b", "+a:b", "a+b:c", "?", "a?", "a??", "?a?", "#", "a#",
	"a#b#c", "a#%", "a#%zz", "a#%41", "a#b c", "a#!()*", "a#'", "/a%", "/a%2", "/a%zz", "/%2F", "x:/%2F", "x://%2F",
	"x:/", "x:/a", "x:///a", "///a", "//a/b", "//a?b#c", "/a?b?c", "/a?", "a b", "a\tb", "a\x7fb", "a#\x01",
	"http://x/é", "http://x/%E9", "/a;b,c$d&e+f=g:h@i", "/a[b]", "/a'b", "/a\"b", "/a<b>", "/a\\b", "/a^b`c{d}|",
	"https://h/p?q=<x>&y='z'#a<b", "HTTPS://H/", "hTtP://h", "http:x", "http:/x", "http:///x", "http://x:65536/",
}

var pieces = []string{
	"http", "https", "mailto", "ftp", ":", "//", "/", "?", "#", "@", "[", "]", "%", "%2", "%25", "%41", "%e9", "%ZZ",
	"::1", "1.2.3.4", "ffff", "a", "B", "0", "80", " ", "'", "\"", "<", ">", "&", "+", ";", "=", "*", "!", "é", "\t",
	"\\", "x.com", "u", "p", ".", "..", "-", "_", "~", "$", ",", "(", ")",
}

func main() {
	all := append([]string{}, cases...)
	rng := rand.New(rand.NewSource(11))
	for i := 0; i < 20000; i++ {
		var b strings.Builder
		for n := rng.Intn(8) + 1; n > 0; n-- {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}
		all = append(all, b.String())
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for _, in := range all {
		out := "-"
		if u, err := url.Parse(in); err == nil {
			out = hex.EncodeToString([]byte(u.String()))
		}
		w.WriteString(hex.EncodeToString([]byte(in)) + "\t" + out + "\n")
	}
}
