// Command dategold writes the golden corpus for mailo-template's date
// helpers: panmail's formatDate and inZone (template_time.go, copied by
// gen.sh) and Go's time.Format and time.Parse, each run by Go itself.
package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"time"
)

type rec map[string]any

var out = json.NewEncoder(os.Stdout)

func emit(r rec) {
	out.SetEscapeHTML(false)
	if err := out.Encode(r); err != nil {
		panic(err)
	}
}

func result(r rec, s string, err error) {
	if err != nil {
		r["e"] = true
		if r["k"] != "parse" {
			r["e"] = err.Error()
		}
	} else {
		r["o"] = s
	}
	emit(r)
}

var values = []any{
	"2026-12-01T09:30:00Z", "2026-12-01T09:30:00.123456789Z", "2026-12-01T09:30:00.5+07:00",
	"2026-12-01T23:30:00-05:00", "2026-03-08T06:59:59Z", "2026-03-08T07:00:00Z", "2026-11-01T05:30:00Z",
	"2026-06-30T12:00:00+05:45", "2026-12-01T09:30:00", "2026-12-01 09:30:00", "2026-12-01 09:30",
	"2026-12-01", "2026/12/01", "2026-12-01 09:30:00 +0700 WIB", "2026-12-01 09:30:00.25 -0500 EST",
	"2026-12-01 09:30:00+07:00", "Tue, 01 Dec 2026 09:30:00 GMT", "Tue, 01 Dec 2026 09:30:00 +0700",
	"Tue, 01 Dec 2026 09:30:00 PST", "Tue, 01 Dec 2026 09:30:00 GMT+3", "2024-02-29T00:00:00Z",
	"2026-02-29T00:00:00Z", "2026-13-01", "26-12-01", "yesterday", "", "2026-12-01T24:00:00Z",
	"0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "2026-12-01T09:30:00+00:00", "2026-12-01T09:30:00 UTC",
	1764581400.0, 1764581400123.0, 1764581400.9, 123.0, 1e10, -1764581400.0, nil, true,
	[]any{"x"}, map[string]any{"a": 1},
}

var layouts = []string{
	"", "  ", "date", "TIME", "DateTime", "iso", "iso8601", "rfc3339", "rfc1123", "kitchen", "short", "long", "human",
	"DD/MM/YYYY", "DD/MM/YYYY HH:mm", "YYYY-MM-DD HH:mm:ss.SSS ZZ", "MMMM D, YYYY h:mm a", "DDDD, DD MMM YY",
	"hh:mm A ZZZ", "D/M", "YYYY", "Do MMMM", "2026-12-01", "2026-12-01 14:05", "12/01/2026", "01/12/2026",
	"December 1, 2026", "1 Dec 2026", "09:30", "9:30 PM", "2026", "2006-01-02", "Jan 2, 2006", "15:04:05",
	"Mon Jan _2 15:04:05 MST 2006", "2006-01-02T15:04:05.000Z07:00", "02 Jan 06 15:04 -0700", "3:04:05.999999pm",
	"__2 002 Z07 -07:00:00", "Monday January", "Mon, 02 Jan 2006 15:04:05 -0700", "hello world", "Date: 2006",
}

var zones = []string{"", "UTC", "Asia/Jakarta", "America/New_York", "Europe/London", "Australia/Lord_Howe",
	"Asia/Kolkata", "America/St_Johns", "Pacific/Chatham", "Etc/GMT+5", "Not/AZone", "../etc/passwd", "Local"}

func main() {
	for _, v := range values {
		for _, l := range layouts {
			for _, z := range []string{"", "Asia/Jakarta", "America/New_York"} {
				var s string
				var err error
				if z == "" {
					s, err = formatDate(v, l)
				} else {
					s, err = formatDate(v, l, z)
				}
				result(rec{"k": "fd", "v": v, "l": l, "z": z}, s, err)
			}
		}
		for _, z := range zones {
			t, err := inZone(v, z)
			s := ""
			if err == nil {
				s = t.String() + "|" + t.Format("short") + "|" + t.Format("DD MMM YYYY HH:mm ZZZ")
			}
			result(rec{"k": "in", "v": v, "z": z}, s, err)
		}
	}

	r := rand.New(rand.NewSource(7))
	chunks := []string{"January", "Jan", "1", "01", "Monday", "Mon", "2", "_2", "02", "__2", "002", "15", "3", "03",
		"4", "04", "5", "05", "2006", "06", "PM", "pm", "MST", "Z0700", "Z07:00", "-0700", "-07:00", "-07", "Z07",
		"-070000", "Z070000", "-07:00:00", "Z07:00:00", ".000", ".999", ",000", ".9", ".000000000", ".99999999999",
		" ", "-", "/", ":", "T", "x", "Ja", "Mo", "Janet", "Monster", "_", "0", "7", "12", "é"}
	layoutOf := func() string {
		var b strings.Builder
		for i := r.Intn(8) + 1; i > 0; i-- {
			b.WriteString(chunks[r.Intn(len(chunks))])
		}
		return b.String()
	}
	locs := map[string]*time.Location{}
	for _, z := range zones[:10] {
		loc, err := time.LoadLocation(z)
		if err != nil {
			panic(err)
		}
		locs[z] = loc
	}
	for i := 0; i < 2000; i++ {
		sec := r.Int63n(int64(14000)*365*86400) - int64(2000)*365*86400*2
		if i%2 == 0 {
			sec = 946684800 + r.Int63n(300*365*86400)
		}
		nsec := r.Int63n(1e9)
		if i%3 == 0 {
			nsec = 0
		}
		z := zones[r.Intn(10)]
		l := layoutOf()
		t := time.Unix(sec, nsec).In(locs[z])
		emit(rec{"k": "fmt", "s": sec, "n": nsec, "z": z, "l": l, "o": t.Format(l)})
		// Parse what was formatted, sometimes after a small change.
		v := t.Format(l)
		if i%4 == 0 && len(v) > 0 {
			p := r.Intn(len(v))
			v = v[:p] + chunks[r.Intn(len(chunks))] + v[p+1:]
		}
		pt, err := time.Parse(l, v)
		s := ""
		if err == nil {
			s = pt.Format("2006-01-02 15:04:05.999999999 Z07:00:00 MST") + "|" + fmt.Sprint(pt.Unix())
		}
		result(rec{"k": "parse", "l": l, "v": v}, s, err)
	}
}
