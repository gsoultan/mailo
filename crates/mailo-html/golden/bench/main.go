// Command bench times gsmail's ToOutlookHTML on mail.html, for comparison
// with `cargo run --release --example outlook_bench`. Run gen.sh first,
// then `GOTOOLCHAIN=go1.27.5 go run ./bench` from golden/.
package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"time"

	"mailo-html-golden/outlook"
)

func main() {
	doc, err := os.ReadFile("bench/mail.html")
	if err != nil {
		panic(err)
	}
	n := 100_000
	if s := os.Getenv("N"); s != "" {
		n, _ = strconv.Atoi(s)
	}
	out := outlook.ToOutlookHTML(doc)
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	start := time.Now()
	for i := 0; i < n; i++ {
		out = outlook.ToOutlookHTML(doc)
	}
	el := time.Since(start)
	runtime.ReadMemStats(&m1)
	fmt.Printf("ToOutlookHTML %d bytes in, %d out: %.0f ns/op, %.1f allocs/op, %.0f B/op\n", len(doc), len(out),
		float64(el.Nanoseconds())/float64(n), float64(m1.Mallocs-m0.Mallocs)/float64(n), float64(m1.TotalAlloc-m0.TotalAlloc)/float64(n))
}
