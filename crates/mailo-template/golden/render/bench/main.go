// Command bench times panmail's renderer on the cases in cases.json, warm,
// for comparison with `cargo run --release --example renderer_bench`.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"time"

	"mailo-template-golden-render/usecases"
)

type benchCase struct {
	Name string `json:"name"`
	HTML bool   `json:"html"`
	Tpl  string `json:"tpl"`
}

func main() {
	var cases []benchCase
	var data any
	for path, v := range map[string]any{"bench/cases.json": &cases, "data.json": &data} {
		raw, err := os.ReadFile(path)
		if err != nil {
			panic(err)
		}
		if err := json.Unmarshal(raw, v); err != nil {
			panic(err)
		}
	}
	n := 200_000
	if s := os.Getenv("N"); s != "" {
		n, _ = strconv.Atoi(s)
	}
	r := usecases.NewTemplateRenderer()
	for _, c := range cases {
		out, err := r.Render(c.Tpl, data, c.HTML)
		if err != nil {
			panic(err)
		}
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		start := time.Now()
		for i := 0; i < n; i++ {
			if _, err := r.Render(c.Tpl, data, c.HTML); err != nil {
				panic(err)
			}
		}
		el := time.Since(start)
		runtime.ReadMemStats(&m1)
		fmt.Printf("%-16s %8.0f ns/op %6.1f allocs/op %8.0f B/op  %d bytes out\n", c.Name,
			float64(el.Nanoseconds())/float64(n), float64(m1.Mallocs-m0.Mallocs)/float64(n),
			float64(m1.TotalAlloc-m0.TotalAlloc)/float64(n), len(out))
	}
}
