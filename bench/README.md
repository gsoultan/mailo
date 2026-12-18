# mailo-bench

Benchmarks mailo against gsmail (Go) and the Rust mail crates (lettre,
mail-builder, mail-parser, mail-auth). Results are in [RESULTS.md](RESULTS.md).

This is a separate crate with its own `[workspace]`, so the mailo crates
never depend on the competitors.

```sh
cargo +stable run --release            # full run, TSV on stdout
cargo +stable run --release -- --quick # render, parse and DKIM only
cargo +stable test --release           # interop tests
```

mail-parser 1.0 needs rustc 1.98 or newer, which is why `+stable` is used.
The output columns are: group, case, library, ns/op (median of 7),
allocations/op, bytes allocated/op, note.

For the gsmail side, run this in a gsmail checkout:

```sh
go test -run XXX -bench 'RenderMessage|WithMessage|FormatAddresses|WriteMIMEBase64|SignDKIM100KB|ParseRawEmail' -benchmem -count 5 .
```

`examples/prof_headers.rs` and `examples/prof_parse.rs` are small drivers
for profiling with `valgrind --tool=callgrind` (build with
`CARGO_PROFILE_RELEASE_DEBUG=true`).
