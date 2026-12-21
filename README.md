# mailo

A Rust port of [gsmail](https://github.com/gsoultan/gsmail), built for the
[kinetio](https://github.com/gsoultan/kinetio) thread-per-core runtime.

This first phase holds the core crates. None of them do I/O, so they work
with any runtime. The SMTP, IMAP, POP3 and provider clients come next, on
kinetio and kinetio-http.

| Crate | What it does |
|---|---|
| `mailo-codec` | Base64 (plain and MIME-wrapped), quoted-printable, hex, RFC 2047 encoded words. `no_std` |
| `mailo-time` | RFC 5322 and HTTP dates, both ways, without a calendar crate. `no_std` |
| `mailo-addr` | RFC 5322 address parsing, lists, groups and folding. `no_std` |
| `mailo-mime` | Renders messages (text, HTML, inline images, attachments) and parses them back |
| `mailo-dkim` | DKIM signing and verification, RSA-SHA256 and Ed25519-SHA256 |
| `mailo-template` | Handlebars that renders exactly as panmail's raymond does, checked case by case against raymond's own output; panmail's `.Format`/`.In` date helpers on a port of Go's time formatting, parsing and zone database; Go's `text/template` and `html/template` (contextual autoescaping) checked against Go's output; `Renderer`, panmail's `Render` routing and cache |
| `mailo-template` | Handlebars that renders exactly as panmail's raymond does, checked case by case against raymond's own output; panmail's `.Format`/`.In` date helpers on a port of Go's time formatting, parsing and zone database |
| `mailo-template` | Handlebars that renders exactly as panmail's raymond does, checked case by case against raymond's own output |
| `mailo-smtp` | SMTP client (STARTTLS, AUTH, PIPELINING, BDAT, per-core pool) and SMTP server (submission or receiving: STARTTLS and implicit TLS, AUTH PLAIN/LOGIN, PIPELINING, CHUNKING, limits on everything) |
| `mailo` | Re-exports all of the above |

The other crates in `crates/` (`mailo-imap`, `mailo-pop3`, `mailo-aws`, `mailo-providers` and the rest) are
placeholders for the next phases. Each one's doc comment gives its scope.

The only outside dependency is `aws-lc-rs`, for RSA, Ed25519, SHA-256 and
random numbers.

## Rules the code follows

- Rust 2024 edition. The minimum supported Rust version is 1.85, and CI tests it.

- No `unsafe` (`#![forbid(unsafe_code)]` in every crate).
- No `unwrap`, `expect`, `panic!` or slice indexing outside tests. Clippy
  denies them.
- Rendering and parsing allocate nothing once their buffers are warm. Tests
  check this with a counting allocator.
- Every input has a size cap, and parsing nests at most 16 MIME levels.
- `crates/mailo/tests/no_panic.rs` runs a mutation fuzzer over every parser.
  Set `MAILO_FUZZ_ITERS` to run longer.

## Example

```rust
use mailo::mime::{Email, Renderer};

let mut r = Renderer::new();
let raw = r.render(&Email {
    from: "Sender <sender@example.com>",
    to: &["a@example.com"],
    subject: "Hello",
    text: b"Hi there",
    ..Email::default()
})?;
```

## Benchmarks

See [bench/RESULTS.md](bench/RESULTS.md). Against gsmail, mailo is 5x to
19x faster, with zero allocations per message. It is also faster than
lettre, mail-builder and mail-auth in every case measured.

## Checks

CI (`.github/workflows/ci.yml`) runs these, with the tests on Linux, macOS and Windows.

```sh
cargo fmt --all -- --check
cargo test --release
cargo clippy --workspace --all-targets
MAILO_FUZZ_ITERS=300000 cargo test --release -p mailo --test no_panic
```
