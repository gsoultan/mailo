# Benchmark results

Machine: Intel Xeon @ 2.10 GHz, 4 vCPU (shared cloud VM, same class as
gsmail's `audit/bench-latest.txt`). Rust 1.100.1, `lto = "fat"`,
`codegen-units = 1`. Go 1.27.5. gsmail and mailo were run back to back.

Method:

- **gsmail**: `go test -run XXX -bench ... -benchmem -count 5`, best of the 5 runs.
- **Rust**: `cargo +stable run --release` three times. Each case takes the
  fastest of 25 samples of about 20 ms each, and the table shows the best of
  the three runs. Allocations are counted by a global counting allocator.

The VM is shared, so long operations such as DKIM can drift by about 25%
between sessions. Each row compares two runs made minutes apart.

Inputs are the same as gsmail's own benchmarks. The message is from
"Sender Name <sender@example.com>", to a@ and b@example.com, cc c@example.com,
with the subject "Benchmark subject line". The body is the letter `x`
repeated, and custom headers are `X-Custom-Header-NN: some reasonably long
header value here`.

## mailo vs gsmail

"Speed-up" is gsmail time ÷ mailo time, both re-run back to back on Go 1.27.5
and Rust 1.100.1 (25 Dec 2026). The target is 50x per operation. This table is
for a CPU with AVX-512 VBMI; [other CPUs](#cpus-without-avx-512-vbmi) are
below.

| Benchmark | gsmail (Go) | allocs | mailo | allocs | Speed-up |
|---|---:|---:|---:|---:|---:|
| RenderMessage, 4 KB (new buffer per message) | 17,404 ns | 30 | 320 ns | 1 | **54x** |
| WithMessage, 4 KB (reused buffer) | 13,412 ns | 27 | 262 ns | 0 | **51x** |
| Header scaling, 0 headers | 11,320 ns | 27 | 183 ns | 0 | **62x** |
| Header scaling, 4 headers | 12,667 ns | 32 | 190 ns | 0 | **67x** |
| Header scaling, 8 headers | 13,965 ns | 36 | 215 ns | 0 | **65x** |
| Header scaling, 16 headers | 16,287 ns | 44 | 251 ns | 0 | **65x** |
| Header scaling, 32 headers | 20,613 ns | 60 | 314 ns | 0 | **66x** |
| Header scaling, 64 headers | 30,114 ns | 92 | 458 ns | 0 | **66x** |
| Body scaling, 1 KB | 12,176 ns | 32 | 208 ns | 0 | **59x** |
| FormatAddresses (3 addresses) | 2,338 ns | 40 | 43 ns | 0 | **54x** |
| ParseRawEmail (simple) | 5,238 ns | 33 | 107 ns | 0 | 49x |
| ParseRawEmail (multipart, 2 attachments) | 20,356 ns | 96 | 441 ns | 0 | 46x |
| Render, 4 threads (per message) | 4,215 ns | 32 | 96 ns | 0 | 44x |
| Body scaling, 16 KB | 24,105 ns | 32 | 601 ns | 0 | 40x |
| Body scaling, 256 KB | 370,303 ns | 35 | 10,745 ns | 0 | 34x |
| Base64 MIME, 64 KB | 87,106 ns | 4 | 2,577 ns | 0 | 34x |
| DKIM sign, 100 KB, RSA-2048 | 2,034,629 ns | 197 | 400,701 ns | 1 | 5.1x |
| DKIM sign, 100 KB, Ed25519 (vs gsmail RSA) | 2,034,629 ns | 197 | 85,975 ns | 1 | 24x |

gsmail has no Ed25519 DKIM, so the last row compares mailo's Ed25519
signature with gsmail's RSA one: the speed-up a user gets by switching key
type, not a like-for-like comparison.

The two allocations left are the `Vec` handed to the caller in the "new
buffer" row, and one inside aws-lc-rs's signing call.

### Why some rows stop short of 50x

`cargo run --release` also times what those rows cannot go below:

| Floor | Time | Best possible speed-up |
|---|---:|---:|
| One RSA-2048 signature (aws-lc) | 330,203 ns | 6.2x |
| SHA-256 of the 100 KB message (aws-lc) | 61,563 ns | 33x |
| `memcpy` of a 256 KB body's 359 KB of output | 8,067 ns | 46x |
| `memcpy` of a 64 KB body's 90 KB of output | 2,031 ns | 43x |

- **DKIM** is 98% crypto for RSA: 330 µs of signature and 62 µs of SHA-256
  out of 401 µs. Even with a free signature, hashing alone caps it at 33x.
- **Large bodies.** Encoding to base64 now takes 1.3x as long as copying the
  finished text with `memcpy`, and that copy alone would miss 50x.
- **Parsing** and the **4-thread** row have no such floor. They are 2% to 14%
  from the target.

### CPUs without AVX-512 VBMI

The AVX-512 code needs an Intel Ice Lake or AMD Zen 4 (or later) CPU and Rust
1.89. Everything else uses AVX2 or portable code. Measured on the same
machine with that code only (Rust 1.85, which leaves the AVX-512 code out;
best of four runs), against the gsmail times above. "Before" is the same build
without the AVX2 scanners in `scan.rs`:

| Benchmark | Before | mailo | Speed-up |
|---|---:|---:|---:|
| WithMessage, 4 KB | 829 ns | 650 ns | 21x |
| Header scaling, 0 to 64 headers | 514 to 1,700 ns | 312 to 714 ns | 36x to 42x |
| Body scaling, 16 KB / 256 KB | 2,340 / 30,597 ns | 1,973 / 30,247 ns | 12x / 12x |
| FormatAddresses | 161 ns | 49 ns | 48x |
| Base64 MIME, 64 KB | 7,553 ns | 7,538 ns | 12x |
| ParseRawEmail, simple / multipart | 337 / 976 ns | 132 / 513 ns | 40x / 40x |

DKIM does not depend on this code: RSA-2048 took 349,000 to 405,000 ns from
run to run (5.0x to 5.8x), and Ed25519 87,000 ns (23x). Large bodies are
limited by the AVX2 base64 encoder, which takes 24 input bytes per vector and
works line by line; the AVX-512 one writes four lines (228 bytes) per step.

### What changed in this round

| Case | Before | Now | Change |
|---|---:|---:|---|
| Base64 MIME, 64 KB | 8,970 ns | 2,577 ns | Four finished lines per step, CRLFs included, written once into the output's spare room. No zero-fill, no second copy. |
| Render, 64 headers | 2,566 ns | 458 ns | A custom header is checked and copied in one pass. |
| Render, 0 headers | 734 ns | 183 ns | Addresses are read from bit masks, one bit per character class, instead of byte loops. |
| FormatAddresses | 302 ns | 43 ns | Same. |
| Parse, simple / multipart | 488 / 1,389 ns | 107 / 441 ns | One pass over the header block, 64 bytes at a time, collects every field. |
| DKIM Ed25519, 100 KB | 140 µs | 86 µs | A body that is already canonical is recognised by a vectorised check and hashed in one call. |

"Before" is mailo's `main` measured on the same machine the same day.

### Safety

All `unsafe` is in `mailo-codec`, in three modules: `simd.rs`,
`mime_lines.rs` and `scan.rs`. Each block calls a `#[target_feature]`
function after a run-time CPU check, loads or stores inside a slice or
fixed-size array whose length is known, or sets a vector's length over bytes
just written. Every other crate still has `forbid(unsafe_code)`.

- Tests compare each vector path with a byte-by-byte version on random input
  at every length around the block sizes.
- The tests of the codec, address, MIME and DKIM crates pass under
  AddressSanitizer.
- 2.5 million random messages gave the same parse, render and DKIM output as
  mailo before this round, with the AVX-512 code and with the fallback.
  After the AVX2 scanners were added, 1.3 million more did, 0.8 million of
  them on the AVX2 path.
- The mutation fuzzer ran 1,000,000 iterations with no panics.

## mailo vs Rust mail crates

Lower is better. A blank cell means that crate has no equivalent API, or
can't run without Tokio.

| Benchmark | mailo | lettre 0.11 | mail-builder 2.0 | mail-parser 1.0 | mail-auth 0.17 |
|---|---:|---:|---:|---:|---:|
| Render 4 KB | **262 ns**, 0 allocs | 10,712 ns, 118 | 2,565 ns, 6 | | |
| Render, 64 headers | **458 ns**, 0 | 29,539 ns, 314 | 4,467 ns, 11 | | |
| Render, 1 KB body | **208 ns**, 0 | 8,562 ns, 131 | 1,309 ns, 7 | | |
| Render, 16 KB body | **601 ns**, 0 | 27,620 ns, 131 | 7,595 ns, 7 | | |
| Render, 256 KB body | **10,745 ns**, 0 | 396,779 ns, 131 | 103,172 ns, 7 | | |
| Parse, simple | **107 ns**, 0 | | | 408 ns, 2 | |
| Parse, multipart | **441 ns**, 0 | | | 1,817 ns, 9 | |
| DKIM RSA-2048, 100 KB | **400,701 ns**, 1 | 1,427,440 ns, 354 | | | 504,940 ns, 17 |
| DKIM Ed25519, 100 KB | **85,975 ns**, 1 | | | | 186,817 ns, 15 |

mailo is the fastest in every row. mail-parser parses lazily, touching only
the fields that are read; mailo decodes every field and attachment up front.

- **mail-builder** picks quoted-printable for an ASCII body, which is almost
  a copy for `xxxx…`. mailo still beats it while writing base64, which is
  33% more bytes.
- **lettre** builds and formats a `Message` per send. Its DKIM uses the
  RustCrypto `rsa` crate, not aws-lc.

## Email API senders (mailo-providers) vs gsmail

SendGrid-format sends (2 KB HTML) to a local Go `net/http` sink pinned to
two other cores, 40,000 sends, client pinned to one core. Go is gsmail's
`sendgrid.Sender` (`net/http`, GOMAXPROCS=1); mailo is
`mailo_providers::sendgrid::Sender`, one sender per task. Run with
`examples/provider_load.rs`.

| Senders in flight | gsmail | mailo | Speed-up | Client CPU per send |
|---|---|---|---|---|
| 1 | 12,107/s | 21,031/s | 1.7x | |
| 16 | 47,772/s | 123,133/s | 2.6x | 20.9 µs vs 8.0 µs |

A warm sender makes 0 allocations per send (`tests/alloc.rs`), against
gsmail's JSON marshalling and `net/http` request objects. One request is one
write and one read on a kept-alive connection; at 16 in flight the Go sink
is the limit, not the client.

## Correctness checks run alongside

- Workspace tests pass on Rust 1.85, the declared minimum, and on 1.100,
  including the zero-allocation tests for render, parse and SMTP send.
- `cargo clippy --workspace --all-targets` is clean with `unwrap_used`,
  `expect_used`, `panic` and `indexing_slicing` denied. `cargo fmt --check`
  and `cargo doc` with `-D warnings` are clean too.
- A new test checks the 8-byte SWAR scan against a byte-by-byte check on
  80,000 random inputs.
- Interop (`bench/tests/interop.rs`):
  - mail-parser reads messages rendered by mailo.
  - mailo reads messages from lettre and mail-builder.
  - mailo verifies mail-auth DKIM signatures: RSA with three
    canonicalizations, and Ed25519 with 300 random keys.

## SMTP server: mailo-smtp vs go-smtp

The server that replaces emersion/go-smtp (panmail's SMTP submission).
Both servers accept every message and drop it. Each runs on one core
(`taskset -c 0`); the load generator (`crates/mailo-smtp/examples/smtp_load.rs`,
16 connections, 2 KB messages, 5 seconds) runs on the other three. mailo
runs with `KINETIO_SPIN_US=0`. go-smtp v0.25.1, `GOMAXPROCS=1`.

| Client mode | go-smtp | mailo-smtp | Speed-up |
|---|---:|---:|---:|
| BDAT (CHUNKING: one write, one reply batch per message) | 28,831 msg/s | 69,172 msg/s | **2.4x** |
| PIPELINING with DATA | 22,237 msg/s | 35,602 msg/s | **1.6x** |
| One command per round trip | 13,827 msg/s | 17,941 msg/s | **1.3x** |
| Peak memory (VmHWM) | 11.7 MB | 3.5 MB | 3.3x less |

Both servers keep their core at 100%, and the time goes mostly to the
kernel: with BDAT the server makes one `recvfrom` and one `sendto` per
message (checked with `strace -c`), and loopback TCP delivery is charged to
the sending core. The protocol work itself allocates nothing per message
(`tests/server_alloc.rs`). So the gap to Go is bounded by the system calls
both make, not by the parsing; BDAT is the larger win because it halves
those calls and removes a round trip.

Reproduce:

```sh
cargo build --release -p mailo-smtp --examples
KINETIO_SPIN_US=0 taskset -c 0 target/release/examples/smtp_sink 2626 1 &
taskset -c 1-3 target/release/examples/smtp_load 2626 16 5 chunking
```
