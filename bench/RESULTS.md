# Benchmark results

Machine: Intel Xeon @ 2.10 GHz, 4 vCPU (shared cloud VM, same class as
gsmail's `audit/bench-latest.txt`). Rust 1.100.1, `lto = "fat"`,
`codegen-units = 1`. Go 1.24.7. gsmail and mailo were run back to back.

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

"Speed-up" is gsmail time ÷ mailo time. The target in `requirements.md` is 20x.
Both sides were re-run back to back for this table (the VM was faster this
session than in the earlier one, for both).

| Benchmark | gsmail (Go) | allocs | mailo | allocs | Speed-up |
|---|---:|---:|---:|---:|---:|
| RenderMessage, 4 KB (new buffer per message) | 22,513 ns | 30 | 1,204 ns | 1 | **18.7x** |
| WithMessage, 4 KB (reused buffer) | 14,862 ns | 27 | 1,123 ns | 0 | **13.2x** |
| Header scaling, 0 headers | 12,804 ns | 27 | 570 ns | 0 | **22.5x** |
| Header scaling, 4 headers | 14,432 ns | 32 | 841 ns | 0 | **17.2x** |
| Header scaling, 8 headers | 15,183 ns | 36 | 969 ns | 0 | **15.7x** |
| Header scaling, 16 headers | 18,557 ns | 44 | 970 ns | 0 | **19.1x** |
| Header scaling, 32 headers | 21,553 ns | 60 | 1,311 ns | 0 | **16.4x** |
| Header scaling, 64 headers | 33,753 ns | 92 | 2,091 ns | 0 | **16.1x** |
| Body scaling, 1 KB | 12,906 ns | 32 | 668 ns | 0 | **19.3x** |
| Body scaling, 16 KB | 23,598 ns | 32 | 2,212 ns | 0 | **10.7x** |
| Body scaling, 256 KB | 402,072 ns | 35 | 39,906 ns | 0 | **10.1x** |
| Render, 4 threads (per message) | 4,107 ns | 32 | 360 ns | 0 | **11.4x** |
| FormatAddresses (3 addresses) | 2,510 ns | 40 | 290 ns | 0 | **8.7x** |
| Base64 MIME, 64 KB | 95,233 ns | 4 | 9,633 ns | 0 | **9.9x** |
| ParseRawEmail (simple) | 5,511 ns | 33 | 410 ns | 0 | **13.4x** |
| ParseRawEmail (multipart, 2 attachments) | 24,292 ns | 96 | 1,381 ns | 0 | **17.6x** |
| DKIM sign, 100 KB, RSA-2048 | 2,144,962 ns | 198 | 358,962 ns | 1 | **6.0x** |
| DKIM sign, 100 KB, Ed25519 (vs gsmail RSA) | 2,144,962 ns | 198 | 111,136 ns | 1 | **19.3x** |

gsmail has no Ed25519 DKIM, so the last row compares mailo's Ed25519
signature with gsmail's RSA one: the speed-up a user gets by switching key
type, not a like-for-like comparison.

Memory per operation: gsmail WithMessage uses 568 to 3,257 B. mailo uses
0 B once its buffers are warm.

Two allocations remain:

- **"New buffer per message".** The single allocation is the `Vec` handed
  back to the caller.
- **DKIM.** The single allocation happens inside aws-lc-rs's signing call.

A 256 KB render costs gsmail 373 KB of garbage per message. mailo writes into
the caller's buffer.

### What changed in this round

| Case | Before | Now | Change |
|---|---:|---:|---|
| Base64 MIME, 64 KB | 17.5 µs | 9.6 µs | AVX2 (SSSE3, NEON) encoder. Unwrapped base64 of 64 KB takes 6.6 µs, of which 1.7 µs is zero-filling the output. MIME output is encoded 16 lines at a time, then laid out as lines with fixed-size copies. |
| Body scaling, 256 KB | 56.5 µs | 39.9 µs | Same encoder. |
| Render, 4 KB | 1.67 µs | 1.12 µs | Same encoder, plus a faster VM this session. |

The vector code is one module, `mailo-codec/src/simd.rs`: the only
`unsafe` in mailo. Every block in it either calls a `#[target_feature]`
function after a run-time CPU check, or loads/stores through a slice whose
length was checked just before. Its tests compare every path (AVX2, SSSE3,
NEON, scalar) with an independent scalar encoder on every length from 0 to
300, all byte values, random data and every output-buffer size edge. All
other crates still `forbid(unsafe_code)`.

## mailo vs Rust mail crates

Lower is better. A blank cell means that crate has no equivalent API, or
can't run without Tokio.

| Benchmark | mailo | lettre 0.11 | mail-builder 2.0 | mail-parser 1.0 | mail-auth 0.17 |
|---|---:|---:|---:|---:|---:|
| Render 4 KB | **1,123 ns**, 0 allocs | 8,732 ns, 118 | 2,706 ns, 6 | | |
| Render, 64 headers | **2,091 ns**, 0 | 25,330 ns, 314 | 3,631 ns, 11 | | |
| Render, 1 KB body | **668 ns**, 0 | 8,473 ns, 131 | 1,117 ns, 7 | | |
| Render, 16 KB body | **2,212 ns**, 0 | 27,338 ns, 131 | 5,957 ns, 7 | | |
| Render, 256 KB body | **39,906 ns**, 0 | 433,312 ns, 131 | 84,936 ns, 7 | | |
| Parse, simple | 410 ns, 0 | | | **321 ns**, 2 | |
| Parse, multipart | **1,381 ns**, 0 | | | 1,830 ns, 9 | |
| DKIM RSA-2048, 100 KB | **358,962 ns**, 1 | 1,270,938 ns, 380 | | | 445,341 ns, 17 |
| DKIM Ed25519, 100 KB | **111,136 ns**, 1 | | | | 157,548 ns, 15 |

mailo is the fastest in every row except simple parse. There, mail-parser
leads because it parses lazily: it only touches the fields that are read.
mailo decodes every field and attachment up front.

- **mail-builder** picks quoted-printable for an ASCII body, which is almost
  a copy for `xxxx…`. mailo still beats it while writing base64, which is
  33% more bytes.
- **lettre** builds and formats a `Message` per send. Its DKIM uses the
  RustCrypto `rsa` crate, not aws-lc.

## Where the 20x target stands

Reached or within 10%: header scaling with 0 headers (22.5x), 1 KB body
(19.3x), 16 headers (19.1x), new-buffer render (18.7x), and Ed25519 DKIM
against gsmail's RSA (19.3x). Most other render and parse cases sit at 13x
to 18x. What still falls short, and why:

1. **Large bodies** (10x). Base64 is now vectorised; what remains is memory
   traffic (zero-fill, copying the body). AVX-512 VBMI would roughly halve
   the encode, but its intrinsics need Rust 1.89, above the 1.85 minimum.
2. **RSA DKIM** (6x). About 250 µs of the 359 µs is the RSA-2048
   private-key operation inside aws-lc. No library can make that 20x
   faster; Ed25519 keys can (19.3x).
3. **Addresses** (8.7x) and **reused-buffer render** (13.2x): gsmail is
   already cheap here and each case is a few hundred nanoseconds.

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
- The mutation fuzzer ran 300,000 iterations with no panics.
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
