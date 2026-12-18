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

| Benchmark | gsmail (Go) | allocs | mailo | allocs | Speed-up |
|---|---:|---:|---:|---:|---:|
| RenderMessage, 4 KB (new buffer per message) | 22,362 ns | 30 | 1,695 ns | 1 | **13.2x** |
| WithMessage, 4 KB (reused buffer) | 13,898 ns | 27 | 1,670 ns | 0 | **8.3x** |
| Header scaling, 0 headers | 12,798 ns | 27 | 667 ns | 0 | **19.2x** |
| Header scaling, 4 headers | 13,235 ns | 32 | 994 ns | 0 | **13.3x** |
| Header scaling, 8 headers | 15,375 ns | 36 | 1,134 ns | 0 | **13.6x** |
| Header scaling, 16 headers | 16,645 ns | 44 | 1,077 ns | 0 | **15.5x** |
| Header scaling, 32 headers | 24,019 ns | 60 | 1,815 ns | 0 | **13.2x** |
| Header scaling, 64 headers | 36,733 ns | 92 | 2,730 ns | 0 | **13.5x** |
| Body scaling, 1 KB | 16,434 ns | 32 | 989 ns | 0 | **16.6x** |
| Body scaling, 16 KB | 30,989 ns | 32 | 4,132 ns | 0 | **7.5x** |
| Body scaling, 256 KB | 453,248 ns | 35 | 56,506 ns | 0 | **8.0x** |
| Render, 4 threads (per message) | 4,888 ns | 32 | 482 ns | 0 | **10.1x** |
| FormatAddresses (3 addresses) | 2,723 ns | 40 | 243 ns | 0 | **11.2x** |
| Base64 MIME, 64 KB | 107,377 ns | 4 | 17,522 ns | 0 | **6.1x** |
| ParseRawEmail (simple) | 5,753 ns | 33 | 438 ns | 0 | **13.1x** |
| ParseRawEmail (multipart, 2 attachments) | 24,436 ns | 96 | 1,393 ns | 0 | **17.5x** |
| DKIM sign, 100 KB, RSA-2048 | 2,326,676 ns | 198 | 469,960 ns | 1 | **5.0x** |
| DKIM sign, 100 KB, Ed25519 | (not in gsmail) | | 141,045 ns | 1 | |

Memory per operation: gsmail WithMessage uses 568 to 3,257 B. mailo uses
0 B once its buffers are warm.

Two allocations remain:

- **"New buffer per message".** The single allocation is the `Vec` handed
  back to the caller.
- **DKIM.** The single allocation happens inside aws-lc-rs's signing call.
  Removing it would mean calling aws-lc's C API directly, which needs
  `unsafe`.

A 256 KB render costs gsmail 373 KB of garbage per message. mailo writes into
the caller's buffer.

### What changed since the first run

| Case | First run | Now | Change |
|---|---:|---:|---|
| Base64 MIME, 64 KB | 36.0 µs | 17.5 µs | Each 12-bit value becomes two output characters through one table lookup. Lines are built in a stack buffer, so the output never needs zero-filling. |
| Render, 64 headers | 8.3 µs | 2.7 µs | Header values are checked 8 bytes at a time (SWAR) before any byte-by-byte work. |
| Format 3 addresses | 365 ns | 243 ns | `atext` is checked through a compile-time lookup table. |
| Parse, simple | 925 ns | 438 ns | Header fields are found in one pass (`Message::fields`) instead of one scan per field. Unfolded values are no longer copied. |
| Parse, multipart | 2,075 ns | 1,393 ns | Same as above, applied to each part. |

All of this is safe Rust. The crates still forbid `unsafe`.

## mailo vs Rust mail crates

Lower is better. A blank cell means that crate has no equivalent API, or
can't run without Tokio.

| Benchmark | mailo | lettre 0.11 | mail-builder 2.0 | mail-parser 1.0 | mail-auth 0.17 |
|---|---:|---:|---:|---:|---:|
| Render 4 KB | **1,670 ns**, 0 allocs | 8,849 ns, 118 | 2,124 ns, 6 | | |
| Render, 64 headers | **2,730 ns**, 0 | 24,355 ns, 314 | 3,658 ns, 11 | | |
| Render, 1 KB body | **989 ns**, 0 | 8,561 ns, 131 | 1,405 ns, 7 | | |
| Render, 16 KB body | **4,132 ns**, 0 | 22,608 ns, 131 | 6,220 ns, 7 | | |
| Render, 256 KB body | **56,506 ns**, 0 | 519,115 ns, 131 | 82,737 ns, 7 | | |
| Parse, simple | 438 ns, 0 | | | **314 ns**, 2 | |
| Parse, multipart | **1,393 ns**, 0 | | | 1,855 ns, 9 | |
| DKIM RSA-2048, 100 KB | **469,960 ns**, 1 | 1,458,448 ns, 380 | | | 510,604 ns, 17 |
| DKIM Ed25519, 100 KB | **141,045 ns**, 1 | | | | 154,449 ns, 15 |

mailo is now the fastest in every row except simple parse. There,
mail-parser leads because it parses lazily: it only touches the fields that
are read. mailo decodes every field and attachment up front.

- **mail-builder** picks quoted-printable for an ASCII body, which is almost
  a copy for `xxxx…`. mailo still beats it while writing base64, which is
  33% more bytes.
- **lettre** builds and formats a `Message` per send. Its DKIM uses the
  RustCrypto `rsa` crate, not aws-lc.

## Where the 20x target stands

Two cases reach about 20x: header scaling with no custom headers (19.2x)
and multipart parse (17.5x). Most rendering and parsing cases sit at 13x to
17x. Three areas fall short:

1. **Large bodies are bound by base64** (6x to 8x). Encoding now runs at
   about 3.7 GB/s in safe Rust. Reaching 20x on a 256 KB body needs about
   11 GB/s, which takes SIMD (AVX2/AVX-512, NEON). That means either one
   small, audited `unsafe` module behind runtime CPU detection, or waiting
   for `std::simd` to stabilize.
2. **RSA dominates DKIM** (5x). The Ed25519 run does the same hashing and
   takes 141 µs. So roughly 330 µs of the 470 µs RSA run is the RSA-2048
   private-key operation inside aws-lc. No library can make that 20x
   faster. Signing with Ed25519 is about 3x faster end to end.
3. **Reused-buffer render, 4 KB** (8.3x). gsmail's WithMessage is already
   cheap here, and mailo's time is mostly the 4 KB of base64.

## Correctness checks run alongside

- Workspace tests pass on Rust 1.85, the declared minimum, and on 1.100,
  including the zero-allocation tests for render and parse.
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
