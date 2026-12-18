# Phase 1 benchmark results

Machine: Intel Xeon @ 2.10 GHz, 4 vCPU (shared cloud VM, same class as
gsmail's `audit/bench-latest.txt`). Rust 1.100.1, `lto = "fat"`,
`codegen-units = 1`. Go 1.24.7.

Method:

- **gsmail**: `go test -run XXX -bench ... -benchmem -count 5`, best of the 5 runs.
- **Rust**: `cargo +stable run --release` three times. Each case reports the
  median of 7 samples of about 150 ms each, and the table shows the best of
  the three runs. Allocations are counted by a global counting allocator.

The VM is noisy. The same case can move by up to 2x between runs, so read
the ratios as roughly ±30%.

Inputs are the same as gsmail's own benchmarks. The message is from
"Sender Name <sender@example.com>", to a@ and b@example.com, cc c@example.com,
with the subject "Benchmark subject line". The body is the letter `x`
repeated, and custom headers are `X-Custom-Header-NN: some reasonably long
header value here`.

## mailo vs gsmail

"Speed-up" is gsmail time ÷ mailo time. The target in
`requirements.md` is 20x.

| Benchmark | gsmail (Go) | allocs | mailo | allocs | Speed-up |
|---|---:|---:|---:|---:|---:|
| RenderMessage, 4 KB (new buffer per message) | 22,481 ns | 30 | 2,386 ns | 1 | **9.4x** |
| WithMessage, 4 KB (reused buffer) | 15,521 ns | 27 | 2,904 ns | 0 | **5.3x** |
| Header scaling, 0 headers | 12,421 ns | 27 | 1,248 ns | 0 | **10.0x** |
| Header scaling, 4 headers | 13,950 ns | 32 | 1,495 ns | 0 | **9.3x** |
| Header scaling, 8 headers | 14,686 ns | 36 | 1,720 ns | 0 | **8.5x** |
| Header scaling, 16 headers | 16,002 ns | 44 | 3,124 ns | 0 | **5.1x** |
| Header scaling, 32 headers | 22,856 ns | 60 | 4,975 ns | 0 | **4.6x** |
| Header scaling, 64 headers | 31,815 ns | 92 | 8,336 ns | 0 | **3.8x** |
| Body scaling, 1 KB | 12,373 ns | 32 | 1,732 ns | 0 | **7.1x** |
| Body scaling, 16 KB | 30,547 ns | 32 | 8,765 ns | 0 | **3.5x** |
| Body scaling, 256 KB | 459,085 ns | 35 | 145,305 ns | 0 | **3.2x** |
| Render, 4 threads (per message) | 4,333 ns | 32 | 754 ns | 0 | **5.7x** |
| FormatAddresses (3 addresses) | 2,710 ns | 40 | 365 ns | 0 | **7.4x** |
| Base64 MIME, 64 KB | 108,595 ns | 4 | 36,034 ns | 0 | **3.0x** |
| ParseRawEmail (simple) | 5,930 ns | 33 | 925 ns | 0 | **6.4x** |
| ParseRawEmail (multipart, 2 attachments) | 23,434 ns | 96 | 2,075 ns | 0 | **11.3x** |
| DKIM sign, 100 KB, RSA-2048 | 2,361,560 ns | 198 | 358,923 ns | 1 | **6.6x** |
| DKIM sign, 100 KB, Ed25519 | (not in gsmail) | | 113,882 ns | 1 | |

Memory per operation: gsmail WithMessage uses 568–3,257 B. mailo uses 0 B
once its buffers are warm. The one allocation in DKIM is the output
signature string. A 256 KB render costs gsmail 373 KB of garbage per
message; mailo writes into the caller's buffer.

## mailo vs Rust mail crates

Lower is better. Where a crate is missing from a row, it has no equivalent
API or can't run without Tokio.

| Benchmark | mailo | lettre 0.11 | mail-builder 2.0 | mail-parser 1.0 | mail-auth 0.17 |
|---|---:|---:|---:|---:|---:|
| Render 4 KB | 2,386 ns, 1 alloc | 9,902 ns, 118 allocs | 2,755 ns, 6 allocs | | |
| Render, 64 headers | 8,336 ns, 0 | 31,881 ns, 314 | **4,493 ns**, 11 | | |
| Render, 1 KB body | 1,732 ns, 0 | 8,523 ns, 131 | **1,421 ns**, 7 | | |
| Render, 16 KB body | 8,765 ns, 0 | 28,000 ns, 131 | **7,612 ns**, 7 | | |
| Render, 256 KB body | 145,305 ns, 0 | 566,337 ns, 131 | **106,182 ns**, 7 | | |
| Parse, simple | 925 ns, 0 | | | **413 ns**, 2 | |
| Parse, multipart | 2,075 ns, 0 | | | **1,910 ns**, 9 | |
| DKIM RSA-2048, 100 KB | **358,923 ns**, 1 | 1,562,797 ns, 332 | | | 530,499 ns, 17 |
| DKIM Ed25519, 100 KB | **113,882 ns**, 1 | | | | 196,160 ns, 15 |

Notes for reading the competitor rows:

- **mail-builder** picks quoted-printable for an ASCII body. QP of `xxxx…`
  is almost a copy. mailo and gsmail always use base64, which writes 33% more
  bytes. So this is not like-for-like; it shows that an encoding choice would
  help mailo too.
- **mail-parser** parses lazily, so reading a field costs it less work up
  front. The mailo parse row decodes every field and every attachment body.
- **lettre** builds a `Message` and formats it on each send, which is how its
  API is used. Its DKIM uses the RustCrypto `rsa` crate, not aws-lc.

## Where the 20x target stands

No benchmark reaches 20x yet. The best is 11.3x (multipart parse) and the
worst is 3.0x (base64). There are three reasons:

1. **Base64 is scalar.** Large bodies and the 64 KB case run at about
   1.8 GB/s. Getting 20x on a 256 KB body needs about 11 GB/s, which means
   SIMD (AVX2/AVX-512, NEON). The crates forbid `unsafe`, so this would be one
   small audited `unsafe` module behind runtime CPU detection, or
   `std::simd` once it is stable.
2. **Per-header cost is about 110 ns.** Each custom header is scanned
   several times: name check, reserved-name check, control-character check,
   the RFC 2047 check and folding. A single fused pass should cut this
   roughly in half.
3. **RSA dominates DKIM.** The Ed25519 run does the same canonicalization
   and hashing and takes 114 µs in total. So roughly 245 µs of the 359 µs
   RSA run is the RSA-2048 private-key operation in aws-lc, which no library
   can make 20x faster. Signing with Ed25519 is about 3x faster end to end.

## Correctness checks run alongside

- Workspace tests (`cargo test --release`): all pass, including the
  zero-allocation tests for render and parse.
- `cargo clippy --workspace --all-targets` with `unwrap_used`, `expect_used`,
  `panic` and `indexing_slicing` denied: clean.
- Mutation fuzzer (`MAILO_FUZZ_ITERS=300000`): no panics. The slowest input
  took 426 µs.
- Interop (`bench/tests/interop.rs`):
  - mail-parser reads messages rendered by mailo.
  - mailo reads messages from lettre and mail-builder.
  - mailo verifies mail-auth DKIM signatures: RSA with three
    canonicalizations, and Ed25519 with 300 random keys.

  The Ed25519 interop test found a bug in mailo's verifier. It kept the
  whitespace before an emptied `b=` value, which RFC 6376 §3.5 says to
  drop. That bug is fixed in this change.
