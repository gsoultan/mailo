# mailo

A Rust port of [gsmail](https://github.com/gsoultan/gsmail), built for the
[kinetio](https://github.com/gsoultan/kinetio) thread-per-core runtime.

The message core (rendering, parsing, DKIM) does no I/O, so it works with
any runtime. SMTP, IMAP, POP3 and the provider APIs (SendGrid, Mailgun,
Postmark and Amazon SES) run on kinetio.

## Quick start

```toml
[dependencies]
mailo = "0.1"
kinetio = "0.3"
```

```rust
use mailo::smtp::{Client, Config, Credentials, Envelope, Security};
use mailo::{Email, Renderer};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut renderer = Renderer::new();
    let message = renderer
        .render(&Email {
            from: "me@example.com",
            to: &["you@example.com"],
            subject: "Hello from mailo",
            text: b"It works.",
            ..Email::default()
        })?
        .to_vec();

    // Port 587 with STARTTLS. For port 465 use Security::Implicit (the default).
    let mut cfg = Config::new("smtp.example.com", 587);
    cfg.security = Security::StartTls;
    cfg.credentials = Some(Credentials::Password {
        user: "me@example.com".into(),
        pass: std::env::var("SMTP_PASS")?,
    });

    kinetio::block_on(async {
        let mut client = Client::connect(&cfg).await?;
        let env = Envelope { from: "me@example.com", to: &["you@example.com"] };
        let sent = client.send(&env, &message).await?;
        println!("accepted: {}, rejected: {:?}", sent.accepted, sent.rejected);
        client.quit().await;
        Ok(())
    })
}
```

To send many messages, keep a `mailo::smtp::Pool` per core instead of
connecting each time.

To read mail, use one `Receiver` for IMAP and POP3:

```rust
use mailo::receive::{Batch, ImapReceiver, Receiver, Search, imap};

let mut cfg = imap::Config::new("imap.example.com", 993);
cfg.credentials = Some(imap::Credentials::Password { user, pass });
let mut inbox = ImapReceiver::new(cfg);
let mut mail = Batch::new();

inbox.search(&Search { unseen: true, ..Search::default() }, 20, &mut mail).await?;
for m in mail.iter() {
    match m.content() {
        Ok(c) => println!("{}: {}", c.from(), c.subject()),
        Err(why) => println!("message {} was not read: {why}", m.uid),
    }
}
let done = mail.uids().collect::<Vec<_>>();
inbox.mark_seen(done).await?; // reading alone does not mark a message as read
```

TLS versions, cipher suites, private roots and the like are set on the
rustls configuration, which every client takes in its `tls` field:

```rust
let rustls = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
    .with_root_certificates(roots)
    .with_no_client_auth();
cfg.tls = Some(kinetio_http_tls::ClientConfig::from_rustls(rustls));
```

| Crate | What it does |
|---|---|
| `mailo-codec` | Base64 (plain and MIME-wrapped), quoted-printable, hex, RFC 2047 encoded words. `no_std` |
| `mailo-time` | RFC 5322 and HTTP dates, both ways, without a calendar crate. `no_std` |
| `mailo-addr` | RFC 5322 address parsing, lists, groups and folding. `no_std` |
| `mailo-mime` | Renders messages (text, HTML, inline images, attachments) and parses them back |
| `mailo-dkim` | DKIM signing and verification, RSA-SHA256 and Ed25519-SHA256 |
| `mailo-sasl` | SASL from both ends: PLAIN, LOGIN, XOAUTH2 and OAUTHBEARER messages built for clients and read for servers, the OAuth error reply, and the rule that credentials only travel over TLS. SMTP, IMAP and POP3 all sign in through it. `no_std` |
| `mailo-pop3` | POP3 client: STLS or implicit TLS, USER/PASS and AUTH (PLAIN, XOAUTH2, OAUTHBEARER), STAT, LIST, UIDL, RETR, TOP, DELE, RSET, with pipelined RETR and DELE batches |
| `mailo-smtp` | SMTP client (STARTTLS, AUTH, PIPELINING, BDAT, per-core pool) and SMTP server (submission or receiving: STARTTLS and implicit TLS, AUTH PLAIN/LOGIN, PIPELINING, CHUNKING, limits on everything) |
| `mailo-imap` | IMAP client: STARTTLS or implicit TLS, LOGIN and AUTHENTICATE (PLAIN, XOAUTH2, OAUTHBEARER), SELECT, UID SEARCH/FETCH/STORE/COPY/MOVE/EXPUNGE, APPEND, LIST, IDLE |
| `mailo-http` | Small HTTP/1.1 keep-alive client on kinetio, over TCP or TLS, with no allocation per request once warm |
| `mailo-providers` | SendGrid, Mailgun, Postmark and Amazon SES senders on a keep-alive HTTP/1.1 client (TLS via rustls), with gsmail's retry rules and `Retry-After` |
| `mailo-aws` | AWS SigV4 signing and the AWS default credential chain (environment, profiles, `credential_process`, assume-role, web identity, ECS/EKS, EC2 IMDSv2) without the AWS SDK |
| `mailo-bounce` | Bounce (RFC 3464 DSN) and complaint (RFC 5965 ARF) reports read from raw messages, with gsmail's hard/soft rule |
| `mailo-webhook` | SES (via SNS), SendGrid, Mailgun and Postmark webhook events, and each provider's signature check, with no allocation once warm |
| `mailo-template` | mailo's own template engines: Handlebars, and the template language of Go's `text/template` and `html/template` (escaping each value for its place in the page) with custom functions; the output is checked case by case against what panmail renders today. Also dates by Go layout with a zone database, panmail's `.Format`/`.In` helpers, and `Renderer`, panmail's `Render` routing and cache |
| `mailo-url` | mailo's own URL parser (RFC 3986) and printer. It accepts and prints what Go 1.27's `net/url` does, checked against Go's output. `no_std` |
| `mailo-html` | Outlook-compatible HTML as gsmail's `outlook` package builds it (the conversion panmail runs on every HTML body, plus the MSO builders) and gsmail's `IsHTML`, checked against gsmail's output. `no_std` |
| `mailo-receive` | One `Receiver` trait for IMAP and POP3: the newest messages, search, waiting for new mail with reconnects, flags, moving and deleting. Reads into a reused batch with a limit on its size |
| `mailo-compose` | Message bodies from Go templates, with functions of your own, HTML and text told apart, with Outlook's fixes. Loads templates over HTTPS (public addresses only, limits on time and size) or from Amazon S3 |
| `mailo-send` | What sits above a transport: one `Sender` trait for SMTP and the provider APIs, the shared retry loop, failover, rate limiting, logging, OAuth token caching, your own functions around a send, a suppression list that learns from bounces and complaints, RFC 8058 one-click unsubscribe, and a background worker with a bounded queue |
| `mailo-health` | Looks up a sending domain's MX, SPF, DKIM and DMARC records and says what is wrong with them. Checks recipient addresses: syntax, disposable domains, whether the domain takes mail and whether the mailbox exists |
| `mailo-observe` | Tracing and metrics hooks for sending and receiving, and built-in counters and histograms. Sees counts only, never addresses or content |
| `mailo-test` | For tests: a recording sender, an inbox in memory, fake SMTP, IMAP, POP3 and HTTP servers, and the conformance suite every mailo sender passes |
| `mailo` | Re-exports the core crates and the clients. SMTP, IMAP, POP3 and the sending and receiving layers sit behind the `smtp`, `imap`, `pop3`, `send` and `receive` features, on by default; the provider senders (SendGrid, Mailgun, Postmark, SES) behind `providers`, the domain checks behind `health` and the metrics hooks behind `observe`, off by default. `bounce`, `webhook`, `template`, `compose` (with `compose-url` and `compose-s3`), `html` and `url` add the crates of those names, off by default |

Outside dependencies: `aws-lc-rs` for RSA, Ed25519, SHA-256 and random
numbers, and, for everything that uses the network, the kinetio runtime and `kinetio-http-tls`
(rustls on the same aws-lc-rs).

## Rules the code follows

- Rust 2024 edition. The minimum supported Rust version is 1.85, and CI tests it.

- `unsafe` only in three vector-code modules of `mailo-codec`. Every other
  crate has `#![forbid(unsafe_code)]`.
- No `unwrap`, `expect`, `panic!` or slice indexing outside tests. Clippy
  denies them.
- Rendering and parsing allocate nothing once their buffers are warm. Tests
  check this with a counting allocator.
- Every input has a size cap, and parsing nests at most 16 MIME levels.
- Every network step has a time limit, and nothing is retried without end.
- Text from outside cannot add header fields, SMTP commands or API fields.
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

See [bench/RESULTS.md](bench/RESULTS.md). On a CPU with AVX-512
VBMI, mailo renders small and medium messages 51x to 67x faster than gsmail,
parses 46x to 49x faster and encodes large bodies 34x to 40x faster, with
zero allocations per message. On CPUs with only AVX2, 1 KB messages, parsing
and addresses are 36x to 48x faster, 4 KB messages 21x and large bodies 12x.
RSA DKIM signing is 5x faster, limited by the signature itself. It is also
faster than lettre, mail-builder and mail-auth in every case measured.

## Checks

CI (`.github/workflows/ci.yml`) runs these, with the tests on Linux, macOS and Windows.

```sh
cargo fmt --all -- --check
cargo test --release
cargo clippy --workspace --all-targets
MAILO_FUZZ_ITERS=300000 cargo test --release -p mailo --test no_panic
```
