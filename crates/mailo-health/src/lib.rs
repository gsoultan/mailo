//! Is a domain set up to send mail that is believed, and is an address worth
//! sending to?
//!
//! [`Checker`] looks up a domain's MX, SPF, DMARC and DKIM records and says
//! whether each is there and valid. [`Checker::dkim_key`] goes further: it
//! compares the published DKIM key with the one you sign with, which
//! catches a key rotated in one place and not the other.
//!
//! ```no_run
//! use mailo_health::{Checker, Status};
//!
//! # kinetio::block_on(async {
//! let health = Checker::from_system().domain("example.com", &["selector1"]).await;
//! for (name, check) in [("MX", &health.mx), ("SPF", &health.spf), ("DMARC", &health.dmarc)] {
//!     println!("{name}: {check}");
//! }
//! if health.dkim.iter().any(|(_, c)| c.status != Status::Valid) {
//!     println!("DKIM needs attention");
//! }
//! # });
//! ```
//!
//! The record parsers ([`check_spf`], [`check_dmarc`], [`check_dkim`]) do
//! no I/O. They read one record each; they do not follow SPF includes.
//!
//! [`Validator`] judges a recipient's address: its form, whether it is a
//! throwaway one, and if asked, whether its domain takes mail and its
//! mailbox exists.
#![forbid(unsafe_code)]

mod records;
mod validate;

use std::borrow::Cow;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::Poll;

use kinetio::net::{Mx, Resolver, Txt};
use mailo_dkim::PrivateKey;

pub use records::{check_dkim, check_dmarc, check_spf, dkim_key};
#[cfg(feature = "probe")]
pub use validate::Probe;
pub use validate::{AddressError, DISPOSABLE_DOMAINS, Validator, is_disposable, is_valid_address};

/// The outcome of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    /// Published and valid.
    Valid,
    /// Published, but receivers will reject or ignore it.
    Invalid,
    /// Nothing is published.
    Missing,
    /// The lookup failed, so nothing is known.
    Unknown,
}

/// What was found, and what is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// The verdict.
    pub status: Status,
    /// The record as published (` | ` between several); empty if none.
    pub record: String,
    /// The problem, or a remark about a valid record; may be empty.
    pub detail: Cow<'static, str>,
}

impl Check {
    fn new(status: Status, record: impl Into<String>, detail: impl Into<Cow<'static, str>>) -> Check {
        Check { status, record: record.into(), detail: detail.into() }
    }

    fn missing(detail: impl Into<Cow<'static, str>>) -> Check {
        Check::new(Status::Missing, "", detail)
    }

    /// Whether the record is published and valid.
    pub fn is_valid(&self) -> bool {
        self.status == Status::Valid
    }
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.status {
            Status::Valid => "valid",
            Status::Invalid => "invalid",
            Status::Missing => "missing",
            Status::Unknown => "unknown",
        })?;
        if !self.detail.is_empty() {
            write!(f, " ({})", self.detail)?;
        }
        if !self.record.is_empty() {
            write!(f, ": {}", self.record)?;
        }
        Ok(())
    }
}

/// Every check for one domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainHealth {
    /// The domain.
    pub domain: String,
    /// Where its mail is delivered.
    pub mx: Check,
    /// Who may send for it.
    pub spf: Check,
    /// What receivers do with mail that fails.
    pub dmarc: Check,
    /// Its signing keys, by selector, in the order asked.
    pub dkim: Vec<(String, Check)>,
}

impl DomainHealth {
    /// Whether every check passed, with at least one DKIM selector.
    pub fn is_healthy(&self) -> bool {
        let records = [&self.mx, &self.spf, &self.dmarc].iter().all(|c| c.is_valid());
        records && !self.dkim.is_empty() && self.dkim.iter().all(|(_, c)| c.is_valid())
    }
}

/// The DNS lookups the checks need. [`Resolver`] does them for real; tests
/// supply their own. Errors of kind [`io::ErrorKind::NotFound`] mean the
/// name does not exist.
#[allow(async_fn_in_trait)] // kinetio tasks are not Send by design.
pub trait Dns {
    /// Mail exchangers, best first. As [`Resolver::lookup_mx`]: the domain
    /// itself at preference 0 when it exists without MX records, and
    /// nothing for a null MX.
    async fn mx(&self, domain: &str) -> io::Result<Vec<Mx>>;
    /// TXT records.
    async fn txt(&self, name: &str) -> io::Result<Vec<Txt>>;
    /// The name's IP addresses; none if it does not exist.
    async fn addresses(&self, name: &str) -> io::Result<Vec<IpAddr>>;
}

impl Dns for Resolver {
    async fn mx(&self, domain: &str) -> io::Result<Vec<Mx>> {
        self.lookup_mx(domain).await
    }
    async fn txt(&self, name: &str) -> io::Result<Vec<Txt>> {
        self.lookup_txt(name).await
    }
    async fn addresses(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        match self.lookup_host(name, 25).await {
            Ok(a) => Ok(a.iter().map(|a| a.ip()).collect()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }
}

fn unknown(e: &io::Error) -> Check {
    Check::new(Status::Unknown, "", format!("DNS lookup failed: {e}"))
}

/// Looks up and judges a domain's mail records.
#[derive(Debug, Clone)]
pub struct Checker<D = Resolver> {
    dns: D,
}

impl Checker<Resolver> {
    /// Use the system's name servers. On Windows, where kinetio does not
    /// find them, use [`Checker::new`] and
    /// [`Resolver::with_nameservers`].
    pub fn from_system() -> Checker<Resolver> {
        Checker::new(Resolver::from_system())
    }
}

impl<D: Dns> Checker<D> {
    /// Use `dns` for the lookups.
    pub fn new(dns: D) -> Checker<D> {
        Checker { dns }
    }

    /// Run every check at once, DKIM for each of `selectors`. Lookups are
    /// limited by the resolver's own time-outs.
    pub async fn domain(&self, domain: &str, selectors: &[&str]) -> DomainHealth {
        let dkim = join_all(selectors.iter().map(|s| self.dkim(domain, s)).collect());
        let (mx, spf, dmarc, dkim) = kinetio::join!(self.mx(domain), self.spf(domain), self.dmarc(domain), dkim);
        DomainHealth {
            domain: domain.to_owned(),
            mx,
            spf,
            dmarc,
            dkim: selectors.iter().map(|&s| s.to_owned()).zip(dkim).collect(),
        }
    }

    /// Whether the domain can receive mail. A sending domain that cannot
    /// never sees its bounces, and some receivers refuse its mail.
    pub async fn mx(&self, domain: &str) -> Check {
        let hosts = match self.dns.mx(domain).await {
            Ok(h) => h,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Check::missing("the domain does not exist"),
            Err(e) => return unknown(&e),
        };
        if hosts.is_empty() {
            return Check::new(Status::Invalid, "", "a null MX: the domain declares that it accepts no mail");
        }
        let record = hosts.iter().map(|m| format!("{} ({})", m.exchange, m.preference)).collect::<Vec<_>>().join(", ");
        // The implicit MX of RFC 5321 §5.1 looks the same as a record that
        // names the domain itself. Either works only with an address.
        let itself = matches!(hosts.as_slice(), [m] if m.preference == 0
            && m.exchange.eq_ignore_ascii_case(domain.trim_end_matches('.')));
        if !itself {
            return Check::new(Status::Valid, record, "");
        }
        match self.dns.addresses(domain).await {
            Ok(a) if !a.is_empty() => Check::new(Status::Valid, record, "mail goes to the domain's own address"),
            Ok(_) => Check::missing("no MX records, and the domain has no address"),
            Err(e) => unknown(&e),
        }
    }

    /// The TXT records of `name`.
    async fn txt(&self, name: &str) -> Result<Vec<String>, Check> {
        match self.dns.txt(name).await {
            Ok(r) => Ok(r.iter().map(|t| t.to_string_lossy().into_owned()).collect()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(unknown(&e)),
        }
    }

    /// The domain's SPF record (RFC 7208).
    pub async fn spf(&self, domain: &str) -> Check {
        let txt = self.txt(domain).await;
        txt.map_or_else(|e| e, |t| pick(t, records::is_spf, "no SPF record", "more than one SPF record", check_spf))
    }

    /// The domain's DMARC record (RFC 7489), at `_dmarc.<domain>`. A
    /// subdomain without one falls under its organisation's record, which
    /// this does not look up: check that domain instead.
    pub async fn dmarc(&self, domain: &str) -> Check {
        let txt = self.txt(&format!("_dmarc.{domain}")).await;
        txt.map_or_else(
            |e| e,
            |t| pick(t, records::is_dmarc, "no DMARC record", "more than one DMARC record", check_dmarc),
        )
    }

    /// The DKIM key record (RFC 6376) at `<selector>._domainkey.<domain>`.
    pub async fn dkim(&self, domain: &str, selector: &str) -> Check {
        let txt = self.txt(&format!("{selector}._domainkey.{domain}")).await;
        txt.map_or_else(
            |e| e,
            |t| pick(t, |_| true, "no DKIM record for this selector", "more than one DKIM record", check_dkim),
        )
    }

    /// [`dkim`](Self::dkim), and check that the record publishes the
    /// public half of `key`. Pass the key you sign with: a valid record
    /// for a retired key fails every signature you make.
    pub async fn dkim_key(&self, domain: &str, selector: &str, key: &PrivateKey) -> Check {
        let mut c = self.dkim(domain, selector).await;
        if c.status != Status::Valid {
            return c;
        }
        let published = dkim_key(&c.record).unwrap_or_default();
        (c.status, c.detail) = match key.public_key_b64() {
            // Compared without padding, which some records drop.
            Ok(k) if k.trim_end_matches('=') == published.trim_end_matches('=') => {
                (Status::Valid, "the published key matches the signing key".into())
            }
            Ok(_) => (
                Status::Invalid,
                "the published key does not match the signing key: signatures made with it will fail".into(),
            ),
            Err(e) => (Status::Unknown, format!("the public key could not be derived: {e}").into()),
        };
        c
    }
}

/// The one record of `txt` that `is` accepts, judged by `check`.
fn pick(
    mut txt: Vec<String>,
    is: impl Fn(&str) -> bool,
    none: &'static str,
    many: &'static str,
    check: impl Fn(&str) -> Check,
) -> Check {
    txt.retain(|t| is(t));
    match txt.as_slice() {
        [] => Check::missing(none),
        [one] => check(one),
        all => Check::new(Status::Invalid, all.join(" | "), many),
    }
}

/// Wait for every future, polling them together.
async fn join_all<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
    enum Slot<F: Future> {
        Running(Pin<Box<F>>),
        Done(F::Output),
    }
    let mut slots: Vec<_> = futures.into_iter().map(|f| Slot::Running(Box::pin(f))).collect();
    // Each slot keeps its own state, so the outputs stay in order.
    let all_done = poll_fn(|cx| {
        let mut waiting = false;
        for s in &mut slots {
            if let Slot::Running(f) = s {
                match f.as_mut().poll(cx) {
                    Poll::Ready(v) => *s = Slot::Done(v),
                    Poll::Pending => waiting = true,
                }
            }
        }
        if waiting { Poll::Pending } else { Poll::Ready(()) }
    });
    all_done.await;
    slots.into_iter().filter_map(|s| if let Slot::Done(v) = s { Some(v) } else { None }).collect()
}
