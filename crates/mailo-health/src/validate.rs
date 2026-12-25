//! Is an address worth sending to?

use std::collections::HashSet;
use std::fmt;
use std::io;

use kinetio::net::{Mx, Resolver};

use crate::Dns;

/// Domains of well-known throwaway mail services. The list is short and
/// ages; give [`Validator::disposable_domains`] one that is maintained if
/// this matters to you.
pub const DISPOSABLE_DOMAINS: &[&str] = &[
    "10minutemail.com",
    "armyspy.com",
    "cuvox.de",
    "dayrep.com",
    "dispostable.com",
    "einrot.com",
    "emailondeck.com",
    "fakeinbox.com",
    "fleckens.hu",
    "getnada.com",
    "guerrillamail.com",
    "guerrillamail.info",
    "gustr.com",
    "hst.tk",
    "jemoch.com",
    "maildrop.cc",
    "mailinater.com",
    "mailinator.com",
    "moakt.com",
    "rhyta.com",
    "sharklasers.com",
    "superrito.com",
    "teleworm.us",
    "tempmail.lol",
    "tempmail.org",
    "throwawaymail.com",
    "yopmail.com",
];

/// Whether `address` has the form nearly every real address has: ASCII
/// letters, digits and `._%+-` before the `@`, and a domain name with a
/// top-level domain after it.
///
/// This is the check for a sign-up form. It refuses rarities that
/// [`mailo_addr`](https://docs.rs/mailo-addr) accepts, such as quoted local
/// parts and addresses outside ASCII.
///
/// ```
/// use mailo_health::is_valid_address;
/// assert!(is_valid_address("Ann.Lee+news@mail.example.com"));
/// assert!(!is_valid_address("ann@localhost"));
/// assert!(!is_valid_address("Ann <ann@example.com>"));
/// ```
pub fn is_valid_address(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else { return false };
    let local_ok = |c: u8| c.is_ascii_alphanumeric() || b"._%+-".contains(&c);
    let label_ok = |l: &str| (1..=63).contains(&l.len()) && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-');
    let tld_ok = |t: &str| {
        t.len() >= 2
            && (t.bytes().all(|c| c.is_ascii_alphabetic())
                || t.get(..4).is_some_and(|x| x.eq_ignore_ascii_case("xn--")))
    };
    address.len() <= 254
        && (1..=64).contains(&local.len())
        && local.bytes().all(local_ok)
        && domain.split('.').all(label_ok)
        && domain.rsplit_once('.').is_some_and(|(_, tld)| tld_ok(tld))
}

/// Whether the address belongs to one of [`DISPOSABLE_DOMAINS`] or a
/// subdomain of one.
pub fn is_disposable(address: &str) -> bool {
    listed(address, |d| DISPOSABLE_DOMAINS.binary_search(&d).is_ok())
}

fn listed(address: &str, on_list: impl Fn(&str) -> bool) -> bool {
    let domain = address.rsplit_once('@').map_or("", |(_, d)| d);
    let mut buf = [0u8; 254];
    let Some(lower) = buf.get_mut(..domain.len()) else { return false };
    lower.copy_from_slice(domain.as_bytes());
    lower.make_ascii_lowercase();
    let mut rest = std::str::from_utf8(lower).unwrap_or_default();
    loop {
        if on_list(rest) {
            return true;
        }
        match rest.split_once('.') {
            Some((_, parent)) => rest = parent,
            None => return false,
        }
    }
}

/// Why an address is not good.
#[derive(Debug)]
#[non_exhaustive]
pub enum AddressError {
    /// It does not look like an address; see [`is_valid_address`].
    Malformed,
    /// It belongs to a throwaway mail service.
    Disposable,
    /// Its domain does not exist or takes no mail.
    NoMail,
    /// The DNS lookup failed, so nothing is known about the domain.
    Lookup(io::Error),
    /// The domain's mail server says there is no such mailbox, or that it
    /// will not take mail for it.
    Refused {
        /// The SMTP reply code (5xx).
        code: u16,
        /// The server's words.
        text: String,
    },
    /// No mail server would say whether the mailbox exists. That is common
    /// and says nothing about the address.
    Unverified(Box<dyn std::error::Error + Send + Sync>),
}

impl AddressError {
    /// Whether the address itself is fine as far as anyone knows, and the
    /// check may give an answer later.
    pub fn is_transient(&self) -> bool {
        matches!(self, AddressError::Lookup(_) | AddressError::Unverified(_))
    }
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddressError::Malformed => f.write_str("not a valid email address"),
            AddressError::Disposable => f.write_str("disposable email addresses are not allowed"),
            AddressError::NoMail => f.write_str("the domain does not accept mail"),
            AddressError::Lookup(e) => write!(f, "the domain could not be looked up: {e}"),
            AddressError::Refused { code, text } => write!(f, "the mail server refuses the mailbox: {code} {text}"),
            AddressError::Unverified(e) => write!(f, "the mailbox could not be verified: {e}"),
        }
    }
}

impl std::error::Error for AddressError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AddressError::Lookup(e) => Some(e),
            AddressError::Unverified(e) => Some(&**e),
            _ => None,
        }
    }
}

/// Checks recipient addresses.
///
/// A new one looks at the text only: the form, and the list of throwaway
/// domains. The checks that use the network must be turned on.
///
/// ```
/// use mailo_health::{AddressError, Validator};
/// let v = Validator::new();
/// assert!(v.check("ann@example.com").is_ok());
/// assert!(matches!(v.check("ann@mailinator.com"), Err(AddressError::Disposable)));
/// ```
#[derive(Debug, Clone)]
pub struct Validator<D = Resolver> {
    allow_disposable: bool,
    disposable: Option<HashSet<String>>,
    dns: Option<D>,
    #[cfg(feature = "probe")]
    probe: Option<Probe>,
}

impl Default for Validator {
    fn default() -> Self {
        Validator::new()
    }
}

impl Validator {
    /// Offline checks only.
    pub fn new() -> Validator {
        Validator {
            allow_disposable: false,
            disposable: None,
            dns: None,
            #[cfg(feature = "probe")]
            probe: None,
        }
    }
}

impl<D> Validator<D> {
    /// Accept throwaway addresses.
    #[must_use]
    pub fn allow_disposable(mut self) -> Self {
        self.allow_disposable = true;
        self
    }

    /// Use this list of throwaway domains instead of
    /// [`DISPOSABLE_DOMAINS`]. Their subdomains count too.
    #[must_use]
    pub fn disposable_domains(mut self, domains: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        self.disposable = Some(domains.into_iter().map(|d| d.as_ref().to_ascii_lowercase()).collect());
        self
    }

    /// Also look up whether the domain takes mail, with `dns`: usually
    /// [`Resolver::from_system`].
    #[must_use]
    pub fn check_domain<N: Dns>(self, dns: N) -> Validator<N> {
        Validator {
            allow_disposable: self.allow_disposable,
            disposable: self.disposable,
            dns: Some(dns),
            #[cfg(feature = "probe")]
            probe: self.probe,
        }
    }

    /// The offline checks.
    pub fn check(&self, address: &str) -> Result<(), AddressError> {
        if !is_valid_address(address) {
            return Err(AddressError::Malformed);
        }
        let disposable = match &self.disposable {
            Some(list) => listed(address, |d| list.contains(d)),
            None => is_disposable(address),
        };
        if disposable && !self.allow_disposable { Err(AddressError::Disposable) } else { Ok(()) }
    }
}

impl<D: Dns> Validator<D> {
    /// Also ask the domain's mail server whether the mailbox exists. This
    /// needs [`check_domain`](Self::check_domain); read [`Probe`] first.
    #[cfg(feature = "probe")]
    #[must_use]
    pub fn check_mailbox(mut self, probe: Probe) -> Self {
        self.probe = Some(probe);
        self
    }

    /// Every check that is turned on.
    pub async fn validate(&self, address: &str) -> Result<(), AddressError> {
        self.check(address)?;
        let Some(dns) = &self.dns else { return Ok(()) };
        let domain = address.rsplit_once('@').map_or("", |(_, d)| d);
        let hosts = match dns.mx(domain).await {
            Ok(h) => h,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(AddressError::NoMail),
            Err(e) => return Err(AddressError::Lookup(e)),
        };
        // An implicit MX works only if the domain has an address.
        let found = match hosts.as_slice() {
            [] => false,
            [Mx { preference: 0, exchange }] if exchange.trim_end_matches('.').eq_ignore_ascii_case(domain) => {
                !dns.addresses(domain).await.map_err(AddressError::Lookup)?.is_empty()
            }
            _ => true,
        };
        if !found {
            return Err(AddressError::NoMail);
        }
        #[cfg(feature = "probe")]
        if let Some(p) = &self.probe {
            return p.ask(dns, &hosts, address).await;
        }
        Ok(())
    }
}

/// Asks the recipient's mail server whether it would take a message, and
/// hangs up before sending one.
///
/// Know what you get. Most clouds block port 25. Many operators see such
/// questions as abuse and block those who ask often. And many servers say
/// yes to every address. So only [`AddressError::Refused`] tells you much.
///
/// The domain's owner decides which host is asked, so hosts on private
/// networks are skipped unless [`allow_private`](Self::allow_private) is
/// set, and all of it ends after [`timeout`](Self::timeout).
#[cfg(feature = "probe")]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Probe {
    /// The port (25).
    pub port: u16,
    /// The name to introduce yourself with (`localhost`). Servers expect
    /// the public name of the host that asks.
    pub hello_name: String,
    /// The sender to claim (none, `<>`).
    pub mail_from: String,
    /// The time for the whole question, all hosts together (15 s).
    pub timeout: std::time::Duration,
    /// Also ask hosts with an address that is not public. Only for tests
    /// and closed networks.
    pub allow_private: bool,
}

#[cfg(feature = "probe")]
impl Default for Probe {
    fn default() -> Self {
        Probe {
            port: 25,
            hello_name: "localhost".into(),
            mail_from: String::new(),
            timeout: std::time::Duration::from_secs(15),
            allow_private: false,
        }
    }
}

#[cfg(feature = "probe")]
impl Probe {
    /// Hosts asked before giving up.
    const HOSTS: usize = 4;

    async fn ask(&self, dns: &impl Dns, hosts: &[Mx], address: &str) -> Result<(), AddressError> {
        let mut last = AddressError::Unverified("no mail server has a public address".into());
        let all = async {
            for mx in hosts.iter().take(Self::HOSTS) {
                let ips = match dns.addresses(&mx.exchange).await {
                    Ok(ips) => ips,
                    Err(e) => {
                        last = AddressError::Unverified(Box::new(e));
                        continue;
                    }
                };
                // Connect to the address that was checked: a second lookup
                // could give a private one.
                let Some(ip) = ips.into_iter().find(|&ip| self.allow_private || mailo_addr::is_public_ip(ip)) else {
                    continue;
                };
                match self.ask_one(ip, address).await {
                    Ok(()) => return Ok(true),
                    Err(e @ AddressError::Refused { .. }) => return Err(e),
                    Err(e) => last = e,
                }
            }
            Ok(false)
        };
        match kinetio::time::timeout(self.timeout, all).await {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => Err(last),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(AddressError::Unverified("the mail servers took too long".into())),
        }
    }

    async fn ask_one(&self, ip: std::net::IpAddr, address: &str) -> Result<(), AddressError> {
        use mailo_smtp::{Client, Config, Error, Security};

        let mut cfg = Config::new(ip.to_string(), self.port);
        cfg.security = Security::None;
        cfg.hello_name.clone_from(&self.hello_name);
        // Leave time for the next host.
        cfg.timeouts.connect = cfg.timeouts.connect.min(self.timeout / 3);
        let mut c = Client::connect(&cfg).await.map_err(|e| AddressError::Unverified(Box::new(e)))?;
        let r = c.check_recipient(&self.mail_from, address).await;
        c.quit().await;
        match r {
            Ok(()) => Ok(()),
            // X.7.X is about us, not about the mailbox.
            Err(Error::Rejected { step: "RCPT TO", code, enhanced, text })
                if (500..600).contains(&code) && enhanced.is_none_or(|e| e.subject != 7) =>
            {
                Err(AddressError::Refused { code, text })
            }
            Err(e) => Err(AddressError::Unverified(Box::new(e))),
        }
    }
}
