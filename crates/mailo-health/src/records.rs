//! Reading the records themselves.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{Check, Status};

fn invalid(record: &str, detail: impl Into<std::borrow::Cow<'static, str>>) -> Check {
    Check::new(Status::Invalid, record, detail)
}

/// `name=value` pairs separated by `;`, spaces around each trimmed.
fn tags(record: &str) -> impl Iterator<Item = (&str, &str)> {
    record.split(';').filter_map(|p| p.split_once('=')).map(|(k, v)| (k.trim(), v.trim()))
}

fn tag<'a>(record: &'a str, name: &str) -> Option<&'a str> {
    tags(record).find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v)
}

/// RFC 7208 §4.5: the version is a whole word, so `v=spf10` is not SPF.
pub(crate) fn is_spf(txt: &str) -> bool {
    txt.split_ascii_whitespace().next().is_some_and(|v| v.eq_ignore_ascii_case("v=spf1"))
}

pub(crate) fn is_dmarc(txt: &str) -> bool {
    tags(txt).next().is_some_and(|(k, v)| k.eq_ignore_ascii_case("v") && v == "DMARC1")
}

/// Whether `s` is `<address>[/<prefix>]`.
fn is_cidr(s: &str, max: u8, addr: impl Fn(&str) -> bool) -> bool {
    match s.split_once('/') {
        Some((a, p)) => addr(a) && p.parse::<u8>().is_ok_and(|p| p <= max),
        None => addr(s),
    }
}

/// Judge an SPF record: its version, the syntax of every term, and the
/// limit of 10 DNS lookups as far as this record alone uses it up.
pub fn check_spf(record: &str) -> Check {
    if !is_spf(record) {
        return invalid(record, "does not start with v=spf1");
    }
    let mut lookups = 0u32;
    let mut all = None;
    let mut redirect = false;
    for term in record.split_ascii_whitespace().skip(1) {
        let (qualifier, mech) = match term.as_bytes().first() {
            Some(q @ (b'+' | b'-' | b'~' | b'?')) => (*q, term.get(1..).unwrap_or("")),
            _ => (b'+', term),
        };
        let end = mech.find([':', '/', '=']).unwrap_or(mech.len());
        let (name, rest) = mech.split_at(end);
        let arg = rest.strip_prefix(':');
        let name = name.to_ascii_lowercase();
        let ok = if rest.starts_with('=') {
            // A modifier: unknown ones are allowed and ignored.
            if name == "redirect" {
                redirect = true;
                lookups += 1;
            }
            rest.len() > 1 && mech.len() == term.len()
        } else {
            match name.as_str() {
                "all" => {
                    all = all.or(Some(qualifier));
                    rest.is_empty()
                }
                "include" | "exists" => {
                    lookups += 1;
                    arg.is_some_and(|a| !a.is_empty())
                }
                "a" | "mx" | "ptr" => {
                    lookups += 1;
                    arg != Some("")
                }
                "ip4" => arg.is_some_and(|a| is_cidr(a, 32, |s| s.parse::<Ipv4Addr>().is_ok())),
                "ip6" => arg.is_some_and(|a| is_cidr(a, 128, |s| s.parse::<Ipv6Addr>().is_ok())),
                _ => false,
            }
        };
        if !ok {
            return invalid(record, format!("syntax error in \"{term}\": receivers ignore the whole record"));
        }
    }
    if lookups > 10 {
        return invalid(record, format!("needs {lookups} DNS lookups, over the limit of 10"));
    }
    let remark = match all {
        Some(b'+') => "ends in +all, which lets anyone send as this domain",
        Some(b'?') => "ends in ?all, which says nothing about other senders",
        None if !redirect => "has no \"all\" term, so it says nothing about other senders",
        _ => "",
    };
    Check::new(Status::Valid, record, remark)
}

/// Judge a DMARC record: its version and its policy.
pub fn check_dmarc(record: &str) -> Check {
    if !is_dmarc(record) {
        return invalid(record, "does not start with v=DMARC1");
    }
    let policy = |v: &str| ["none", "quarantine", "reject"].iter().any(|p| v.eq_ignore_ascii_case(p));
    let p = tag(record, "p").unwrap_or("");
    if !policy(p) {
        // RFC 7489 §6.6.3: with a report address it still works as p=none.
        return if tag(record, "rua").is_some_and(|r| !r.is_empty()) {
            Check::new(Status::Valid, record, "has no valid p= tag, so receivers treat it as p=none")
        } else {
            invalid(record, "has no valid p= tag (none, quarantine or reject)")
        };
    }
    if tag(record, "sp").is_some_and(|v| !policy(v)) {
        return invalid(record, "the sp= tag is not none, quarantine or reject");
    }
    let remark =
        if p.eq_ignore_ascii_case("none") { "p=none only monitors: failing mail is still delivered" } else { "" };
    Check::new(Status::Valid, record, remark)
}

/// The public key (`p=`) of a DKIM record, without the spaces and quotes
/// that splitting a long record leaves in it. `None` when there is no such
/// tag; empty when the key is revoked.
pub fn dkim_key(record: &str) -> Option<String> {
    let clean = |s: &str| s.chars().filter(|c| !c.is_ascii_whitespace() && *c != '"').collect::<String>();
    tags(record).find(|(k, _)| clean(k) == "p").map(|(_, v)| clean(v))
}

/// Judge a DKIM key record: its version and that it has a key.
pub fn check_dkim(record: &str) -> Check {
    // Only the first tag may be the version (RFC 6376 §3.6.1).
    let version = tags(record).next().filter(|(k, _)| k.trim_start_matches('"') == "v").map(|(_, v)| v);
    if version.is_some_and(|v| v != "DKIM1") {
        return invalid(record, "the version is not DKIM1");
    }
    match dkim_key(record) {
        None => invalid(record, "has no p= tag (the public key)"),
        Some(k) if k.is_empty() => invalid(record, "the key has been revoked (p= is empty)"),
        Some(k) if !k.bytes().all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(&c)) => {
            invalid(record, "the public key is not valid base64")
        }
        Some(_) => Check::new(Status::Valid, record, ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Status::{Invalid, Valid};

    #[test]
    fn spf() {
        for (r, status, detail) in [
            ("v=spf1 include:_spf.google.com ~all", Valid, ""),
            ("V=SPF1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a mx:mail.example.com/24 -all", Valid, ""),
            ("v=spf1 a/24//64 exists:%{i}.x.example.com redirect=_spf.example.com exp=e.example.com", Valid, ""),
            ("v=spf1 mx +all", Valid, "+all"),
            ("v=spf1 all", Valid, "+all"),
            ("v=spf1 ?all", Valid, "?all"),
            ("v=spf1", Valid, "no \"all\""),
            ("v=spf1 ipv4:192.0.2.1 -all", Invalid, "ipv4:192.0.2.1"),
            ("v=spf1 ip4:192.0.2.0/33 -all", Invalid, "syntax"),
            ("v=spf1 ip4:300.0.2.0 -all", Invalid, "syntax"),
            ("v=spf1 include: -all", Invalid, "syntax"),
            ("v=spf1 -redirect=x.example.com", Invalid, "syntax"),
            ("v=spf10 -all", Invalid, "v=spf1"),
            ("v=spf1 a:1 a:2 a:3 a:4 a:5 a:6 a:7 a:8 a:9 a:10 a:11 -all", Invalid, "11 DNS lookups"),
        ] {
            let c = check_spf(r);
            assert_eq!(c.status, status, "{r}: {c}");
            assert!(c.detail.contains(detail) && c.detail.is_empty() == detail.is_empty(), "{r}: {c}");
        }
    }

    #[test]
    fn dmarc() {
        for (r, status, detail) in [
            ("v=DMARC1; p=reject; rua=mailto:d@example.com", Valid, ""),
            ("v=DMARC1;p=Quarantine;sp=none", Valid, ""),
            ("v=DMARC1; p=none", Valid, "monitors"),
            ("v=DMARC1; rua=mailto:d@example.com", Valid, "p=none"),
            ("v=DMARC1", Invalid, "p="),
            ("v=DMARC1; p=block", Invalid, "p="),
            ("v=DMARC1; p=reject; sp=block", Invalid, "sp="),
            ("p=reject; v=DMARC1", Invalid, "v=DMARC1"),
        ] {
            let c = check_dmarc(r);
            assert_eq!(c.status, status, "{r}: {c}");
            assert!(c.detail.contains(detail) && c.detail.is_empty() == detail.is_empty(), "{r}: {c}");
        }
    }

    #[test]
    fn dkim() {
        for (r, status, detail) in [
            ("v=DKIM1; k=rsa; p=MIIB+/9=", Valid, ""),
            ("p=MIIB", Valid, ""),
            ("\"v=DKIM1; p=MI\" \"IB\"", Valid, ""),
            ("v=DKIM1; k=rsa", Invalid, "no p="),
            ("v=DKIM1; p=", Invalid, "revoked"),
            ("v=DKIM2; p=MIIB", Invalid, "version"),
            ("v=DKIM1; p=<your key here>", Invalid, "base64"),
        ] {
            let c = check_dkim(r);
            assert_eq!(c.status, status, "{r}: {c}");
            assert!(c.detail.contains(detail) && c.detail.is_empty() == detail.is_empty(), "{r}: {c}");
        }
        assert_eq!(dkim_key("v=DKIM1; p=MI IB\t9=").as_deref(), Some("MIIB9="));
    }

    #[test]
    fn any_input_is_safe() {
        for r in ["", ";", "=", "=;=", "v=spf1 :", "v=spf1 /", "v=spf1 \u{e9}:\u{e9}", "v=spf1 +", "v=DMARC1;=;p", "p"]
        {
            let _ = (check_spf(r), check_dmarc(r), check_dkim(r), dkim_key(r));
        }
    }
}
