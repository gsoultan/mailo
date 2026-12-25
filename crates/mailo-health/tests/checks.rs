//! The checks over canned DNS answers.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use kinetio::net::{Mx, Txt};
use mailo_dkim::PrivateKey;
use mailo_health::{Checker, Dns, Status, check_dkim, check_dmarc, check_spf, dkim_key};

#[derive(Default)]
struct Zone {
    mx: Vec<(&'static str, u16, &'static str)>,
    txt: Vec<(&'static str, String)>,
    address: bool,
    down: bool,
    now: Cell<usize>,
    peak: Cell<usize>,
}

impl Zone {
    async fn wait(&self) -> io::Result<()> {
        self.now.set(self.now.get() + 1);
        self.peak.set(self.peak.get().max(self.now.get()));
        kinetio::time::sleep(Duration::from_millis(5)).await;
        self.now.set(self.now.get() - 1);
        if self.down { Err(io::ErrorKind::TimedOut.into()) } else { Ok(()) }
    }
}

impl Dns for &Zone {
    async fn mx(&self, domain: &str) -> io::Result<Vec<Mx>> {
        self.wait().await?;
        let found: Vec<_> = self.mx.iter().filter(|m| m.0 == domain).collect();
        if found.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        let mx = found.iter().map(|m| Mx { preference: m.1, exchange: m.2.into() });
        Ok(mx.filter(|m| !m.exchange.is_empty()).collect())
    }
    async fn txt(&self, name: &str) -> io::Result<Vec<Txt>> {
        self.wait().await?;
        let found: Vec<_> = self.txt.iter().filter(|t| t.0 == name).collect();
        if found.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        // Long records arrive in pieces.
        Ok(found.iter().map(|t| Txt::from_strings(&t.1.as_bytes().chunks(200).collect::<Vec<_>>()).unwrap()).collect())
    }
    async fn addresses(&self, _: &str) -> io::Result<Vec<IpAddr>> {
        self.wait().await?;
        Ok(self.address.then_some(Ipv4Addr::LOCALHOST.into()).into_iter().collect())
    }
}

fn key(rsa: bool) -> PrivateKey {
    if rsa {
        use aws_lc_rs::encoding::AsDer;
        let k = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        PrivateKey::from_pkcs8_der(AsDer::<aws_lc_rs::encoding::Pkcs8V1Der<'_>>::as_der(&k).unwrap().as_ref()).unwrap()
    } else {
        let k = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
        PrivateKey::from_pkcs8_der(k.as_ref()).unwrap()
    }
}

#[test]
fn a_healthy_domain() {
    let k = key(true);
    let zone = Zone {
        mx: vec![("example.com", 10, "mx1.example.com"), ("example.com", 20, "mx2.example.com")],
        txt: vec![
            ("example.com", "google-site-verification=x".into()),
            ("example.com", "v=spf1 mx -all".into()),
            ("_dmarc.example.com", "v=DMARC1; p=reject".into()),
            ("s1._domainkey.example.com", k.dns_record().unwrap()),
        ],
        ..Zone::default()
    };
    kinetio::block_on(async {
        let c = Checker::new(&zone);
        let h = c.domain("example.com", &["s1"]).await;
        assert!(h.is_healthy(), "{h:?}");
        assert_eq!(h.mx.record, "mx1.example.com (10), mx2.example.com (20)");
        assert_eq!(h.spf.to_string(), "valid: v=spf1 mx -all");
        assert_eq!(zone.peak.get(), 4, "lookups run together");

        let h = c.domain("example.com", &["old", "s1"]).await;
        assert!(!h.is_healthy());
        assert_eq!((h.dkim[0].0.as_str(), h.dkim[0].1.status), ("old", Status::Missing));
        assert_eq!((h.dkim[1].0.as_str(), h.dkim[1].1.status), ("s1", Status::Valid));

        // The record is valid either way; only one key matches it.
        assert_eq!(c.dkim_key("example.com", "s1", &k).await.status, Status::Valid);
        let other = c.dkim_key("example.com", "s1", &key(true)).await;
        assert_eq!(other.status, Status::Invalid);
        assert!(other.detail.contains("does not match"));
        assert_eq!(c.dkim_key("example.com", "old", &k).await.status, Status::Missing);
    });
}

#[test]
fn ed25519_keys_compare_too() {
    let k = key(false);
    let zone = Zone { txt: vec![("e._domainkey.example.com", k.dns_record().unwrap())], ..Zone::default() };
    kinetio::block_on(async {
        assert!(Checker::new(&zone).dkim_key("example.com", "e", &k).await.is_valid());
    });
}

#[test]
fn a_missing_domain_is_missing_everywhere_and_an_outage_unknown() {
    kinetio::block_on(async {
        for (down, want) in [(false, Status::Missing), (true, Status::Unknown)] {
            let zone = Zone { down, ..Zone::default() };
            let h = Checker::new(&zone).domain("nope.example", &["s"]).await;
            for c in [&h.mx, &h.spf, &h.dmarc, &h.dkim[0].1] {
                assert_eq!(c.status, want, "{c}");
            }
        }
    });
}

#[test]
fn duplicate_records_are_invalid() {
    let zone = Zone {
        txt: vec![
            ("example.com", "v=spf1 -all".into()),
            ("example.com", "v=spf1 mx -all".into()),
            ("_dmarc.example.com", "v=DMARC1; p=none".into()),
            ("_dmarc.example.com", "v=DMARC1; p=reject".into()),
        ],
        ..Zone::default()
    };
    kinetio::block_on(async {
        let c = Checker::new(&zone);
        let spf = c.spf("example.com").await;
        assert_eq!((spf.status, spf.record.as_str()), (Status::Invalid, "v=spf1 -all | v=spf1 mx -all"));
        assert_eq!(c.dmarc("example.com").await.status, Status::Invalid);
    });
}

#[test]
fn null_and_implicit_mx() {
    kinetio::block_on(async {
        let null = Zone { mx: vec![("example.com", 0, "")], ..Zone::default() };
        assert_eq!(Checker::new(&null).mx("example.com").await.status, Status::Invalid);
        for (address, want) in [(true, Status::Valid), (false, Status::Missing)] {
            let own = Zone { mx: vec![("example.com", 0, "example.com")], address, ..Zone::default() };
            assert_eq!(Checker::new(&own).mx("example.com").await.status, want);
        }
    });
}

/// Anyone can publish anything in DNS: mutated records must not panic.
#[test]
fn record_checks_survive_garbage() {
    let seeds = [
        "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:_spf.example.com a:mail.%{d}/24//64 redirect=x.test -all",
        "v=DMARC1; p=reject; sp=none; pct=50; rua=mailto:a@example.com,mailto:b@example.com!10m; adkim=s",
        "v=DKIM1; k=rsa; h=sha256; s=email; t=y; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA",
    ];
    let bits = ["=", ";", ":", "/", "//", "%{", " ", "é", "\0", "v=spf1", "p=", "-all", "99999999999999999999"];
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    for _ in 0..50_000 {
        let mut s: Vec<char> = seeds[below(seeds.len())].chars().collect();
        for _ in 0..=below(6) {
            let at = below(s.len() + 1);
            if below(2) == 0 {
                s.truncate(at + below(8));
            } else {
                let bit = bits[below(bits.len())];
                s.splice(at..at, bit.chars());
            }
        }
        let s: String = s.into_iter().collect();
        let _ = (check_spf(&s), check_dmarc(&s), check_dkim(&s), dkim_key(&s));
    }
}

#[test]
fn addresses_have_the_right_form() {
    use mailo_health::is_valid_address;
    // Each of these gives the same answer in gsmail.
    for ok in ["a@b.co", "A.b_c%d+e-f@Mail-1.Example.COM", "1@1.info", ".a.@example.com"] {
        assert!(is_valid_address(ok), "{ok}");
    }
    for bad in [
        "",
        "@",
        "a@",
        "@b.co",
        "a@b",
        "a@b.c",
        "a@b.c1",
        "a b@c.de",
        "a@b@c.de",
        "a@b.co\r\nRCPT TO:<x@y.zz>",
        "a@b.co\n",
        "<a@b.co>",
        "a@[127.0.0.1]",
        "\u{e9}@b.co",
        "a@b\u{e9}.co",
    ] {
        assert!(!is_valid_address(bad), "{bad:?}");
    }
    // gsmail takes the first three, which cannot exist, and not the last.
    let long = format!("{}@example.com", "a".repeat(65));
    for bad in ["a@.co", "a@b..co", &long] {
        assert!(!is_valid_address(bad), "{bad}");
    }
    assert!(is_valid_address("a@xn--e1afmkfd.xn--p1ai"));
    assert!(!is_valid_address(&format!("a@{}.com", "b.".repeat(130))));
}

#[test]
fn the_domain_is_asked_only_when_wanted() {
    use mailo_health::{AddressError, DISPOSABLE_DOMAINS, Validator, is_disposable};
    assert!(DISPOSABLE_DOMAINS.is_sorted());
    assert!(
        is_disposable("a@Yopmail.com") && is_disposable("a@x.mailinator.com") && !is_disposable("a@notmailinator.com")
    );
    kinetio::block_on(async {
        let mut z = Zone { mx: vec![("good.com", 10, "mx.good.com"), ("null.com", 0, "")], ..Zone::default() };
        z.mx.push(("self.com", 0, "self.com"));
        let v = Validator::new();
        v.validate("a@nowhere.com").await.unwrap();
        assert!(matches!(v.check("nonsense"), Err(AddressError::Malformed)));
        assert!(matches!(v.check("a@moakt.com"), Err(AddressError::Disposable)));
        v.clone().allow_disposable().check("a@moakt.com").unwrap();
        let own = v.disposable_domains(["Spam.example"]);
        own.check("a@moakt.com").unwrap();
        assert!(own.check("a@x.SPAM.example").is_err());

        let v = own.check_domain(&z);
        v.validate("a@good.com").await.unwrap();
        for d in ["null.com", "nowhere.com", "self.com"] {
            assert!(matches!(v.validate(&format!("a@{d}")).await, Err(AddressError::NoMail)), "{d}");
        }
        z.address = true;
        let v = Validator::new().check_domain(&z);
        v.validate("a@self.com").await.unwrap();
        z.down = true;
        let e = Validator::new().check_domain(&z).validate("a@good.com").await.unwrap_err();
        assert!(e.is_transient() && matches!(e, AddressError::Lookup(_)));
    });
}
