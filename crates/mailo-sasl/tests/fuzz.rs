//! Every parser takes any bytes and answers without panicking; messages
//! built from random fields read back to the same fields.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, max: usize) -> Vec<u8> {
        const POOL: &[u8] = b"\0\x01,=aA2C3Dn y{}\":\\ \tauth=Bearer user=host=port=1";
        let n = (self.next() % (max as u64 + 1)) as usize;
        (0..n)
            .map(|_| {
                let r = self.next();
                if r % 4 == 0 { r as u8 } else { POOL[(r >> 8) as usize % POOL.len()] }
            })
            .collect()
    }
    fn text(&mut self, max: usize) -> String {
        String::from_utf8_lossy(&self.bytes(max)).into_owned()
    }
}

fn iters() -> usize {
    std::env::var("MAILO_FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(200_000)
}

#[test]
fn parsers_never_panic() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..iters() {
        let b = r.bytes(64);
        let _ = mailo_sasl::parse_plain(&b);
        let _ = mailo_sasl::parse_xoauth2(&b);
        if let Ok(x) = mailo_sasl::parse_oauth_bearer(&b) {
            let _ = x.user_eq("a,b");
            let mut out = Vec::new();
            mailo_sasl::unescape_saslname(x.user, &mut out).unwrap();
        }
        let _ = mailo_sasl::parse_oauth_error(&b);
        let _ = mailo_sasl::parse_login(&b, &b);
        let _ = mailo_sasl::Mechanisms::parse(&b);
        let _ = mailo_sasl::is_loopback(&String::from_utf8_lossy(&b));
    }
}

#[test]
fn round_trips() {
    let mut r = Rng(0x1234_5678_9abc_def1);
    let mut m = Vec::new();
    for _ in 0..iters() / 4 {
        let (z, u, p) = (r.text(12), r.text(12), r.text(12));
        m.clear();
        if mailo_sasl::plain(&z, &u, &p, &mut m).is_ok() && !u.is_empty() {
            let got = mailo_sasl::parse_plain(&m).unwrap();
            assert_eq!((got.authzid, got.user, got.pass), (&*z, &*u, &*p));
        }
        m.clear();
        if mailo_sasl::xoauth2(&u, &p, &mut m).is_ok() {
            let got = mailo_sasl::parse_xoauth2(&m);
            // A token that is blank or starts with spaces is trimmed.
            if p.trim() == p && !p.is_empty() && !u.is_empty() {
                let got = got.unwrap();
                assert_eq!((got.user, got.token), (&*u, &*p));
            }
        }
        m.clear();
        if mailo_sasl::oauth_bearer(&u, &p, &mut m).is_ok() && p.trim() == p && !p.is_empty() {
            let got = mailo_sasl::parse_oauth_bearer(&m).unwrap();
            assert!(got.user_eq(&u), "{u:?}");
            assert_eq!(got.token, p);
        }
    }
}
