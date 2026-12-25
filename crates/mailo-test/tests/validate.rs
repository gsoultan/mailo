//! The mailbox probe, against a fake mail server.
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::time::{Duration, Instant};

use kinetio::net::{Mx, Txt};
use mailo_health::{AddressError, Dns, Probe, Validator};
use mailo_smtp::server::Response;
use mailo_test::*;

struct Hosts(&'static [&'static str]);

impl Dns for Hosts {
    async fn mx(&self, _: &str) -> io::Result<Vec<Mx>> {
        Ok(self.0.iter().map(|h| Mx { preference: 10, exchange: (*h).into() }).collect())
    }
    async fn txt(&self, _: &str) -> io::Result<Vec<Txt>> {
        Ok(vec![])
    }
    async fn addresses(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        match name {
            "down" => Err(io::ErrorKind::TimedOut.into()),
            "gone" => Ok(vec![]),
            _ => Ok(vec![Ipv4Addr::LOCALHOST.into()]),
        }
    }
}

fn probe(port: u16) -> Probe {
    let mut p = Probe::default();
    p.port = port;
    p.allow_private = true;
    p.timeout = Duration::from_millis(600);
    p
}

#[test]
fn mailboxes_are_probed() {
    kinetio::block_on(async {
        let f = FakeSmtp::start().unwrap();
        f.refuse("nobody@example.com");
        f.refuse_with("later@example.com", Response::TEMPORARY);
        f.refuse_with("policy@example.com", Response::POLICY);
        let v = Validator::new().check_domain(Hosts(&["down", "gone", "mx"])).check_mailbox(probe(f.port()));
        v.validate("ann@example.com").await.unwrap();
        match v.validate("nobody@example.com").await {
            Err(e @ AddressError::Refused { code: 550, .. }) => assert!(!e.is_transient()),
            r => panic!("{r:?}"),
        }
        for unknown in ["later@example.com", "policy@example.com"] {
            let e = v.validate(unknown).await.unwrap_err();
            assert!(matches!(e, AddressError::Unverified(_)) && e.is_transient(), "{e:?}");
        }
        assert!(f.deliveries().is_empty());

        // Nothing is asked for an address that is not fine to begin with.
        let n = f.connections();
        assert!(matches!(v.validate("a@yopmail.com").await, Err(AddressError::Disposable)));
        // Nor of a host inside the network.
        let mut p = probe(f.port());
        p.allow_private = false;
        let v = Validator::new().check_domain(Hosts(&["mx"])).check_mailbox(p);
        assert!(matches!(v.validate("ann@example.com").await, Err(AddressError::Unverified(_))));
        assert_eq!(f.connections(), n);
    });
}

#[test]
fn a_silent_mail_server_is_given_up() {
    kinetio::block_on(async {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = probe(l.local_addr().unwrap().port());
        let v = Validator::new().check_domain(Hosts(&["a", "b", "c", "d", "e", "f"])).check_mailbox(p);
        let t = Instant::now();
        assert!(matches!(v.validate("ann@example.com").await, Err(AddressError::Unverified(_))));
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    });
}
