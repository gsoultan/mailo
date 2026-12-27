//! Each mechanism against the examples in its specification, and
//! messages built here read back the same.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use mailo_sasl::*;

fn b64(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    mailo_codec::base64_decode(s.as_bytes(), &mut out).unwrap();
    out
}

#[test]
fn plain_matches_rfc_4616() {
    // RFC 4616 §4: "\0tim\0tanstaaftanstaaf".
    let mut m = Vec::new();
    plain("", "tim", "tanstaaftanstaaf", &mut m).unwrap();
    assert_eq!(m, b"\0tim\0tanstaaftanstaaf");
    let p = parse_plain(&m).unwrap();
    assert_eq!((p.authzid, p.user, p.pass), ("", "tim", "tanstaaftanstaaf"));

    m.clear();
    plain("Ursel", "Kurt", "xipj3plmq", &mut m).unwrap();
    assert_eq!(m, b"Ursel\0Kurt\0xipj3plmq");
    assert_eq!(parse_plain(&m).unwrap().authzid, "Ursel");
}

#[test]
fn plain_refuses_what_would_read_differently() {
    let mut m = Vec::new();
    assert_eq!(plain("", "a\0b", "p", &mut m), Err(Error::BadCharacter));
    assert_eq!(plain("", "a", "p\0q", &mut m), Err(Error::BadCharacter));
    assert_eq!(plain("x\0", "a", "p", &mut m), Err(Error::BadCharacter));
    assert!(m.is_empty(), "nothing is written on error");
    // An empty user name is the server's to refuse.
    plain("", "", "p", &mut m).unwrap();
    assert_eq!(parse_plain(&m), Err(Error::EmptyUser));

    assert_eq!(parse_plain(b"tim\0pass"), Err(Error::Malformed));
    assert_eq!(parse_plain(b"\0tim\0pa\0ss"), Err(Error::Malformed));
    assert_eq!(parse_plain(b"\0\0pass"), Err(Error::EmptyUser));
    assert_eq!(parse_plain(b"\0t\xffm\0pass"), Err(Error::NotUtf8));
    assert_eq!(parse_plain(b"").err(), Some(Error::Malformed));
    // An empty password is allowed: the server decides.
    assert_eq!(parse_plain(b"\0tim\0").unwrap().pass, "");
}

#[test]
fn login_checks_both_fields() {
    assert_eq!(check_password("u", "p"), Ok(()));
    assert_eq!(check_password("", "p"), Ok(()));
    assert_eq!(check_password("u\0", "p"), Err(Error::BadCharacter));
    assert_eq!(check_password("u", "\0"), Err(Error::BadCharacter));
    assert_eq!(check_token("u", "t"), Ok(()));
    assert_eq!(check_token("u", "t\x7f"), Err(Error::BadCharacter));
    let p = parse_login(b"alice", b"secret").unwrap();
    assert_eq!((p.authzid, p.user, p.pass), ("", "alice", "secret"));
    assert_eq!(parse_login(b"", b"secret"), Err(Error::EmptyUser));
    assert_eq!(parse_login(b"a", b"s\0"), Err(Error::BadCharacter));
}

#[test]
fn xoauth2_matches_googles_example() {
    // developers.google.com/gmail/imap/xoauth2-protocol
    let want = b64(
        "dXNlcj1zb21ldXNlckBleGFtcGxlLmNvbQFhdXRoPUJlYXJlciB5YTI5LnZGOWRmdDRxbVRjMk52YjNSbGNrQmhkSFJoZG1semRHRXVZMjl0Q2cBAQ==",
    );
    let mut m = Vec::new();
    xoauth2("someuser@example.com", "ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg", &mut m).unwrap();
    assert_eq!(m, want);
    let b = parse_xoauth2(&m).unwrap();
    assert_eq!((b.user, b.token), ("someuser@example.com", "ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg"));
    assert!(b.user_eq("someuser@example.com"));
}

#[test]
fn xoauth2_parse_rejects_bad_shapes() {
    assert_eq!(parse_xoauth2(b"user=a\x01auth=Bearer t\x01"), Err(Error::Malformed));
    assert_eq!(parse_xoauth2(b"user=a\x01\x01"), Err(Error::Malformed));
    assert_eq!(parse_xoauth2(b"auth=Bearer t\x01\x01"), Err(Error::Malformed));
    assert_eq!(parse_xoauth2(b"user=\x01auth=Bearer t\x01\x01"), Err(Error::EmptyUser));
    assert_eq!(parse_xoauth2(b"user=a\x01user=b\x01auth=Bearer t\x01\x01"), Err(Error::Malformed));
    assert_eq!(parse_xoauth2(b"user=a\x01auth=Basic t\x01\x01"), Err(Error::Malformed));
    // The scheme is case-insensitive.
    assert_eq!(parse_xoauth2(b"user=a\x01auth=bearer t\x01\x01").unwrap().token, "t");
    let mut m = Vec::new();
    assert_eq!(xoauth2("a\x01", "t", &mut m), Err(Error::BadCharacter));
    assert_eq!(xoauth2("a", "t\r\n", &mut m), Err(Error::BadCharacter));
}

#[test]
fn oauth_bearer_matches_rfc_7628() {
    // RFC 7628 §4.1, the IMAP example.
    let rfc = b"n,a=user@example.com,\x01host=server.example.com\x01port=143\x01auth=Bearer vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==\x01\x01";
    let b = parse_oauth_bearer(rfc).unwrap();
    assert_eq!(b.user, "user@example.com");
    assert_eq!(b.token, "vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==");
    assert_eq!(b.host, Some("server.example.com"));
    assert_eq!(b.port, Some(143));

    let mut m = Vec::new();
    oauth_bearer("user@example.com", "vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==", &mut m).unwrap();
    assert_eq!(m, b"n,a=user@example.com,\x01auth=Bearer vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==\x01\x01");
    assert_eq!(parse_oauth_bearer(&m).unwrap().token, "vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==");
}

#[test]
fn oauth_bearer_escapes_the_user_name() {
    let mut m = Vec::new();
    oauth_bearer("a,b=c", "t", &mut m).unwrap();
    assert_eq!(m, b"n,a=a=2Cb=3Dc,\x01auth=Bearer t\x01\x01");
    let b = parse_oauth_bearer(&m).unwrap();
    assert_eq!(b.user, "a=2Cb=3Dc");
    assert!(b.user_eq("a,b=c"));
    assert!(!b.user_eq("a,b=d"));
    assert!(!b.user_eq("a,b=cd"));
    let mut name = Vec::new();
    unescape_saslname(b.user, &mut name).unwrap();
    assert_eq!(name, b"a,b=c");

    // No authzid at all is allowed.
    assert_eq!(parse_oauth_bearer(b"n,,\x01auth=Bearer t\x01\x01").unwrap().user, "");
    // A bad escape is refused.
    assert_eq!(parse_oauth_bearer(b"n,a=x=41,\x01auth=Bearer t\x01\x01"), Err(Error::Malformed));
    assert_eq!(parse_oauth_bearer(b"p=x,,\x01auth=Bearer t\x01\x01"), Err(Error::Malformed));
    assert_eq!(parse_oauth_bearer(b"n,a=u,\x01host=h\x01\x01"), Err(Error::Malformed));
    assert_eq!(parse_oauth_bearer(b"n,a=u,\x01port=99999\x01auth=Bearer t\x01\x01"), Err(Error::Malformed));
}

#[test]
fn oauth_errors_are_read() {
    // RFC 7628 §4.3.
    let e = parse_oauth_error(
        br#"{"status":"invalid_token","scope":"example_scope","openid-configuration":"https://example.com/.well-known/openid-configuration"}"#,
    )
    .unwrap();
    assert_eq!(e.status, Some("invalid_token"));
    assert_eq!(e.scope, Some("example_scope"));
    assert!(!e.is_expired());

    // Google's.
    let g = b64("eyJzdGF0dXMiOiI0MDEiLCJzY2hlbWVzIjoiYmVhcmVyIiwic2NvcGUiOiJodHRwczovL21haWwuZ29vZ2xlLmNvbS8ifQ==");
    let e = parse_oauth_error(&g).unwrap();
    assert_eq!(e, OAuthError { status: Some("401"), scope: Some("https://mail.google.com/"), schemes: Some("bearer") });
    assert!(e.is_expired());

    assert_eq!(parse_oauth_error(br#" { "status" : 400 } "#).unwrap().status, Some("400"));
    assert_eq!(parse_oauth_error(b"{}").unwrap(), OAuthError::default());
    // An escaped value is skipped, not misread.
    assert_eq!(parse_oauth_error(br#"{"scope":"a\"b","status":"401"}"#).unwrap().scope, None);
    for bad in [&b""[..], b"{", b"{\"status\"}", b"{\"a\":\"b\",}", b"{\"a\":\"b\" \"c\":1}", b"[1]", b"{\"a\":{}}"] {
        assert_eq!(parse_oauth_error(bad), Err(Error::Malformed), "{:?}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn mechanisms_are_read_from_offers() {
    let s = Mechanisms::parse(b"PLAIN login CRAM-MD5 XOAUTH2");
    assert!(s.contains(Mechanism::Plain) && s.contains(Mechanism::Login) && s.contains(Mechanism::XOAuth2));
    assert!(!s.contains(Mechanism::OAuthBearer));
    assert_eq!(s.best_for_password(), Some(Mechanism::Plain));
    assert_eq!(s.best_for_token(), Some(Mechanism::XOAuth2));
    assert_eq!(s.iter().collect::<Vec<_>>(), [Mechanism::Plain, Mechanism::Login, Mechanism::XOAuth2]);

    let s: Mechanisms = [Mechanism::Login, Mechanism::OAuthBearer].into_iter().collect();
    assert_eq!(s.best_for_password(), Some(Mechanism::Login));
    assert_eq!(s.best_for_token(), Some(Mechanism::OAuthBearer));
    assert_eq!(Mechanisms::NONE.best_for_password(), None);
    assert!(Mechanisms::parse(b"  ").is_empty());

    for m in Mechanism::ALL {
        assert_eq!(Mechanism::from_name(m.name().as_bytes()), Some(m));
        assert_eq!(Mechanism::from_name(m.name().to_lowercase().as_bytes()), Some(m));
        assert_eq!(m.to_string(), m.name());
    }
    assert_eq!(Mechanism::from_name(b"PLAINX"), None);
    assert!(Mechanism::XOAuth2.is_token() && !Mechanism::Login.is_token());
}

#[test]
fn tls_guard() {
    assert_eq!(require_tls(true, false), Ok(()));
    assert_eq!(require_tls(false, true), Ok(()));
    assert_eq!(require_tls(false, false), Err(Error::InsecureTransport));
    for h in ["localhost", "LOCALHOST", "127.0.0.1", "127.1.2.3", "::1", "[::1]", "0:0:0:0:0:0:0:1"] {
        assert!(is_loopback(h), "{h}");
    }
    for h in [
        "",
        "127.0.0",
        "127.0.0.256",
        "127.0.0.1.1",
        "128.0.0.1",
        "localhost.evil.com",
        "127.0.0.1a",
        "::2",
        "127..0.1",
    ] {
        assert!(!is_loopback(h), "{h}");
    }
}

#[test]
fn secrets_stay_out_of_debug_output() {
    let p = parse_plain(b"\0alice\0hunter2").unwrap();
    assert!(!format!("{p:?}").contains("hunter2"));
    let b = parse_xoauth2(b"user=a\x01auth=Bearer tok123\x01\x01").unwrap();
    assert!(!format!("{b:?}").contains("tok123"));
}

#[test]
fn wipe_zeroes_and_empties() {
    let mut v = b"secret".to_vec();
    let cap = v.capacity();
    wipe(&mut v);
    assert!(v.is_empty());
    assert_eq!(v.capacity(), cap);
}
