//! Every case in tests/data/url.txt parses and prints as Go 1.27 does.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use mailo_url::Url;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn matches_go() {
    let data = include_str!("data/url.txt");
    let (mut n, mut bad) = (0, 0);
    for line in data.lines() {
        let (input, want) = line.split_once('\t').unwrap();
        let input = String::from_utf8(unhex(input)).unwrap();
        let want = (want != "-").then(|| unhex(want));
        let got = Url::parse(&input).ok().map(|u| {
            let mut out = Vec::new();
            u.write(&mut out);
            out
        });
        n += 1;
        if got != want {
            bad += 1;
            if bad <= 20 {
                eprintln!(
                    "{input:?}: got {:?} want {:?}",
                    got.map(|g| String::from_utf8_lossy(&g).into_owned()),
                    want.map(|g| String::from_utf8_lossy(&g).into_owned())
                );
            }
        }
    }
    assert_eq!(bad, 0, "{bad} of {n} differ");
}
