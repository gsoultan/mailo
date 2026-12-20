//! Every case in tests/data/outlook.txt (written by golden/gen.sh from
//! gsmail's own outlook package) comes out the same here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use mailo_html as h;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn fnv(b: &[u8]) -> String {
    let mut x: u64 = 14695981039346656037;
    for &c in b {
        x ^= u64::from(c);
        x = x.wrapping_mul(1099511628211);
    }
    format!("#{x:016x}:{}", b.len())
}

/// The recorded form of an output.
fn record(kind: &str, out: &[u8]) -> String {
    if out.len() > 48 && kind != "outlook-full" { fnv(out) } else { out.iter().map(|b| format!("{b:02x}")).collect() }
}

#[test]
fn matches_gsmail() {
    let data = include_str!("data/outlook.txt");
    let mut lines = data.lines();
    let strs: Vec<String> = lines
        .next()
        .unwrap()
        .split('\t')
        .nth(1)
        .unwrap()
        .split(',')
        .map(|x| String::from_utf8(unhex(x)).unwrap())
        .collect();
    let (mut n, mut bad, mut panics) = (0, 0, 0);
    for line in lines {
        let mut f = line.split('\t');
        let (kind, args, want) = (f.next().unwrap(), f.next().unwrap(), f.next().unwrap());
        // An empty field is no arguments for a font stack, one empty
        // document otherwise (sample strings, "" included, are sN).
        let args: Vec<Vec<u8>> = if args.is_empty() {
            if kind == "fonts" { Vec::new() } else { vec![Vec::new()] }
        } else {
            args.split(',')
                .map(|a| {
                    a.strip_prefix('s')
                        .map_or_else(|| unhex(a), |i| strs[i.parse::<usize>().unwrap()].clone().into_bytes())
                })
                .collect()
        };
        let s = |i: usize| std::str::from_utf8(&args[i]).unwrap();
        let int = |i: usize| s(i).parse::<i64>().unwrap();
        let (base, flags) = kind.split_once(':').unwrap_or((kind, ""));
        let got: Vec<u8> = match base {
            "outlook" | "outlook-full" => {
                if !flags.is_empty() {
                    let d = &args[0];
                    let bits: String = [h::already_converted(d), h::is_outlook_compatible(d), h::is_html(d)]
                        .iter()
                        .map(|&b| if b { '1' } else { '0' })
                        .collect();
                    assert_eq!(bits, flags, "flags of {:?}", String::from_utf8_lossy(d));
                }
                if want == "panic" {
                    // gsmail panics on <head> before <html>; here it converts.
                    panics += 1;
                    let out = h::to_outlook_html(&args[0]);
                    assert!(h::already_converted(&out));
                    continue;
                }
                h::to_outlook_html(&args[0])
            }
            "safeurl" => h::safe_url(s(0)).into_bytes(),
            "table" => h::mso_table(s(0), s(1), s(2), s(3)).into_bytes(),
            "spacer" => h::mso_spacer(int(0)).into_bytes(),
            "ghost" => h::wrap_in_ghost_table(s(0), s(1), s(2)).into_bytes(),
            "msoonly" => h::mso_only(s(0)).into_bytes(),
            "hide" => h::hide_from_mso(s(0)).into_bytes(),
            "preheader" => h::mso_preheader(s(0)).into_bytes(),
            "pretrunc" => h::mso_preheader_truncated(s(0), int(1)).into_bytes(),
            "emoji" => h::mso_emoji(s(0)).into_bytes(),
            "layout" => h::mso_email_layout(int(0), s(1), s(2), s(3), s(4)).into_bytes(),
            "button" => h::mso_button(&h::ButtonConfig {
                text: s(0).into(),
                link: s(1).into(),
                width: int(2),
                height: int(3),
                color: s(4).into(),
                bg_color: s(5).into(),
                border_radius: int(6),
                font_size: int(7),
                font_family: s(8).into(),
                font_weight: s(9).into(),
            })
            .into_bytes(),
            "image" => h::mso_image(s(0), s(1), int(2), int(3), s(4)).into_bytes(),
            "fonts" => h::mso_font_stack(&(0..args.len()).map(s).collect::<Vec<_>>()).into_bytes(),
            "background" => h::mso_background(s(0), s(1), int(2), int(3), s(4)).into_bytes(),
            "columns" => {
                let widths: Vec<i64> = s(0).split(' ').filter(|x| !x.is_empty()).map(|x| x.parse().unwrap()).collect();
                h::mso_columns(&widths, &(1..args.len()).map(s).collect::<Vec<_>>()).into_bytes()
            }
            "bullets" => h::mso_bullet_list(&(2..args.len()).map(s).collect::<Vec<_>>(), s(0), s(1)).into_bytes(),
            other => panic!("unknown kind {other}"),
        };
        n += 1;
        let got = record(base, &got);
        if got != want {
            bad += 1;
            if bad <= 10 {
                eprintln!(
                    "{kind} {:?}\n  got  {got}\n  want {want}",
                    args.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect::<Vec<_>>()
                );
            }
        }
    }
    eprintln!("{n} cases, {panics} where gsmail panics");
    assert_eq!(bad, 0, "{bad} of {n} differ");
}
