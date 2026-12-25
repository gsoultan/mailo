//! Where raymond would crash or never finish, rendering fails cleanly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use mailo_template::{Data, Error, GoTemplate, Handlebars, Renderer, Scratch};
use std::time::{Duration, Instant};

fn render(tpl: &str, data: &str) -> Result<String, Error> {
    let data = Data::from_json(data).unwrap();
    Handlebars::parse(tpl)?.render_to_string(&data, true)
}

#[test]
fn helper_reentering_its_block_is_an_error() {
    // raymond recurses here until Go's stack overflows and the process dies.
    assert!(matches!(render("{{#with a}}{{if true}}{{/with}}", r#"{"a":{"b":1}}"#), Err(Error::Render(_))));
    assert!(matches!(render("{{#each a}}{{equal 1 1}}{{/each}}", r#"{"a":[1]}"#), Err(Error::Render(_))));
}

#[test]
fn exponential_work_is_bounded() {
    let start = Instant::now();
    let r = render("{{#with a}}{{if true}}{{if true}}{{if true}}x{{/with}}", r#"{"a":1}"#);
    assert!(matches!(r, Err(Error::Render(_))), "{r:?}");
    assert!(start.elapsed() < Duration::from_secs(20));
}

#[test]
fn negative_index_is_an_error() {
    // raymond re-panics Go's index-out-of-range here.
    assert!(matches!(render("{{lookup a \"-1\"}}", r#"{"a":[1]}"#), Err(Error::Render(_))));
    assert!(matches!(render("{{a.[-1]}}", r#"{"a":[1]}"#), Err(Error::Render(_))));
}

#[test]
fn partials_and_deep_nesting() {
    assert!(matches!(render("{{> p}}", "{}"), Err(Error::Render(_))));
    let deep = "{{#if a}}".repeat(200) + &"{{/if}}".repeat(200);
    assert!(matches!(render(&deep, "{}"), Err(Error::Parse(_))));
    let deep = "{{a ".to_string() + &"(b ".repeat(500) + &")".repeat(500) + "}}";
    assert!(matches!(render(&deep, "{}"), Err(Error::Parse(_))));
}

#[test]
fn failed_render_appends_nothing() {
    let tpl = Handlebars::parse("abc{{> p}}").unwrap();
    let mut out = b"keep".to_vec();
    assert!(tpl.render(&Data::Null, true, &mut out, &mut Default::default()).is_err());
    assert_eq!(out, b"keep");
}

#[test]
fn each_object_follows_data_order() {
    assert_eq!(render("{{#each o}}{{@key}}{{this}}{{/each}}", r#"{"o":{"b":1,"a":2,"c":3}}"#).unwrap(), "b1a2c3");
}

#[test]
fn step_limit_stops_runaway_loops() {
    let items = format!("[{}]", vec!["1"; 300].join(","));
    let data = format!(r#"{{"a":{items}}}"#);
    let tpl = "{{#each a}}{{#each ../a}}{{#each ../../a}}{{#each ../../../a}}x{{/each}}{{/each}}{{/each}}{{/each}}";
    let start = Instant::now();
    assert!(matches!(render(tpl, &data), Err(Error::Render(_))));
    assert!(start.elapsed() < Duration::from_secs(60));
}

/// A small stack. Frames are several times as large without optimisation.
const STACK: usize = if cfg!(debug_assertions) { 512 * 1024 } else { 128 * 1024 };

/// Values nested as deeply as they come, and more, on half the stack that
/// threads have by default.
#[test]
fn deep_data_does_not_overflow_the_stack() {
    fn all(data: &Data) -> Vec<bool> {
        let mut scratch = Scratch::new();
        let mut worked =
            vec![Handlebars::parse("{{a}}").unwrap().render(data, true, &mut Vec::new(), &mut scratch).is_ok()];
        for tpl in [
            "{{.a}}",
            "{{printf \"%q %#v %T\" .a .a .a}}",
            "{{js .a}}",
            "<script>x = {{.a}}</script>",
            "<a href='{{.a}}'>",
            "<p title={{.a}}>",
        ] {
            for t in [GoTemplate::parse_text(tpl).unwrap(), GoTemplate::parse_html(tpl).unwrap()] {
                worked.push(t.execute(data, &mut Vec::new(), &mut scratch).is_ok());
            }
        }
        worked
    }
    for list in [true, false] {
        let (open, close) = if list { ("[", "]") } else { ("{\"a\":", "}") };
        let json = move |depth: usize| format!("{{\"a\":{}1{}}}", open.repeat(depth), close.repeat(depth));
        let mut deep = Data::Num(1.0);
        for _ in 0..5_000 {
            deep = if list { Data::Array(vec![deep]) } else { Data::Object(vec![("a".into(), deep)]) };
        }
        let mut deep = Data::Object(vec![("a".into(), deep)]);
        let worked = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(move || {
                assert!(all(&Data::from_json(&json(500)).unwrap()).iter().all(|worked| *worked));
                assert!(Data::from_json(&json(100_000)).is_err());
                let worked = all(&deep);
                // Dropping it in one go would recurse as well.
                while let Data::Array(mut inner) = deep_inner(&mut deep) {
                    deep = inner.pop().unwrap_or(Data::Null);
                }
                worked
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(worked.iter().all(|worked| !worked), "{worked:?}");
    }
}

/// The values in `data`, taken out of it.
fn deep_inner(data: &mut Data) -> Data {
    match core::mem::replace(data, Data::Null) {
        Data::Object(members) => Data::Array(members.into_iter().map(|(_, value)| value).collect()),
        other => other,
    }
}

#[test]
fn deepest_template_renders() {
    // 32 nested blocks with a subexpression at the bottom: the most the
    // parser accepts must render, within a small stack.
    let tpl = "{{#with a}}".repeat(30) + "{{#if (lookup this \"a\")}}x{{/if}}" + &"{{/with}}".repeat(30);
    let data = "{\"a\":".repeat(32) + "1" + &"}".repeat(32);
    let out = std::thread::Builder::new().stack_size(STACK).spawn(move || render(&tpl, &data)).unwrap().join().unwrap();
    assert_eq!(out.unwrap(), "x");
    let reentry = std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(|| render("{{#with a}}{{if true}}{{/with}}", r#"{"a":{"b":1}}"#))
        .unwrap()
        .join()
        .unwrap();
    assert!(matches!(reentry, Err(Error::Render(_))));
}

/// Parses and runs a Go template in text and html mode on a small stack,
/// returning the error text of each.
fn go_errors(src: &str) -> Vec<String> {
    let src = src.to_owned();
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            let data = Data::from_json(r#"{"a":[1,2]}"#).unwrap();
            let mut errs = Vec::new();
            for html in [false, true] {
                let t = if html { GoTemplate::parse_html(&src) } else { GoTemplate::parse_text(&src) };
                let e = match t {
                    Ok(t) => t.execute(&data, &mut Vec::new(), &mut Scratch::new()).err().map(|e| e.to_string()),
                    Err(e) => Some(e.to_string()),
                };
                errs.push(e.unwrap_or_default());
                // Through panmail's routing too: an error or output, never a crash.
                let _ = Renderer::new().render(&src, &data, html, &mut Vec::new(), &mut Scratch::new());
            }
            errs
        })
        .unwrap()
        .join()
        .unwrap()
}

#[test]
fn go_deep_nesting_is_a_parse_error() {
    for n in [1_000, 100_000] {
        for src in [
            format!("{{{{{}1{}}}}}", "(".repeat(n), ")".repeat(n)),
            format!("{}x{}", "{{if 1}}".repeat(n), "{{end}}".repeat(n)),
            format!("{{{{if 0}}}}{}x{{{{end}}}}", "{{else if 0}}".repeat(n)),
            format!("{}x{}", "{{with 1}}<a>".repeat(n), "{{end}}".repeat(n)),
        ] {
            for e in go_errors(&src) {
                assert!(e.contains("template nests too deeply"), "{e}");
            }
        }
    }
    // Long pipelines are not nesting.
    assert_eq!(go_errors(&format!("{{{{1{}}}}}", " | print".repeat(10_000))), ["", ""]);
}

#[test]
fn go_deep_template_calls_are_an_error() {
    let rec = format!(
        "{{{{define \"r\"}}}}{}{{{{template \"r\" .}}}}{}{{{{end}}}}{{{{template \"r\" .}}}}",
        "{{if 1}}<i>".repeat(99),
        "{{end}}".repeat(99)
    );
    for e in go_errors(&rec) {
        assert!(e.contains("takes too long or prints too much"), "{e}");
    }
    for e in go_errors("{{define \"r\"}}{{if 1}}{{template \"r\" .}}{{end}}{{end}}{{template \"r\" .}}") {
        assert!(e.contains("exceeded maximum template depth"), "{e}");
    }
    let mut chain = String::new();
    for i in 0..300 {
        chain += &format!(
            "{{{{define \"t{i}\"}}}}{}{{{{template \"t{}\" .}}}}{}{{{{end}}}}",
            "{{if 1}}<b>".repeat(99),
            i + 1,
            "{{end}}".repeat(99)
        );
    }
    chain += "{{define \"t300\"}}end{{end}}{{template \"t0\" .}}";
    assert_eq!(go_errors(&chain), ["", ""]);
    // Each of these is a template of its own for every context, and two
    // contexts become four in the next.
    let mut wide = String::new();
    for i in 0..60 {
        wide += &format!(
            "{{{{define \"t{i}\"}}}}{{{{template \"t{0}\"}}}}`${{ {{{{template \"t{0}\"}}}}{{{{end}}}}",
            i + 1
        );
    }
    wide += "{{define \"t60\"}}{{end}}<script>{{template \"t0\"}}";
    let errs = go_errors(&wide);
    assert!(errs.iter().all(|e| !e.is_empty()), "{errs:?}");
}

#[test]
fn go_nested_ranges_are_bounded() {
    let start = Instant::now();
    let errs = go_errors(&format!("{}x{}", "{{range $.a}}".repeat(60), "{{end}}".repeat(60)));
    assert!(errs.iter().all(|e| !e.is_empty()), "{errs:?}");
    assert!(start.elapsed() < Duration::from_secs(20));
}
