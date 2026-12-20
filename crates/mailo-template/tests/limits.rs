//! Where raymond would crash or never finish, rendering fails cleanly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use mailo_template::{Data, Error, Handlebars};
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

#[test]
fn deepest_template_renders() {
    // 32 nested blocks with a subexpression at the bottom: the most the
    // parser accepts must render, within a small stack.
    let tpl = "{{#with a}}".repeat(30) + "{{#if (lookup this \"a\")}}x{{/if}}" + &"{{/with}}".repeat(30);
    let data = "{\"a\":".repeat(32) + "1" + &"}".repeat(32);
    let out =
        std::thread::Builder::new().stack_size(256 * 1024).spawn(move || render(&tpl, &data)).unwrap().join().unwrap();
    assert_eq!(out.unwrap(), "x");
    let reentry = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| render("{{#with a}}{{if true}}{{/with}}", r#"{"a":{"b":1}}"#))
        .unwrap()
        .join()
        .unwrap();
    assert!(matches!(reentry, Err(Error::Render(_))));
}
