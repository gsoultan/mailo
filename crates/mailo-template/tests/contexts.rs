//! What HTML templates let a hostile value do, which is nothing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use mailo_template::{Data, GoTemplate, Scratch};

const EVIL: &str =
    "javascript:alert(1)//</script></style></title>--><img src=x onerror=alert(1)>\"'`${alert(1)}*/ \n\\";

fn render(source: &str) -> Result<String, String> {
    let template = GoTemplate::parse_html(source).unwrap();
    let mut out = Vec::new();
    let data = Data::Object(vec![("x".to_owned(), Data::Str(EVIL.to_owned()))].into_iter().collect());
    template.execute(&data, &mut out, &mut Scratch::new()).map_err(|error| error.to_string())?;
    Ok(String::from_utf8(out).unwrap())
}

#[test]
fn a_value_stays_where_it_is_put() {
    let pages = [
        "<p>@</p>",
        "<p title=\"@\">x</p>",
        "<p title='@'>x</p>",
        "<p title=@>x</p>",
        "<p @=x>x</p>",
        "<title>@</title>",
        "<textarea>@</textarea>",
        "<script>x = @;</script>",
        "<script>x = \"@\";</script>",
        "<script>x = '@';</script>",
        "<script>x = `@`;</script>",
        "<script>x = `${ @ }`;</script>",
        "<script>x = /@/;</script>",
        "<script>/* @ */ y // @\n</script>",
        "<p onclick=\"f(@)\">x</p>",
        "<p onclick=\"f('@')\">x</p>",
        "<p onclick=f(@)>x</p>",
        "<style>a { color: @ }</style>",
        "<style>a::before { content: \"@\" }</style>",
        "<style>a { background: url(@) }</style>",
        "<p style=\"color: @\">x</p>",
        "<a href=\"@\">x</a>",
        "<a href='@'>x</a>",
        "<a href=@>x</a>",
        "<a/href=@>x</a>",
        "<a href=\"/a?b=@\">x</a>",
        "<img srcset=\"@ 2x\">",
        "<!-- @ --><p>x</p>",
    ];
    for page in pages {
        let out = render(&page.replace('@', "{{.x}}")).unwrap();
        // The same tags as with a value that means nothing.
        let harmless = render(&page.replace('@', "{{\"v\"}}")).unwrap();
        let tags = |page: &str| page.matches('<').count();
        assert_eq!(tags(&out), tags(&harmless), "{page}: {out}");
        assert!(!out.contains("<img src=x"), "{page}: {out}");
        assert!(!page.contains("`@`") || !out.contains("${alert"), "{page}: {out}");
        for link in
            ["href=\"javascript", "href='javascript", "href=javascript", "url(javascript", "srcset=\"javascript"]
        {
            assert!(!out.contains(link), "{page}: {out}");
        }
    }
}

#[test]
fn urls_in_styles_are_checked_one_by_one() {
    let out = render("<style>a { background: url(/a{{\"b\"}}), url({{.x}}) }</style>").unwrap();
    assert!(!out.contains("javascript"), "{out}");
}

#[test]
fn pages_that_cannot_be_escaped_are_refused() {
    let pages = [
        "<a href=\"{{if .x}}/a{{end}}{{.x}}\">",
        "{{if .x}}<script>{{end}}{{.x}}",
        "<script>`${ {{if .x}} { {{end}} }{{.x}}`</script>",
        "<a href={{.x}}\">",
        "<script>{{.x}}",
    ];
    for page in pages {
        let error = render(page).unwrap_err();
        assert!(error.contains("html/template:tpl"), "{page}: {error}");
    }
}
