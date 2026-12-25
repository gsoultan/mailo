//! Functions of one's own in Go-style templates.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use mailo_template::{Data, Error, Functions, GoTemplate, Scratch};

fn functions() -> Functions {
    let mut functions = Functions::new();
    functions
        .add("upper", |args| match args {
            [text] => match text.as_ref() {
                Data::Str(text) => Ok(Data::Str(text.to_uppercase())),
                _ => Err("upper needs text".to_owned()),
            },
            _ => Err(format!("upper takes one argument, not {}", args.len())),
        })
        .add("count", |args| Ok(Data::Int(args.len() as i64)))
        .add("list", |args| Ok(Data::Array(args.iter().map(|arg| arg.as_ref().clone()).collect())))
        .add("echo", |args| Ok(args.first().map(|arg| arg.as_ref().clone()).unwrap_or(Data::Null)))
        // Takes the place of the one that is built in.
        .add("len", |_| Ok(Data::Str("mine".to_owned())));
    functions
}

fn render(source: &str, html: bool) -> Result<String, Error> {
    let functions = functions();
    let template = if html {
        GoTemplate::parse_html_with(source, &functions)?
    } else {
        GoTemplate::parse_text_with(source, &functions)?
    };
    let data = Data::from_json(r#"{"name":"Ana","evil":"</script>\"'<b>","n":2.5,"items":[1,"x",null]}"#).unwrap();
    let mut out = Vec::new();
    template.execute(&data, &mut out, &mut Scratch::new())?;
    Ok(String::from_utf8(out).unwrap())
}

#[test]
fn they_get_values_and_return_them() {
    let cases = [
        ("{{upper .name}}", "ANA"),
        ("{{.name | upper}}", "ANA"),
        ("{{upper (print .name 1)}} {{upper .name | printf \"%s!\"}}", "ANA1 ANA!"),
        ("{{count}} {{count 1 .name nil}} {{count 1 2 3 4 5 6 7 8 9}}", "0 3 9"),
        ("{{range list 1 \"a\" .n}}<{{.}}>{{end}}", "<1><a><2.5>"),
        ("{{range $i, $x := echo .items}}{{$i}}={{$x}} {{end}}", "0=1 1=x 2=<no value> "),
        ("{{index (list 5 6) 1}} {{(echo $).name}} {{if echo nil}}yes{{else}}no{{end}}", "6 Ana no"),
        ("{{with $x := upper .name}}{{$x}}{{.}}{{end}} {{len .name}}", "ANAANA mine"),
        ("{{define \"t\"}}{{upper .}}{{end}}{{template \"t\" .name}}{{template \"t\" echo .name}}", "ANAANA"),
    ];
    for (source, expected) in cases {
        assert_eq!(render(source, false).unwrap(), expected, "{source}");
    }
}

#[test]
fn what_they_return_is_escaped() {
    let cases = [
        ("<p>{{echo .evil}}</p>", "<p>&lt;/script&gt;&#34;&#39;&lt;b&gt;</p>"),
        ("<script>x = {{echo .evil}}</script>", "<script>x = \"\\u003c/script\\u003e\\\"'\\u003cb\\u003e\"</script>"),
        ("<a href=\"{{echo \"javascript:x\"}}\">", "<a href=\"#ZgotmplZ\">"),
    ];
    for (source, expected) in cases {
        assert_eq!(render(source, true).unwrap(), expected, "{source}");
    }
}

#[test]
fn their_errors_fail_the_render() {
    let error = render("a{{upper .n}}", false).unwrap_err().to_string();
    assert!(error.contains("error calling upper: upper needs text"), "{error}");
    let error = render("{{nope .n}}", false).unwrap_err();
    assert!(matches!(&error, Error::Parse(message) if message.contains("function \"nope\" not defined")), "{error}");
    // Only templates that were given them have them.
    assert!(matches!(GoTemplate::parse_text("{{upper .n}}"), Err(Error::Parse(_))));
}
