//! html/template: the contextual escaping (escape.go, context.go,
//! transition.go) that rewrites a parsed template so that every action's
//! output passes through the escaper its place in the HTML calls for, and
//! those escapers (html.go, js.go, css.go, url.go, attr.go).
//!
//! The rewriting runs once, when the template is parsed (Go does it on the
//! first execute); what it adds to each action is ordinary pipeline
//! commands naming the `_html_template_*` functions below.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::rc::Rc;

use super::fmt::{self as gofmt, A, quote};
use super::parse::{Arg, Branch, Cmd, List, Node, Pipe};
use crate::Data;

// ---------------------------------------------------------------------------
// The context (context.go)

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum St {
    #[default]
    Text,
    Tag,
    AttrName,
    AfterName,
    BeforeValue,
    HtmlCmt,
    Rcdata,
    Attr,
    Url,
    Srcset,
    Js,
    JsDqStr,
    JsSqStr,
    JsTmplLit,
    JsRegexp,
    JsBlockCmt,
    JsLineCmt,
    JsHtmlOpenCmt,
    JsHtmlCloseCmt,
    Css,
    CssDqStr,
    CssSqStr,
    CssDqUrl,
    CssSqUrl,
    CssUrl,
    CssBlockCmt,
    CssLineCmt,
    Error,
    Dead,
}

const STATE_NAMES: [&str; 29] = [
    "stateText",
    "stateTag",
    "stateAttrName",
    "stateAfterName",
    "stateBeforeValue",
    "stateHTMLCmt",
    "stateRCDATA",
    "stateAttr",
    "stateURL",
    "stateSrcset",
    "stateJS",
    "stateJSDqStr",
    "stateJSSqStr",
    "stateJSTmplLit",
    "stateJSRegexp",
    "stateJSBlockCmt",
    "stateJSLineCmt",
    "stateJSHTMLOpenCmt",
    "stateJSHTMLCloseCmt",
    "stateCSS",
    "stateCSSDqStr",
    "stateCSSSqStr",
    "stateCSSDqURL",
    "stateCSSSqURL",
    "stateCSSURL",
    "stateCSSBlockCmt",
    "stateCSSLineCmt",
    "stateError",
    "stateDead",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum Delim {
    #[default]
    None,
    DoubleQuote,
    SingleQuote,
    SpaceOrTagEnd,
}

const DELIM_NAMES: [&str; 4] = ["delimNone", "delimDoubleQuote", "delimSingleQuote", "delimSpaceOrTagEnd"];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum UrlPart {
    #[default]
    None,
    PreQuery,
    QueryOrFrag,
    Unknown,
}

const URL_PART_NAMES: [&str; 4] = ["urlPartNone", "urlPartPreQuery", "urlPartQueryOrFrag", "urlPartUnknown"];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum JsCtx {
    #[default]
    Regexp,
    DivOp,
    Unknown,
}

const JS_CTX_NAMES: [&str; 3] = ["jsCtxRegexp", "jsCtxDivOp", "jsCtxUnknown"];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum Element {
    #[default]
    None,
    Script,
    Style,
    Textarea,
    Title,
}

const ELEMENT_NAMES: [&str; 5] = ["elementNone", "elementScript", "elementStyle", "elementTextarea", "elementTitle"];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum Attr {
    #[default]
    None,
    Script,
    ScriptType,
    Style,
    Url,
    Srcset,
}

const ATTR_NAMES: [&str; 6] = ["attrNone", "attrScript", "attrScriptType", "attrStyle", "attrURL", "attrSrcset"];

fn name_of<T: Copy + Into<usize>>(names: &[&'static str], v: T) -> &'static str {
    names.get(v.into()).copied().unwrap_or("")
}

macro_rules! as_usize {
    ($($t:ty),*) => {$(
        impl From<$t> for usize {
            fn from(v: $t) -> usize {
                v as usize
            }
        }
    )*};
}
as_usize!(St, Delim, UrlPart, JsCtx, Element, Attr);

/// html/template's `Error`: where, and what.
#[derive(Clone, Debug, Default)]
struct EscErr {
    /// The position of the node it is about, if any.
    node: Option<usize>,
    name: String,
    line: usize,
    desc: String,
}

impl EscErr {
    fn render(&self, src: &str) -> String {
        if let Some(pos) = self.node {
            let (line, col) = line_col(src, pos);
            return format!("html/template:tpl:{line}:{col}: {}", self.desc);
        }
        if self.line != 0 {
            return format!("html/template:{}:{}: {}", self.name, self.line, self.desc);
        }
        if !self.name.is_empty() {
            return format!("html/template:{}: {}", self.name, self.desc);
        }
        format!("html/template: {}", self.desc)
    }
}

fn line_col(src: &str, pos: usize) -> (usize, usize) {
    let text = src.get(..pos).unwrap_or(src);
    let line = 1 + text.bytes().filter(|&b| b == b'\n').count();
    let col = match text.rfind('\n') {
        Some(i) => pos - (i + 1),
        None => pos,
    };
    (line, col)
}

fn line_of(src: &str, pos: usize) -> usize {
    line_col(src, pos).0
}

/// The state of the HTML parser at a point in the template.
#[derive(Clone, Debug, Default)]
struct Ctx {
    state: St,
    delim: Delim,
    url_part: UrlPart,
    js_ctx: JsCtx,
    js_brace_depth: Vec<i32>,
    attr: Attr,
    element: Element,
    /// The `{{break}}` or `{{continue}}` this context was taken at.
    n: Option<usize>,
    err: Option<Box<EscErr>>,
}

impl Ctx {
    fn of(state: St) -> Ctx {
        Ctx { state, ..Ctx::default() }
    }

    fn error(e: EscErr) -> Ctx {
        Ctx { state: St::Error, err: Some(Box::new(e)), ..Ctx::default() }
    }

    fn eq(&self, d: &Ctx) -> bool {
        self.state == d.state
            && self.delim == d.delim
            && self.url_part == d.url_part
            && self.js_ctx == d.js_ctx
            && self.attr == d.attr
            && self.element == d.element
            && self.err.is_none() == d.err.is_none()
    }

    fn show(&self, src: &str) -> String {
        let err = match &self.err {
            Some(e) => e.render(src),
            None => "<nil>".into(),
        };
        format!(
            "{{{} {} {} {} {} {} {}}}",
            name_of(&STATE_NAMES, self.state),
            name_of(&DELIM_NAMES, self.delim),
            name_of(&URL_PART_NAMES, self.url_part),
            name_of(&JS_CTX_NAMES, self.js_ctx),
            name_of(&ATTR_NAMES, self.attr),
            name_of(&ELEMENT_NAMES, self.element),
            err
        )
    }

    fn mangle(&self, name: &str) -> String {
        if self.state == St::Text {
            return name.to_owned();
        }
        let mut s = format!("{name}$htmltemplate_{}", name_of(&STATE_NAMES, self.state));
        if self.delim != Delim::None {
            s.push('_');
            s.push_str(name_of(&DELIM_NAMES, self.delim));
        }
        if self.url_part != UrlPart::None {
            s.push('_');
            s.push_str(name_of(&URL_PART_NAMES, self.url_part));
        }
        if self.js_ctx != JsCtx::Regexp {
            s.push('_');
            s.push_str(name_of(&JS_CTX_NAMES, self.js_ctx));
        }
        if self.attr != Attr::None {
            s.push('_');
            s.push_str(name_of(&ATTR_NAMES, self.attr));
        }
        if self.element != Element::None {
            s.push('_');
            s.push_str(name_of(&ELEMENT_NAMES, self.element));
        }
        s
    }
}

fn err_ctx(node: Option<usize>, line: usize, desc: String) -> Ctx {
    Ctx::error(EscErr { node, name: String::new(), line, desc })
}

fn is_comment(s: St) -> bool {
    matches!(
        s,
        St::HtmlCmt
            | St::JsBlockCmt
            | St::JsLineCmt
            | St::JsHtmlOpenCmt
            | St::JsHtmlCloseCmt
            | St::CssBlockCmt
            | St::CssLineCmt
    )
}

fn is_in_script_literal(s: St) -> bool {
    matches!(s, St::JsDqStr | St::JsSqStr | St::JsTmplLit | St::JsRegexp)
}

// ---------------------------------------------------------------------------
// The escaper (escape.go)

const FILTER_FAILSAFE: &str = "ZgotmplZ";

/// The escaper functions, by the id `Fun::Esc` carries.
const ESCAPERS: [&str; 17] = [
    "_html_template_attrescaper",
    "_html_template_commentescaper",
    "_html_template_cssescaper",
    "_html_template_cssvaluefilter",
    "_html_template_htmlnamefilter",
    "_html_template_htmlescaper",
    "_html_template_jsregexpescaper",
    "_html_template_jsstrescaper",
    "_html_template_jstmpllitescaper",
    "_html_template_jsvalescaper",
    "_html_template_nospaceescaper",
    "_html_template_rcdataescaper",
    "_html_template_srcsetescaper",
    "_html_template_urlescaper",
    "_html_template_urlfilter",
    "_html_template_urlnormalizer",
    "_eval_args_",
];

const ATTR_ESCAPER: &str = "_html_template_attrescaper";
const COMMENT_ESCAPER: &str = "_html_template_commentescaper";
const CSS_ESCAPER: &str = "_html_template_cssescaper";
const CSS_VALUE_FILTER: &str = "_html_template_cssvaluefilter";
const HTML_NAME_FILTER: &str = "_html_template_htmlnamefilter";
const HTML_ESCAPER: &str = "_html_template_htmlescaper";
const JS_REGEXP_ESCAPER: &str = "_html_template_jsregexpescaper";
const JS_STR_ESCAPER: &str = "_html_template_jsstrescaper";
const JS_TMPL_LIT_ESCAPER: &str = "_html_template_jstmpllitescaper";
const JS_VAL_ESCAPER: &str = "_html_template_jsvalescaper";
const NOSPACE_ESCAPER: &str = "_html_template_nospaceescaper";
const RCDATA_ESCAPER: &str = "_html_template_rcdataescaper";
const SRCSET_ESCAPER: &str = "_html_template_srcsetescaper";
const URL_ESCAPER: &str = "_html_template_urlescaper";
const URL_FILTER: &str = "_html_template_urlfilter";
const URL_NORMALIZER: &str = "_html_template_urlnormalizer";

pub(crate) fn escaper_id(name: &str) -> Option<u8> {
    ESCAPERS.iter().position(|e| *e == name).map(|i| i as u8)
}

#[derive(Default)]
struct RangeCtx {
    breaks: Vec<Ctx>,
    continues: Vec<Ctx>,
}

type Key = (Rc<str>, usize);

struct Escaper<'t> {
    src: &'t str,
    /// The templates as parsed.
    ns: &'t HashMap<String, Rc<List>>,
    output: HashMap<String, Ctx>,
    derived: HashMap<String, Rc<List>>,
    called: HashSet<String>,
    action_edits: HashMap<Key, Vec<&'static str>>,
    template_edits: HashMap<Key, String>,
    text_edits: HashMap<Key, String>,
    /// The enclosing `{{range}}`s, innermost last.
    ranges: Vec<RangeCtx>,
    /// Lists being escaped at once, across template calls.
    nest: usize,
    /// Nodes escaped so far, shared with scratch escapers: range re-entry
    /// escapes a body twice, so nested ranges cost 2^depth.
    work: Rc<core::cell::Cell<u64>>,
}

/// Bounds on the escaper, which Go leaves to its growable stack.
const MAX_ESC_NEST: usize = 250;
const MAX_ESC_WORK: u64 = 1 << 20;

impl<'t> Escaper<'t> {
    fn new(src: &'t str, ns: &'t HashMap<String, Rc<List>>) -> Self {
        Escaper {
            src,
            ns,
            output: HashMap::new(),
            derived: HashMap::new(),
            called: HashSet::new(),
            action_edits: HashMap::new(),
            template_edits: HashMap::new(),
            text_edits: HashMap::new(),
            ranges: Vec::new(),
            nest: 0,
            work: Rc::default(),
        }
    }

    fn template(&self, name: &str) -> Option<Rc<List>> {
        self.ns.get(name).or_else(|| self.derived.get(name)).cloned()
    }

    fn escape(&mut self, mut c: Ctx, n: &Node, tree: &Rc<str>) -> Ctx {
        match n {
            Node::Action { pos, pipe } => self.escape_action(c, *pos, pipe, tree),
            Node::Break { pos } => {
                c.n = Some(*pos);
                if let Some(r) = self.ranges.last_mut() {
                    r.breaks.push(c);
                }
                Ctx::of(St::Dead)
            }
            Node::Continue { pos } => {
                c.n = Some(*pos);
                if let Some(r) = self.ranges.last_mut() {
                    r.continues.push(c);
                }
                Ctx::of(St::Dead)
            }
            Node::Comment | Node::End { .. } | Node::Else { .. } => c,
            Node::If(b) => self.escape_branch(c, b, "if", tree),
            Node::Range(b) => self.escape_branch(c, b, "range", tree),
            Node::With(b) => self.escape_branch(c, b, "with", tree),
            Node::Template { pos, name, .. } => self.escape_template(c, *pos, name, tree),
            Node::Text { pos, text } => self.escape_text(c, *pos, text, tree),
        }
    }

    fn escape_action(&mut self, c: Ctx, pos: usize, pipe: &Pipe, tree: &Rc<str>) -> Ctx {
        if !pipe.decl.is_empty() {
            return c;
        }
        let mut c = nudge(c);
        let last = pipe.cmds.len().saturating_sub(1);
        for (i, cmd) in pipe.cmds.iter().enumerate() {
            let Some(Arg::Ident { name, .. }) = cmd.args.first() else { continue };
            if is_predefined(name)
                && (i < last || c.state == St::Attr && c.delim == Delim::SpaceOrTagEnd && name == "html")
            {
                return err_ctx(
                    Some(pos),
                    line_of(self.src, pos),
                    format!("predefined escaper {} disallowed in template", quote(name)),
                );
            }
        }
        let mut s: Vec<&'static str> = Vec::with_capacity(3);
        match c.state {
            St::Error => return c,
            St::Url | St::CssDqStr | St::CssSqStr | St::CssDqUrl | St::CssSqUrl | St::CssUrl => match c.url_part {
                UrlPart::None | UrlPart::PreQuery => {
                    if c.url_part == UrlPart::None {
                        s.push(URL_FILTER);
                    }
                    match c.state {
                        St::CssDqStr | St::CssSqStr => s.push(CSS_ESCAPER),
                        _ => s.push(URL_NORMALIZER),
                    }
                }
                UrlPart::QueryOrFrag => s.push(URL_ESCAPER),
                UrlPart::Unknown => {
                    return err_ctx(
                        Some(pos),
                        line_of(self.src, pos),
                        format!("{{{{{pipe}}}}} appears in an ambiguous context within a URL"),
                    );
                }
            },
            St::Js => {
                s.push(JS_VAL_ESCAPER);
                c.js_ctx = JsCtx::DivOp;
            }
            St::JsDqStr | St::JsSqStr => s.push(JS_STR_ESCAPER),
            St::JsTmplLit => s.push(JS_TMPL_LIT_ESCAPER),
            St::JsRegexp => s.push(JS_REGEXP_ESCAPER),
            St::Css => s.push(CSS_VALUE_FILTER),
            St::Text => s.push(HTML_ESCAPER),
            St::Rcdata => s.push(RCDATA_ESCAPER),
            St::Attr => {}
            St::AttrName | St::Tag => {
                c.state = St::AttrName;
                s.push(HTML_NAME_FILTER);
            }
            St::Srcset => s.push(SRCSET_ESCAPER),
            st if is_comment(st) => s.push(COMMENT_ESCAPER),
            _ => return c,
        }
        match c.delim {
            Delim::None => {}
            Delim::SpaceOrTagEnd => s.push(NOSPACE_ESCAPER),
            _ => s.push(ATTR_ESCAPER),
        }
        self.action_edits.insert((tree.clone(), pos), s);
        c
    }

    fn escape_branch(&mut self, c: Ctx, b: &Branch, node_name: &str, tree: &Rc<str>) -> Ctx {
        let range = node_name == "range";
        if range {
            self.ranges.push(RangeCtx::default());
        }
        let mut c0 = self.escape_list(c.clone(), &b.list, tree);
        if range {
            let rc = self.ranges.pop().unwrap_or_default();
            if c0.state != St::Error {
                c0 = join_range(self.src, c0, &rc);
            }
            if c0.state == St::Error {
                return c0;
            }
            self.ranges.push(RangeCtx::default());
            let (c1, _) = self.escape_list_conditionally(c0.clone(), &b.list, tree, None);
            c0 = join(self.src, c0, c1, Some(b.pos), node_name);
            if c0.state == St::Error {
                self.ranges.pop();
                if let Some(e) = c0.err.as_mut() {
                    e.line = line_of(self.src, b.pos);
                    e.desc = format!("on range loop re-entry: {}", e.desc);
                }
                return c0;
            }
            let rc = self.ranges.pop().unwrap_or_default();
            c0 = join_range(self.src, c0, &rc);
            if c0.state == St::Error {
                return c0;
            }
        }
        let c1 = match &b.else_list {
            Some(l) => self.escape_list(c, l, tree),
            None => c,
        };
        join(self.src, c0, c1, Some(b.pos), node_name)
    }

    fn escape_list(&mut self, c: Ctx, list: &List, tree: &Rc<str>) -> Ctx {
        let work = self.work.get().saturating_add(list.nodes.len() as u64 + 1);
        self.work.set(work);
        if self.nest >= MAX_ESC_NEST || work > MAX_ESC_WORK {
            let pos = list.nodes.first().map(node_pos);
            return err_ctx(pos, pos.map_or(0, |p| line_of(self.src, p)), "template too complex to escape".into());
        }
        self.nest += 1;
        let c = self.escape_nodes(c, list, tree);
        self.nest -= 1;
        c
    }

    fn escape_nodes(&mut self, mut c: Ctx, list: &List, tree: &Rc<str>) -> Ctx {
        for n in &list.nodes {
            c = self.escape(c, n, tree);
            if c.state == St::Dead {
                break;
            }
        }
        c
    }

    /// Escape `list` in a scratch escaper, and keep what it did if
    /// `filter` (the template's name and its context going in) holds.
    fn escape_list_conditionally(
        &mut self,
        c: Ctx,
        list: &List,
        tree: &Rc<str>,
        filter: Option<(&str, &Ctx)>,
    ) -> (Ctx, bool) {
        let mut e1 = Escaper::new(self.src, self.ns);
        e1.nest = self.nest;
        e1.work = self.work.clone();
        e1.ranges = core::mem::take(&mut self.ranges);
        e1.output = self.output.clone();
        let c = e1.escape_list(c, list, tree);
        self.ranges = core::mem::take(&mut e1.ranges);
        let ok = match filter {
            None => false,
            Some((name, c0)) => {
                if c.state == St::Error {
                    false
                } else if !e1.called.contains(name) {
                    true
                } else {
                    c0.eq(&c)
                }
            }
        };
        if ok {
            self.output.extend(e1.output);
            self.derived.extend(e1.derived);
            self.called.extend(e1.called);
            self.action_edits.extend(e1.action_edits);
            self.template_edits.extend(e1.template_edits);
            self.text_edits.extend(e1.text_edits);
        }
        (c, ok)
    }

    fn escape_template(&mut self, c: Ctx, pos: usize, name: &str, tree: &Rc<str>) -> Ctx {
        let (c, dname) = self.escape_tree(c, Some(pos), name, line_of(self.src, pos));
        if dname != name {
            self.template_edits.insert((tree.clone(), pos), dname);
        }
        c
    }

    fn escape_tree(&mut self, c: Ctx, node: Option<usize>, name: &str, line: usize) -> (Ctx, String) {
        let dname = c.mangle(name);
        self.called.insert(dname.clone());
        if let Some(out) = self.output.get(&dname) {
            return (out.clone(), dname);
        }
        let Some(mut t) = self.template(name) else {
            return (err_ctx(node, line, format!("no such template {}", quote(name))), dname);
        };
        if dname != name {
            t = match self.template(&dname) {
                Some(dt) => dt,
                None => {
                    let dt = Rc::new((*t).clone());
                    self.derived.insert(dname.clone(), dt.clone());
                    dt
                }
            };
        }
        let tree: Rc<str> = Rc::from(dname.as_str());
        (self.compute_out_ctx(c, &tree, &t), dname)
    }

    fn compute_out_ctx(&mut self, c: Ctx, name: &Rc<str>, t: &List) -> Ctx {
        let (mut c1, mut ok) = self.escape_template_body(c, name, t);
        if !ok {
            let (c2, ok2) = self.escape_template_body(c1.clone(), name, t);
            if ok2 {
                c1 = c2;
                ok = true;
            }
        }
        if !ok && c1.state != St::Error {
            let pos = t.nodes.first().map(node_pos).unwrap_or(0);
            return err_ctx(Some(pos), 0, format!("cannot compute output context for template {name}"));
        }
        c1
    }

    fn escape_template_body(&mut self, c: Ctx, name: &Rc<str>, t: &List) -> (Ctx, bool) {
        self.output.insert(name.to_string(), c.clone());
        self.escape_list_conditionally(c.clone(), t, name, Some((name, &c)))
    }

    fn escape_text(&mut self, mut c: Ctx, pos: usize, text: &str, tree: &Rc<str>) -> Ctx {
        let s = text.as_bytes();
        let (mut written, mut i) = (0, 0);
        let mut b: Vec<u8> = Vec::new();
        while i != s.len() {
            let rest = s.get(i..).unwrap_or_default();
            let (c1, nread) = context_after_text(c.clone(), rest);
            let i1 = i + nread;
            if c.state == St::Text || c.state == St::Rcdata {
                let mut end = i1;
                if c1.state != c.state {
                    let mut j = end;
                    while j > i {
                        j -= 1;
                        if s.get(j) == Some(&b'<') {
                            end = j;
                            break;
                        }
                    }
                }
                for j in i..end {
                    if s.get(j) == Some(&b'<') && !has_prefix_fold(s.get(j..).unwrap_or_default(), b"<!DOCTYPE") {
                        b.extend_from_slice(s.get(written..j).unwrap_or_default());
                        b.extend_from_slice(b"&lt;");
                        written = j + 1;
                    }
                }
            } else if is_comment(c.state) && c.delim == Delim::None {
                match c.state {
                    St::JsBlockCmt => {
                        let seg = text.get(written..i1).unwrap_or_default();
                        if seg.contains(['\n', '\r', '\u{2028}', '\u{2029}']) {
                            b.push(b'\n');
                        } else {
                            b.push(b' ');
                        }
                    }
                    St::CssBlockCmt => b.push(b' '),
                    _ => {}
                }
                written = i1;
            }
            if c.state != c1.state && is_comment(c1.state) && c1.delim == Delim::None {
                let mut cs = i1.saturating_sub(2);
                if c1.state == St::HtmlCmt || c1.state == St::JsHtmlOpenCmt {
                    cs = cs.saturating_sub(2);
                } else if c1.state == St::JsHtmlCloseCmt {
                    cs = cs.saturating_sub(1);
                }
                b.extend_from_slice(s.get(written..cs).unwrap_or_default());
                written = i1;
            }
            if is_in_script_literal(c.state) {
                let seg = s.get(i..i1).unwrap_or_default();
                if contains_special_script_tag(seg) {
                    b.extend_from_slice(s.get(written..i).unwrap_or_default());
                    escape_special_script_tags(seg, &mut b);
                    written = i1;
                }
            }
            if i == i1 && c.state == c1.state {
                // Go panics here ("infinite loop"); stop instead.
                return err_ctx(None, 0, format!("infinite loop from {} to {}", c.show(self.src), c1.show(self.src)));
            }
            c = c1;
            i = i1;
        }
        if written != 0 && c.state != St::Error {
            if !is_comment(c.state) || c.delim != Delim::None {
                b.extend_from_slice(s.get(written..).unwrap_or_default());
            }
            self.text_edits.insert((tree.clone(), pos), String::from_utf8_lossy(&b).into_owned());
        }
        c
    }
}

fn node_pos(n: &Node) -> usize {
    match n {
        Node::Text { pos, .. }
        | Node::Action { pos, .. }
        | Node::Template { pos, .. }
        | Node::Break { pos }
        | Node::Continue { pos }
        | Node::End { pos }
        | Node::Else { pos } => *pos,
        Node::If(b) | Node::Range(b) | Node::With(b) => b.pos,
        Node::Comment => 0,
    }
}

fn has_prefix_fold(s: &[u8], p: &[u8]) -> bool {
    s.len() >= p.len() && s.iter().zip(p).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn is_predefined(name: &str) -> bool {
    name == "html" || name == "urlquery"
}

fn nudge(mut c: Ctx) -> Ctx {
    match c.state {
        St::Tag => c.state = St::AttrName,
        St::BeforeValue => {
            c.state = attr_start_state(c.attr);
            c.delim = Delim::SpaceOrTagEnd;
            c.attr = Attr::None;
        }
        St::AfterName => {
            c.state = St::AttrName;
            c.attr = Attr::None;
        }
        _ => {}
    }
    c
}

fn join(src: &str, a: Ctx, b: Ctx, node: Option<usize>, node_name: &str) -> Ctx {
    if a.state == St::Error {
        return a;
    }
    if b.state == St::Error {
        return b;
    }
    if a.state == St::Dead {
        return b;
    }
    if b.state == St::Dead {
        return a;
    }
    if a.eq(&b) {
        return a;
    }
    let mut c = a.clone();
    c.url_part = b.url_part;
    if c.eq(&b) {
        c.url_part = UrlPart::Unknown;
        return c;
    }
    let mut c = a.clone();
    c.js_ctx = b.js_ctx;
    if c.eq(&b) {
        c.js_ctx = JsCtx::Unknown;
        return c;
    }
    let (c, d) = (nudge(a.clone()), nudge(b.clone()));
    if !(c.eq(&a) && d.eq(&b)) {
        let e = join(src, c, d, node, node_name);
        if e.state != St::Error {
            return e;
        }
    }
    err_ctx(
        node,
        0,
        format!("{{{{{node_name}}}}} branches end in different contexts: {}, {}", a.show(src), b.show(src)),
    )
}

fn join_range(src: &str, mut c0: Ctx, rc: &RangeCtx) -> Ctx {
    for (list, what) in [(&rc.breaks, "break"), (&rc.continues, "continue")] {
        for c in list {
            c0 = join(src, c0, c.clone(), c.n, "range");
            if c0.state == St::Error {
                if let Some(e) = c0.err.as_mut() {
                    e.line = c.n.map(|p| line_of(src, p)).unwrap_or(0);
                    e.desc = format!("at range loop {what}: {}", e.desc);
                }
                return c0;
            }
        }
    }
    c0
}

fn contains_special_script_tag(s: &[u8]) -> bool {
    (0..s.len()).any(|i| special_script_tag_at(s, i).is_some())
}

/// `(?i)<(script|/script|!--)` at `i`: the length of the match.
fn special_script_tag_at(s: &[u8], i: usize) -> Option<usize> {
    let rest = s.get(i..)?;
    if rest.first() != Some(&b'<') {
        return None;
    }
    let after = rest.get(1..)?;
    for w in [&b"script"[..], b"/script", b"!--"] {
        if has_prefix_fold(after, w) {
            return Some(1 + w.len());
        }
    }
    None
}

fn escape_special_script_tags(s: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < s.len() {
        if let Some(n) = special_script_tag_at(s, i) {
            out.extend_from_slice(b"\\x3C");
            out.extend_from_slice(s.get(i + 1..i + n).unwrap_or_default());
            i += n;
        } else {
            out.extend(s.get(i).copied());
            i += 1;
        }
    }
}

fn delim_ends(d: Delim) -> &'static str {
    match d {
        Delim::DoubleQuote => "\"",
        Delim::SingleQuote => "'",
        Delim::SpaceOrTagEnd => " \t\n\x0c\r>",
        Delim::None => "",
    }
}

fn context_after_text(c: Ctx, s: &[u8]) -> (Ctx, usize) {
    if c.delim == Delim::None {
        let (c1, i) = t_special_tag_end(c.clone(), s);
        if i == 0 {
            return (c1, 0);
        }
        return transition(c, s.get(..i).unwrap_or_default());
    }
    let mut i = index_any(s, delim_ends(c.delim)).unwrap_or(s.len());
    if c.delim == Delim::SpaceOrTagEnd {
        let head = s.get(..i).unwrap_or_default();
        if let Some(j) = index_any(head, "\"'<=`") {
            return (
                err_ctx(None, 0, format!("{} in unquoted attr: {}", qb(s.get(j..j + 1).unwrap_or_default()), qb(head))),
                s.len(),
            );
        }
    }
    if i == s.len() {
        let u = html_unescape(s);
        let mut u: &[u8] = &u;
        let mut c = c;
        while !u.is_empty() {
            let st = c.state;
            let (c1, i1) = transition(c, u);
            if i1 == 0 && c1.state == st {
                c = c1;
                break;
            }
            c = c1;
            u = u.get(i1..).unwrap_or_default();
        }
        return (c, s.len());
    }
    let mut element = c.element;
    if c.state == St::Attr
        && c.element == Element::Script
        && c.attr == Attr::ScriptType
        && !is_js_type(&String::from_utf8_lossy(s.get(..i).unwrap_or_default()))
    {
        element = Element::None;
    }
    if c.delim != Delim::SpaceOrTagEnd {
        i += 1;
    }
    (Ctx { state: St::Tag, element, ..Ctx::default() }, i)
}

/// `%q` of bytes.
fn qb(b: &[u8]) -> String {
    quote(&String::from_utf8_lossy(b))
}

/// `%.Nq`: the first `n` runes, quoted.
fn qbn(b: &[u8], n: usize) -> String {
    let s = String::from_utf8_lossy(b);
    let end = s.char_indices().nth(n).map(|(i, _)| i).unwrap_or(s.len());
    quote(s.get(..end).unwrap_or(&s))
}

/// `bytes.IndexAny`: the first byte offset of any of `chars`.
fn index_any(s: &[u8], chars: &str) -> Option<usize> {
    if chars.is_ascii() {
        return s.iter().position(|b| chars.as_bytes().contains(b));
    }
    let text = String::from_utf8_lossy(s);
    if matches!(text, Cow::Owned(_)) {
        // Not UTF-8: look for the ASCII ones only.
        return s.iter().position(|&b| b < 0x80 && chars.as_bytes().contains(&b));
    }
    text.char_indices().find(|(_, ch)| chars.contains(*ch)).map(|(i, _)| i)
}

fn find(s: &[u8], pat: &[u8]) -> Option<usize> {
    if pat.is_empty() {
        return Some(0);
    }
    s.windows(pat.len()).position(|w| w == pat)
}

// ---------------------------------------------------------------------------
// Transitions (transition.go)

fn transition(c: Ctx, s: &[u8]) -> (Ctx, usize) {
    match c.state {
        St::Text => t_text(c, s),
        St::Tag => t_tag(c, s),
        St::AttrName => t_attr_name(c, s),
        St::AfterName => t_after_name(c, s),
        St::BeforeValue => t_before_value(c, s),
        St::HtmlCmt => t_html_cmt(c, s),
        St::Rcdata => t_special_tag_end(c, s),
        St::Attr => (c, s.len()),
        St::Url | St::Srcset => t_url(c, s),
        St::Js => t_js(c, s),
        St::JsDqStr | St::JsSqStr | St::JsRegexp => t_js_delimited(c, s),
        St::JsTmplLit => t_js_tmpl(c, s),
        St::JsBlockCmt | St::CssBlockCmt => t_block_cmt(c, s),
        St::JsLineCmt | St::JsHtmlOpenCmt | St::JsHtmlCloseCmt | St::CssLineCmt => t_line_cmt(c, s),
        St::Css => t_css(c, s),
        St::CssDqStr | St::CssSqStr | St::CssDqUrl | St::CssSqUrl | St::CssUrl => t_css_str(c, s),
        St::Error | St::Dead => (c, s.len()),
    }
}

fn t_text(c: Ctx, s: &[u8]) -> (Ctx, usize) {
    let mut k = 0;
    loop {
        let Some(off) = s.get(k..).and_then(|r| r.iter().position(|&b| b == b'<')) else {
            return (c, s.len());
        };
        let mut i = k + off;
        if i + 1 == s.len() {
            return (c, s.len());
        }
        if s.get(i..i + 4) == Some(b"<!--") {
            return (Ctx::of(St::HtmlCmt), i + 4);
        }
        i += 1;
        let mut end = false;
        if s.get(i) == Some(&b'/') {
            if i + 1 == s.len() {
                return (c, s.len());
            }
            end = true;
            i += 1;
        }
        let (j, mut e) = eat_tag_name(s, i);
        if j != i {
            if end {
                e = Element::None;
            }
            return (Ctx { state: St::Tag, element: e, ..Ctx::default() }, j);
        }
        k = j;
    }
}

fn element_content_type(e: Element) -> St {
    match e {
        Element::None => St::Text,
        Element::Script => St::Js,
        Element::Style => St::Css,
        Element::Textarea | Element::Title => St::Rcdata,
    }
}

fn t_tag(c: Ctx, s: &[u8]) -> (Ctx, usize) {
    let i = eat_white_space(s, 0);
    if i == s.len() {
        return (c, s.len());
    }
    if s.get(i) == Some(&b'>') {
        return (Ctx { state: element_content_type(c.element), element: c.element, ..Ctx::default() }, i + 1);
    }
    let j = match eat_attr_name(s, i) {
        Ok(j) => j,
        Err(e) => return (Ctx::error(e), s.len()),
    };
    if i == j {
        return (
            err_ctx(
                None,
                0,
                format!("expected space, attr name, or end of tag, but got {}", qb(s.get(i..).unwrap_or_default())),
            ),
            s.len(),
        );
    }
    let attr_name = String::from_utf8_lossy(s.get(i..j).unwrap_or_default()).to_lowercase();
    let attr = if c.element == Element::Script && attr_name == "type" {
        Attr::ScriptType
    } else {
        match attr_type(&attr_name) {
            Content::Url => Attr::Url,
            Content::Css => Attr::Style,
            Content::Js => Attr::Script,
            Content::Srcset => Attr::Srcset,
            _ => Attr::None,
        }
    };
    let state = if j == s.len() { St::AttrName } else { St::AfterName };
    (Ctx { state, element: c.element, attr, ..Ctx::default() }, j)
}

fn t_attr_name(mut c: Ctx, s: &[u8]) -> (Ctx, usize) {
    match eat_attr_name(s, 0) {
        Err(e) => (Ctx::error(e), s.len()),
        Ok(i) => {
            if i != s.len() {
                c.state = St::AfterName;
            }
            (c, i)
        }
    }
}

fn t_after_name(mut c: Ctx, s: &[u8]) -> (Ctx, usize) {
    let i = eat_white_space(s, 0);
    if i == s.len() {
        return (c, s.len());
    }
    if s.get(i) != Some(&b'=') {
        c.state = St::Tag;
        return (c, i);
    }
    c.state = St::BeforeValue;
    (c, i + 1)
}

fn attr_start_state(a: Attr) -> St {
    match a {
        Attr::None | Attr::ScriptType => St::Attr,
        Attr::Script => St::Js,
        Attr::Style => St::Css,
        Attr::Url => St::Url,
        Attr::Srcset => St::Srcset,
    }
}

fn t_before_value(mut c: Ctx, s: &[u8]) -> (Ctx, usize) {
    let mut i = eat_white_space(s, 0);
    if i == s.len() {
        return (c, s.len());
    }
    let mut delim = Delim::SpaceOrTagEnd;
    match s.get(i) {
        Some(b'\'') => {
            delim = Delim::SingleQuote;
            i += 1;
        }
        Some(b'"') => {
            delim = Delim::DoubleQuote;
            i += 1;
        }
        _ => {}
    }
    c.state = attr_start_state(c.attr);
    c.delim = delim;
    (c, i)
}

fn t_html_cmt(c: Ctx, s: &[u8]) -> (Ctx, usize) {
    match find(s, b"-->") {
        Some(i) => (Ctx::default(), i + 3),
        None => (c, s.len()),
    }
}

fn special_tag_end_marker(e: Element) -> &'static [u8] {
    match e {
        Element::Script => b"script",
        Element::Style => b"style",
        Element::Textarea => b"textarea",
        Element::Title => b"title",
        Element::None => b"",
    }
}

fn t_special_tag_end(c: Ctx, s: &[u8]) -> (Ctx, usize) {
    if c.element != Element::None {
        if c.element == Element::Script && (is_in_script_literal(c.state) || is_comment(c.state)) {
            return (c, s.len());
        }
        if let Some(i) = index_tag_end(s, special_tag_end_marker(c.element)) {
            return (Ctx::default(), i);
        }
    }
    (c, s.len())
}

fn index_tag_end(mut s: &[u8], tag: &[u8]) -> Option<usize> {
    let mut res = 0;
    while !s.is_empty() {
        let i = find(s, b"</")?;
        s = s.get(i + 2..).unwrap_or_default();
        if tag.len() <= s.len() && has_prefix_fold(s, tag) {
            s = s.get(tag.len()..).unwrap_or_default();
            if let Some(&b) = s.first() {
                if b"> \t\n\x0c/".contains(&b) {
                    return Some(res + i);
                }
            }
            res += tag.len();
        }
        res += i + 2;
    }
    None
}

fn t_url(mut c: Ctx, s: &[u8]) -> (Ctx, usize) {
    if s.iter().any(|&b| b == b'#' || b == b'?') {
        c.url_part = UrlPart::QueryOrFrag;
    } else if s.len() != eat_white_space(s, 0) && c.url_part == UrlPart::None {
        c.url_part = UrlPart::PreQuery;
    }
    (c, s.len())
}

fn t_js(mut c: Ctx, s: &[u8]) -> (Ctx, usize) {
    let Some(mut i) = index_any(s, "\"`'/{}<-#") else {
        c.js_ctx = next_js_ctx(s, c.js_ctx);
        return (c, s.len());
    };
    c.js_ctx = next_js_ctx(s.get(..i).unwrap_or_default(), c.js_ctx);
    match s.get(i).copied().unwrap_or(0) {
        b'"' => {
            c.state = St::JsDqStr;
            c.js_ctx = JsCtx::Regexp;
        }
        b'\'' => {
            c.state = St::JsSqStr;
            c.js_ctx = JsCtx::Regexp;
        }
        b'`' => {
            c.state = St::JsTmplLit;
            c.js_ctx = JsCtx::Regexp;
        }
        b'/' => match s.get(i + 1) {
            Some(b'/') => {
                c.state = St::JsLineCmt;
                i += 1;
            }
            Some(b'*') => {
                c.state = St::JsBlockCmt;
                i += 1;
            }
            _ => match c.js_ctx {
                JsCtx::Regexp => c.state = St::JsRegexp,
                JsCtx::DivOp => c.js_ctx = JsCtx::Regexp,
                JsCtx::Unknown => {
                    return (
                        err_ctx(
                            None,
                            0,
                            format!(
                                "'/' could start a division or regexp: {}",
                                qbn(s.get(i..).unwrap_or_default(), 32)
                            ),
                        ),
                        s.len(),
                    );
                }
            },
        },
        b'<' => {
            if i + 3 < s.len() && s.get(i..i + 4) == Some(b"<!--") {
                c.state = St::JsHtmlOpenCmt;
                i += 3;
            }
        }
        b'-' => {
            if i + 2 < s.len() && s.get(i..i + 3) == Some(b"-->") {
                c.state = St::JsHtmlCloseCmt;
                i += 2;
            }
        }
        b'#' => {
            if s.get(i + 1) == Some(&b'!') {
                c.state = St::JsLineCmt;
                i += 1;
            }
        }
        b'{' => {
            let Some(d) = c.js_brace_depth.last_mut() else {
                return (c, i + 1);
            };
            *d += 1;
        }
        b'}' => {
            let Some(d) = c.js_brace_depth.last_mut() else {
                return (c, i + 1);
            };
            *d -= 1;
            if *d >= 0 {
                return (c, i + 1);
            }
            c.js_brace_depth.pop();
            c.state = St::JsTmplLit;
        }
        _ => {}
    }
    (c, i + 1)
}

fn t_js_tmpl(mut c: Ctx, s: &[u8]) -> (Ctx, usize) {
    let mut k = 0;
    while let Some(off) = s.get(k..).and_then(|r| r.iter().position(|&b| b == b'`' || b == b'\\' || b == b'$')) {
        let mut i = k + off;
        match s.get(i).copied().unwrap_or(0) {
            b'\\' => {
                i += 1;
                if i == s.len() {
                    return (err_ctx(None, 0, format!("unfinished escape sequence in JS string: {}", qb(s))), s.len());
                }
            }
            b'$' => {
                if s.len() >= i + 2 && s.get(i + 1) == Some(&b'{') {
                    c.js_brace_depth.push(0);
                    c.state = St::Js;
                    return (c, i + 2);
                }
            }
            _ => {
                c.state = St::Js;
                return (c, i + 1);
            }
        }
        k = i + 1;
    }
    (c, s.len())
}

fn t_js_delimited(mut c: Ctx, s: &[u8]) -> (Ctx, usize) {
    let specials: &[u8] = match c.state {
        St::JsSqStr => b"\\'",
        St::JsRegexp => b"\\/[]",
        _ => b"\\\"",
    };
    let (mut k, mut in_charset) = (0, false);
    while let Some(off) = s.get(k..).and_then(|r| r.iter().position(|b| specials.contains(b))) {
        let mut i = k + off;
        match s.get(i).copied().unwrap_or(0) {
            b'\\' => {
                i += 1;
                if i == s.len() {
                    return (err_ctx(None, 0, format!("unfinished escape sequence in JS string: {}", qb(s))), s.len());
                }
            }
            b'[' => in_charset = true,
            b']' => in_charset = false,
            b'/' => {
                if i > 0 && i + 7 <= s.len() && has_prefix_fold(s.get(i - 1..).unwrap_or_default(), b"</script") {
                    i += 1;
                } else if !in_charset {
                    c.state = St::Js;
                    c.js_ctx = JsCtx::DivOp;
                    return (c, i + 1);
                }
            }
            _ => {
                if !in_charset {
                    c.state = St::Js;
                    c.js_ctx = JsCtx::DivOp;
                    return (c, i + 1);
                }
            }
        }
        k = i + 1;
    }
    if in_charset {
        return (err_ctx(None, 0, format!("unfinished JS regexp charset: {}", qb(s))), s.len());
    }
    (c, s.len())
}

fn t_block_cmt(mut c: Ctx, s: &[u8]) -> (Ctx, usize) {
    let Some(i) = find(s, b"*/") else {
        return (c, s.len());
    };
    c.state = if c.state == St::JsBlockCmt { St::Js } else { St::Css };
    (c, i + 2)
}

fn t_line_cmt(mut c: Ctx, s: &[u8]) -> (Ctx, usize) {
    let (terms, end) = if c.state == St::CssLineCmt { ("\n\x0c\r", St::Css) } else { ("\n\r\u{2028}\u{2029}", St::Js) };
    let Some(i) = index_any(s, terms) else {
        return (c, s.len());
    };
    c.state = end;
    (c, i)
}

const CSS_SPACE: &[u8] = b"\t\n\x0c\r ";

fn t_css(mut c: Ctx, s: &[u8]) -> (Ctx, usize) {
    let mut k = 0;
    loop {
        let Some(off) = s.get(k..).and_then(|r| r.iter().position(|b| b"(\"'/".contains(b))) else {
            return (c, s.len());
        };
        let i = k + off;
        match s.get(i).copied().unwrap_or(0) {
            b'(' => {
                let mut p = s.get(..i).unwrap_or_default();
                while let Some((last, rest)) = p.split_last() {
                    if !CSS_SPACE.contains(last) {
                        break;
                    }
                    p = rest;
                }
                if ends_with_css_keyword(p, "url") {
                    let mut j = i + 1;
                    while s.get(j).is_some_and(|b| CSS_SPACE.contains(b)) {
                        j += 1;
                    }
                    match s.get(j) {
                        Some(b'"') => {
                            c.state = St::CssDqUrl;
                            j += 1;
                        }
                        Some(b'\'') => {
                            c.state = St::CssSqUrl;
                            j += 1;
                        }
                        _ => c.state = St::CssUrl,
                    }
                    return (c, j);
                }
            }
            b'/' => match s.get(i + 1) {
                Some(b'/') => {
                    c.state = St::CssLineCmt;
                    return (c, i + 2);
                }
                Some(b'*') => {
                    c.state = St::CssBlockCmt;
                    return (c, i + 2);
                }
                _ => {}
            },
            b'"' => {
                c.state = St::CssDqStr;
                return (c, i + 1);
            }
            _ => {
                c.state = St::CssSqStr;
                return (c, i + 1);
            }
        }
        k = i + 1;
    }
}

fn t_css_str(mut c: Ctx, s: &[u8]) -> (Ctx, usize) {
    let end_and_esc: &[u8] = match c.state {
        St::CssDqStr | St::CssDqUrl => b"\\\"",
        St::CssSqStr | St::CssSqUrl => b"\\'",
        _ => b"\\\t\n\x0c\r )",
    };
    let mut k = 0;
    loop {
        let Some(off) = s.get(k..).and_then(|r| r.iter().position(|b| end_and_esc.contains(b))) else {
            let d = decode_css(s.get(k..).unwrap_or_default());
            let (c, nread) = t_url(c, &d);
            return (c, k + nread);
        };
        let mut i = k + off;
        if s.get(i) == Some(&b'\\') {
            i += 1;
            if i == s.len() {
                return (err_ctx(None, 0, format!("unfinished escape sequence in CSS string: {}", qb(s))), s.len());
            }
        } else {
            c.state = St::Css;
            return (c, i + 1);
        }
        let d = decode_css(s.get(..i + 1).unwrap_or_default());
        c = t_url(c, &d).0;
        k = i + 1;
    }
}

fn eat_attr_name(s: &[u8], i: usize) -> Result<usize, EscErr> {
    for j in i..s.len() {
        match s.get(j).copied().unwrap_or(0) {
            b' ' | b'\t' | b'\n' | b'\x0c' | b'\r' | b'=' | b'>' => return Ok(j),
            b'\'' | b'"' | b'<' => {
                return Err(EscErr {
                    desc: format!("{} in attribute name: {}", qb(s.get(j..j + 1).unwrap_or_default()), qbn(s, 32)),
                    ..EscErr::default()
                });
            }
            _ => {}
        }
    }
    Ok(s.len())
}

fn eat_tag_name(s: &[u8], i: usize) -> (usize, Element) {
    if !s.get(i).is_some_and(|b| b.is_ascii_alphabetic()) {
        return (i, Element::None);
    }
    let mut j = i + 1;
    while let Some(&x) = s.get(j) {
        if x.is_ascii_alphanumeric() {
            j += 1;
            continue;
        }
        if (x == b':' || x == b'-') && s.get(j + 1).is_some_and(|b| b.is_ascii_alphanumeric()) {
            j += 2;
            continue;
        }
        break;
    }
    let name = s.get(i..j).unwrap_or_default();
    let e = if name.eq_ignore_ascii_case(b"script") {
        Element::Script
    } else if name.eq_ignore_ascii_case(b"style") {
        Element::Style
    } else if name.eq_ignore_ascii_case(b"textarea") {
        Element::Textarea
    } else if name.eq_ignore_ascii_case(b"title") {
        Element::Title
    } else {
        Element::None
    };
    (j, e)
}

fn eat_white_space(s: &[u8], i: usize) -> usize {
    let mut j = i;
    while s.get(j).is_some_and(|b| CSS_SPACE.contains(b)) {
        j += 1;
    }
    if j >= s.len() { s.len() } else { j }
}

// ---------------------------------------------------------------------------
// Attribute types (attr.go, content.go)

#[derive(Clone, Copy, PartialEq, Eq)]
enum Content {
    Plain,
    Css,
    Html,
    Js,
    Url,
    Srcset,
    Unsafe,
}

const ATTR_TYPES: &[(&str, Content)] = {
    use Content::*;
    &[
        ("accept", Plain),
        ("accept-charset", Unsafe),
        ("action", Url),
        ("alt", Plain),
        ("archive", Url),
        ("async", Unsafe),
        ("autocomplete", Plain),
        ("autofocus", Plain),
        ("autoplay", Plain),
        ("background", Url),
        ("border", Plain),
        ("challenge", Unsafe),
        ("charset", Unsafe),
        ("checked", Plain),
        ("cite", Url),
        ("class", Plain),
        ("classid", Url),
        ("codebase", Url),
        ("cols", Plain),
        ("colspan", Plain),
        ("content", Unsafe),
        ("contenteditable", Plain),
        ("contextmenu", Plain),
        ("controls", Plain),
        ("coords", Plain),
        ("crossorigin", Unsafe),
        ("data", Url),
        ("datetime", Plain),
        ("default", Plain),
        ("defer", Unsafe),
        ("dir", Plain),
        ("dirname", Plain),
        ("disabled", Plain),
        ("draggable", Plain),
        ("dropzone", Plain),
        ("enctype", Unsafe),
        ("for", Plain),
        ("form", Unsafe),
        ("formaction", Url),
        ("formenctype", Unsafe),
        ("formmethod", Unsafe),
        ("formnovalidate", Unsafe),
        ("formtarget", Plain),
        ("headers", Plain),
        ("height", Plain),
        ("hidden", Plain),
        ("high", Plain),
        ("href", Url),
        ("hreflang", Plain),
        ("http-equiv", Unsafe),
        ("icon", Url),
        ("id", Plain),
        ("ismap", Plain),
        ("keytype", Unsafe),
        ("kind", Plain),
        ("label", Plain),
        ("lang", Plain),
        ("language", Unsafe),
        ("list", Plain),
        ("longdesc", Url),
        ("loop", Plain),
        ("low", Plain),
        ("manifest", Url),
        ("max", Plain),
        ("maxlength", Plain),
        ("media", Plain),
        ("mediagroup", Plain),
        ("method", Unsafe),
        ("min", Plain),
        ("multiple", Plain),
        ("name", Plain),
        ("novalidate", Unsafe),
        ("open", Plain),
        ("optimum", Plain),
        ("pattern", Unsafe),
        ("placeholder", Plain),
        ("poster", Url),
        ("preload", Plain),
        ("profile", Url),
        ("pubdate", Plain),
        ("radiogroup", Plain),
        ("readonly", Plain),
        ("rel", Unsafe),
        ("required", Plain),
        ("reversed", Plain),
        ("rows", Plain),
        ("rowspan", Plain),
        ("sandbox", Unsafe),
        ("scope", Plain),
        ("scoped", Plain),
        ("seamless", Plain),
        ("selected", Plain),
        ("shape", Plain),
        ("size", Plain),
        ("sizes", Plain),
        ("span", Plain),
        ("spellcheck", Plain),
        ("src", Url),
        ("srcdoc", Html),
        ("srclang", Plain),
        ("srcset", Srcset),
        ("start", Plain),
        ("step", Plain),
        ("style", Css),
        ("tabindex", Plain),
        ("target", Plain),
        ("title", Plain),
        ("type", Unsafe),
        ("usemap", Url),
        ("value", Unsafe),
        ("width", Plain),
        ("wrap", Plain),
        ("xmlns", Url),
    ]
};

fn attr_type(name: &str) -> Content {
    let name = if let Some(rest) = name.strip_prefix("data-") {
        rest
    } else if let Some((prefix, short)) = name.split_once(':') {
        if prefix == "xmlns" {
            return Content::Url;
        }
        short
    } else {
        name
    };
    if let Ok(i) = ATTR_TYPES.binary_search_by(|(k, _)| (*k).cmp(name)) {
        return ATTR_TYPES.get(i).map(|(_, t)| *t).unwrap_or(Content::Plain);
    }
    if name.starts_with("on") {
        return Content::Js;
    }
    if name.contains("src") || name.contains("uri") || name.contains("url") {
        return Content::Url;
    }
    Content::Plain
}

// ---------------------------------------------------------------------------
// JS (js.go)

const JS_WHITESPACE: &str = "\x0c\n\r\t\x0b\u{0020}\u{00a0}\u{1680}\u{2000}\u{2001}\u{2002}\u{2003}\u{2004}\u{2005}\u{2006}\u{2007}\u{2008}\u{2009}\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}";

fn next_js_ctx(s: &[u8], preceding: JsCtx) -> JsCtx {
    let text = String::from_utf8_lossy(s);
    let t = text.trim_end_matches(|ch| JS_WHITESPACE.contains(ch));
    let s = t.as_bytes();
    let Some(&c) = s.last() else {
        return preceding;
    };
    let n = s.len();
    match c {
        b'+' | b'-' => {
            let mut start = n - 1;
            while start > 0 && s.get(start - 1) == Some(&c) {
                start -= 1;
            }
            if (n - start) & 1 == 1 { JsCtx::Regexp } else { JsCtx::DivOp }
        }
        b'.' => {
            if n != 1 && s.get(n - 2).is_some_and(u8::is_ascii_digit) {
                JsCtx::DivOp
            } else {
                JsCtx::Regexp
            }
        }
        b',' | b'<' | b'>' | b'=' | b'*' | b'%' | b'&' | b'|' | b'^' | b'?' | b'!' | b'~' | b'(' | b'[' | b':'
        | b';' | b'{' | b'}' => JsCtx::Regexp,
        _ => {
            let mut j = n;
            while j > 0 && s.get(j - 1).is_some_and(|&b| is_js_ident_part(char::from(b))) {
                j -= 1;
            }
            let word = s.get(j..).unwrap_or_default();
            const KEYWORDS: [&[u8]; 14] = [
                b"break",
                b"case",
                b"continue",
                b"delete",
                b"do",
                b"else",
                b"finally",
                b"in",
                b"instanceof",
                b"return",
                b"throw",
                b"try",
                b"typeof",
                b"void",
            ];
            if KEYWORDS.contains(&word) { JsCtx::Regexp } else { JsCtx::DivOp }
        }
    }
}

fn is_js_ident_part(r: char) -> bool {
    r == '$' || r == '_' || r.is_ascii_alphanumeric()
}

fn is_js_type(mime: &str) -> bool {
    let m = mime.split_once(';').map(|(a, _)| a).unwrap_or(mime).to_lowercase();
    matches!(
        m.trim(),
        "application/ecmascript"
            | "application/javascript"
            | "application/json"
            | "application/ld+json"
            | "application/x-ecmascript"
            | "application/x-javascript"
            | "module"
            | "text/ecmascript"
            | "text/javascript"
            | "text/javascript1.0"
            | "text/javascript1.1"
            | "text/javascript1.2"
            | "text/javascript1.3"
            | "text/javascript1.4"
            | "text/javascript1.5"
            | "text/jscript"
            | "text/livescript"
            | "text/x-ecmascript"
            | "text/x-javascript"
    )
}

// ---------------------------------------------------------------------------
// CSS (css.go)

fn ends_with_css_keyword(b: &[u8], kw: &str) -> bool {
    let Some(i) = b.len().checked_sub(kw.len()) else {
        return false;
    };
    if i != 0 {
        let head = String::from_utf8_lossy(b.get(..i).unwrap_or_default());
        if head.chars().next_back().is_some_and(is_css_nmchar) {
            return false;
        }
    }
    b.get(i..).is_some_and(|t| t.eq_ignore_ascii_case(kw.as_bytes()))
}

fn is_css_nmchar(r: char) -> bool {
    let r = r as u32;
    (u32::from(b'a')..=u32::from(b'z')).contains(&r)
        || (u32::from(b'A')..=u32::from(b'Z')).contains(&r)
        || (u32::from(b'0')..=u32::from(b'9')).contains(&r)
        || r == u32::from(b'-')
        || r == u32::from(b'_')
        || (0x80..=0xd7ff).contains(&r)
        || (0xe000..=0xfffd).contains(&r)
        || (0x10000..=0x10ffff).contains(&r)
}

fn hex_val(c: u8) -> Option<u32> {
    char::from(c).to_digit(16)
}

fn decode_css(s: &[u8]) -> Cow<'_, [u8]> {
    if !s.contains(&b'\\') {
        return Cow::Borrowed(s);
    }
    let mut b = Vec::with_capacity(s.len());
    let mut s = s;
    while !s.is_empty() {
        let i = s.iter().position(|&c| c == b'\\').unwrap_or(s.len());
        b.extend_from_slice(s.get(..i).unwrap_or_default());
        s = s.get(i..).unwrap_or_default();
        if s.len() < 2 {
            break;
        }
        if s.get(1).copied().and_then(hex_val).is_some() {
            let mut j = 2;
            while j < s.len() && j < 7 && s.get(j).copied().and_then(hex_val).is_some() {
                j += 1;
            }
            let mut r = s.get(1..j).unwrap_or_default().iter().fold(0u32, |n, &c| (n << 4) | hex_val(c).unwrap_or(0));
            if r > 0x10ffff {
                r /= 16;
                j -= 1;
            }
            let ch = char::from_u32(r).unwrap_or('\u{fffd}');
            let mut buf = [0u8; 4];
            b.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            s = skip_css_space(s.get(j..).unwrap_or_default());
        } else {
            let n = utf8_len(s.get(1..).unwrap_or_default());
            b.extend_from_slice(s.get(1..1 + n).unwrap_or_default());
            s = s.get(1 + n..).unwrap_or_default();
        }
    }
    Cow::Owned(b)
}

/// The length of the first UTF-8 sequence (1 for a bad one).
fn utf8_len(s: &[u8]) -> usize {
    let n = match s.first() {
        None => return 0,
        Some(&b) if b < 0x80 => 1,
        Some(&b) if b >= 0xf0 => 4,
        Some(&b) if b >= 0xe0 => 3,
        Some(&b) if b >= 0xc0 => 2,
        Some(_) => 1,
    };
    match s.get(..n).map(core::str::from_utf8) {
        Some(Ok(_)) => n,
        _ => 1,
    }
}

fn skip_css_space(c: &[u8]) -> &[u8] {
    match c.first() {
        Some(b'\t' | b'\n' | b'\x0c' | b' ') => c.get(1..).unwrap_or_default(),
        Some(b'\r') => {
            if c.get(1) == Some(&b'\n') {
                c.get(2..).unwrap_or_default()
            } else {
                c.get(1..).unwrap_or_default()
            }
        }
        _ => c,
    }
}

// ---------------------------------------------------------------------------
// html.UnescapeString, as far as the transitions need it

/// Named character references whose text matters to the transitions (ASCII
/// and JavaScript white space), and every one that may lack its `;`.
const ENTITIES: &[(&str, char)] = &include!("entities.in");

fn html_unescape(s: &[u8]) -> Cow<'_, [u8]> {
    if !s.contains(&b'&') {
        return Cow::Borrowed(s);
    }
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s.get(i) == Some(&b'&') {
            i += unescape_entity(s.get(i..).unwrap_or_default(), &mut out);
        } else {
            out.extend(s.get(i).copied());
            i += 1;
        }
    }
    Cow::Owned(out)
}

fn push_char(out: &mut Vec<u8>, ch: char) {
    let mut buf = [0u8; 4];
    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
}

const WIN1252: [u32; 32] = [
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D,
    0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A,
    0x0153, 0x009D, 0x017E, 0x0178,
];

/// One character reference at the start of `s` (which starts with `&`):
/// what it stands for goes to `out`; returns how much of `s` it used.
fn unescape_entity(s: &[u8], out: &mut Vec<u8>) -> usize {
    if s.len() <= 1 {
        out.push(b'&');
        return 1;
    }
    let mut i = 1;
    if s.get(1) == Some(&b'#') {
        if s.len() <= 3 {
            out.push(b'&');
            return 1;
        }
        i += 1;
        let hex = matches!(s.get(i), Some(b'x' | b'X'));
        if hex {
            i += 1;
        }
        let mut x: u32 = 0;
        while let Some(&c) = s.get(i) {
            i += 1;
            let d = if hex { hex_val(c) } else { char::from(c).to_digit(10) };
            if let Some(d) = d {
                x = x.saturating_mul(if hex { 16 } else { 10 }).saturating_add(d);
                continue;
            }
            if c != b';' {
                i -= 1;
            }
            break;
        }
        if i <= 3 {
            out.push(b'&');
            return 1;
        }
        let r = if (0x80..=0x9f).contains(&x) {
            WIN1252.get((x - 0x80) as usize).copied().unwrap_or(0xfffd)
        } else if x == 0 || (0xd800..=0xdfff).contains(&x) || x > 0x10ffff {
            0xfffd
        } else {
            x
        };
        push_char(out, char::from_u32(r).unwrap_or('\u{fffd}'));
        return i;
    }
    while let Some(&c) = s.get(i) {
        i += 1;
        if c.is_ascii_alphanumeric() {
            continue;
        }
        if c != b';' {
            i -= 1;
        }
        break;
    }
    let name = core::str::from_utf8(s.get(1..i).unwrap_or_default()).unwrap_or("");
    if !name.is_empty() {
        if let Ok(k) = ENTITIES.binary_search_by(|(n, _)| (*n).cmp(name)) {
            push_char(out, ENTITIES.get(k).map(|(_, c)| *c).unwrap_or('\u{fffd}'));
            return i;
        }
        let max = (name.len() - 1).min(6);
        for j in (2..=max).rev() {
            if let Some(p) = name.get(..j) {
                if let Ok(k) = ENTITIES.binary_search_by(|(n, _)| (*n).cmp(p)) {
                    push_char(out, ENTITIES.get(k).map(|(_, c)| *c).unwrap_or('\u{fffd}'));
                    return j + 1;
                }
            }
        }
        if name.ends_with(';') && name.len() > 1 {
            // Some other named reference: it stands for a character the
            // transitions treat like any letter.
            push_char(out, '\u{fffd}');
            return i;
        }
    }
    out.extend_from_slice(s.get(..i).unwrap_or_default());
    i
}

// ---------------------------------------------------------------------------
// Rewriting the tree: `commit` and `ensurePipelineContains`

/// The escapers that `html` and `urlquery` stand in for.
fn normalize_esc_fn(e: &str) -> &str {
    match e {
        ATTR_ESCAPER | HTML_ESCAPER | RCDATA_ESCAPER => "html",
        URL_ESCAPER | URL_NORMALIZER => "urlquery",
        _ => e,
    }
}

fn redundant(last: &str, next: &str) -> bool {
    match last {
        COMMENT_ESCAPER => next == ATTR_ESCAPER || next == HTML_ESCAPER,
        CSS_ESCAPER | JS_REGEXP_ESCAPER | JS_STR_ESCAPER | JS_TMPL_LIT_ESCAPER => next == ATTR_ESCAPER,
        URL_ESCAPER => next == URL_NORMALIZER,
        _ => false,
    }
}

fn first_ident(c: &Cmd) -> Option<&str> {
    match c.args.first() {
        Some(Arg::Ident { name, .. }) => Some(name),
        _ => None,
    }
}

fn append_cmd(cmds: &mut Vec<Cmd>, cmd: Cmd) {
    if let (Some(last), Some(next)) = (cmds.last().and_then(first_ident), first_ident(&cmd)) {
        if redundant(last, next) {
            return;
        }
    }
    cmds.push(cmd);
}

fn ident_cmd(name: &str, pos: usize) -> Cmd {
    Cmd { pos: 0, args: vec![Arg::Ident { pos, name: name.to_owned() }] }
}

fn ensure_pipeline_contains(p: &mut Pipe, s: &[&'static str]) {
    if s.is_empty() {
        return;
    }
    let mut s: Vec<String> = s.iter().map(|x| (*x).to_owned()).collect();
    let mut len = p.cmds.len();
    let ppos = p.pos;
    let n_cmds = p.cmds.len();
    if let Some(last) = p.cmds.last_mut() {
        if let Some(Arg::Ident { name, pos }) = last.args.first().cloned().as_ref() {
            if is_predefined(name) {
                if n_cmds == 1 && last.args.len() > 1 {
                    if let Some(a) = last.args.first_mut() {
                        *a = Arg::Ident { pos: *pos, name: "_eval_args_".into() };
                    }
                    append_cmd(&mut p.cmds, ident_cmd(name, ppos));
                    len += 1;
                }
                let mut dup = false;
                for x in s.iter_mut() {
                    if normalize_esc_fn(name) == normalize_esc_fn(x) {
                        *x = name.clone();
                        dup = true;
                    }
                }
                if dup {
                    len -= 1;
                }
            }
        }
    }
    p.cmds.truncate(len);
    let inserted: HashSet<String> =
        p.cmds.iter().filter_map(first_ident).map(|n| normalize_esc_fn(n).to_owned()).collect();
    for name in &s {
        if !inserted.contains(normalize_esc_fn(name)) {
            append_cmd(&mut p.cmds, ident_cmd(name, ppos));
        }
    }
}

struct Edits {
    action: HashMap<Key, Vec<&'static str>>,
    template: HashMap<Key, String>,
    text: HashMap<Key, String>,
}

fn apply(list: &mut List, tree: &Rc<str>, ed: &Edits) {
    for n in &mut list.nodes {
        match n {
            Node::Action { pos, pipe } => {
                if let Some(s) = ed.action.get(&(tree.clone(), *pos)) {
                    ensure_pipeline_contains(pipe, s);
                }
            }
            Node::Text { pos, text } => {
                if let Some(t) = ed.text.get(&(tree.clone(), *pos)) {
                    text.clone_from(t);
                }
            }
            Node::Template { pos, name, .. } => {
                if let Some(t) = ed.template.get(&(tree.clone(), *pos)) {
                    name.clone_from(t);
                }
            }
            Node::If(b) | Node::Range(b) | Node::With(b) => {
                apply(&mut b.list, tree, ed);
                if let Some(e) = b.else_list.as_mut() {
                    apply(e, tree, ed);
                }
            }
            _ => {}
        }
    }
}

/// `escapeTemplate(tmpl, tmpl.Root, "tpl")`: rewrite `trees` (the top one
/// first) so every action is escaped for its context, or say why it can't
/// be (Go's message, which Go's Execute returns).
pub(crate) fn escape_template(src: &str, trees: &mut Vec<(String, List)>) -> Result<(), String> {
    let Some(top) = trees.first().map(|(n, _)| n.clone()) else {
        return Err("template: \"tpl\" is an incomplete or empty template".into());
    };
    let ns: HashMap<String, Rc<List>> = trees.iter().map(|(n, l)| (n.clone(), Rc::new(l.clone()))).collect();
    let mut e = Escaper::new(src, &ns);
    let (c, _) = e.escape_tree(Ctx::default(), None, &top, 0);
    if let Some(mut err) = c.err {
        err.name = top;
        return Err(err.render(src));
    }
    if c.state != St::Text {
        let err =
            EscErr { node: None, name: top, line: 0, desc: format!("ends in a non-text context: {}", c.show(src)) };
        return Err(err.render(src));
    }
    let ed = Edits { action: e.action_edits, template: e.template_edits, text: e.text_edits };
    let derived = e.derived;
    for (name, list) in trees.iter_mut() {
        apply(list, &Rc::from(name.as_str()), &ed);
    }
    let mut extra: Vec<(String, List)> =
        derived.into_iter().map(|(n, l)| (n, Rc::try_unwrap(l).unwrap_or_else(|l| (*l).clone()))).collect();
    extra.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, mut list) in extra {
        apply(&mut list, &Rc::from(name.as_str()), &ed);
        trees.push((name, list));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The escaper functions

/// `stringify`: one string as it is, else `fmt.Sprint` of the non-nil
/// arguments (made in `tmp`).
fn stringify<'s, 'x: 's>(args: &mut [A<'x>], tmp: &'s mut Vec<u8>) -> &'s str {
    if let [A::Str(s)] = args {
        return s;
    }
    let mut n = 0;
    for i in 0..args.len() {
        if let Some(&a) = args.get(i) {
            if !matches!(a, A::Nil) {
                if let Some(slot) = args.get_mut(n) {
                    *slot = a;
                }
                n += 1;
            }
        }
    }
    tmp.clear();
    gofmt::sprint(args.get(..n).unwrap_or_default(), tmp);
    core::str::from_utf8(tmp).unwrap_or("")
}

/// Run escaper `id` on `args` into `out`; `tmp` is working memory.
pub(crate) fn escaper(id: u8, args: &mut [A<'_>], out: &mut Vec<u8>, tmp: &mut Vec<u8>) {
    let name = ESCAPERS.get(usize::from(id)).copied().unwrap_or("");
    match name {
        "_eval_args_" => {
            if let [A::Str(s)] = args {
                out.extend_from_slice(s.as_bytes());
            } else {
                gofmt::sprint(args, out);
            }
        }
        COMMENT_ESCAPER => {}
        JS_VAL_ESCAPER => js_val_escaper(args, out, tmp),
        _ => {
            let s = stringify(args, tmp);
            match name {
                ATTR_ESCAPER | HTML_ESCAPER | RCDATA_ESCAPER => html_replacer(s, html_table, true, out),
                NOSPACE_ESCAPER => {
                    if s.is_empty() {
                        out.extend_from_slice(FILTER_FAILSAFE.as_bytes());
                    } else {
                        html_replacer(s, nospace_table, false, out);
                    }
                }
                HTML_NAME_FILTER => html_name_filter(s, out),
                JS_STR_ESCAPER => replace(s, js_str_table, out),
                JS_TMPL_LIT_ESCAPER => replace(s, js_bq_table, out),
                JS_REGEXP_ESCAPER => {
                    let start = out.len();
                    replace(s, js_regexp_table, out);
                    if out.len() == start {
                        out.extend_from_slice(b"(?:)");
                    }
                }
                CSS_ESCAPER => css_escaper(s, out),
                CSS_VALUE_FILTER => css_value_filter(s, out),
                URL_FILTER => {
                    if is_safe_url(s) {
                        out.extend_from_slice(s.as_bytes());
                    } else {
                        out.extend_from_slice(b"#ZgotmplZ");
                    }
                }
                URL_ESCAPER => process_url(s, false, out),
                URL_NORMALIZER => process_url(s, true, out),
                SRCSET_ESCAPER => srcset_escaper(s, out),
                _ => out.extend_from_slice(s.as_bytes()),
            }
        }
    }
}

fn html_table(c: char) -> Option<&'static str> {
    Some(match c {
        '\0' => "\u{FFFD}",
        '"' => "&#34;",
        '&' => "&amp;",
        '\'' => "&#39;",
        '+' => "&#43;",
        '<' => "&lt;",
        '>' => "&gt;",
        _ => return None,
    })
}

fn nospace_table(c: char) -> Option<&'static str> {
    Some(match c {
        '\0' => "&#xfffd;",
        '\t' => "&#9;",
        '\n' => "&#10;",
        '\x0b' => "&#11;",
        '\x0c' => "&#12;",
        '\r' => "&#13;",
        ' ' => "&#32;",
        '=' => "&#61;",
        '`' => "&#96;",
        c => return html_table(c),
    })
}

fn html_replacer(s: &str, table: fn(char) -> Option<&'static str>, bad_runes: bool, out: &mut Vec<u8>) {
    // The tables map ASCII only, and the noncharacters U+FDD0..U+FDEF and
    // U+FFF0..U+FFFF all start with byte 0xEF: copy every other run whole.
    let b = s.as_bytes();
    let (mut done, mut i) = (0, 0);
    while let Some(&c) = b.get(i) {
        let (rep, len): (Option<&str>, usize) = if c.is_ascii() {
            (table(char::from(c)), 1)
        } else if c == 0xEF && !bad_runes {
            let ch = s.get(i..).and_then(|r| r.chars().next()).unwrap_or('\0');
            let n = ch as u32;
            if (0xfdd0..=0xfdef).contains(&n) || (0xfff0..=0xffff).contains(&n) {
                out.extend_from_slice(b.get(done..i).unwrap_or_default());
                let _ = write!(out, "&#x{n:x};");
                i += 3;
                done = i;
                continue;
            }
            (None, 1)
        } else {
            (None, 1)
        };
        if let Some(r) = rep {
            out.extend_from_slice(b.get(done..i).unwrap_or_default());
            out.extend_from_slice(r.as_bytes());
            done = i + len;
        }
        i += len;
    }
    out.extend_from_slice(b.get(done..).unwrap_or_default());
}

fn html_name_filter(s: &str, out: &mut Vec<u8>) {
    if s.is_empty() {
        out.extend_from_slice(FILTER_FAILSAFE.as_bytes());
        return;
    }
    let lower;
    let s = if s.bytes().any(|b| b.is_ascii_uppercase() || !b.is_ascii()) {
        lower = s.to_lowercase();
        lower.as_str()
    } else {
        s
    };
    if attr_type(s) != Content::Plain || !s.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_lowercase()) {
        out.extend_from_slice(FILTER_FAILSAFE.as_bytes());
        return;
    }
    out.extend_from_slice(s.as_bytes());
}

fn low_unicode(c: char) -> Option<&'static str> {
    const LOW: [&str; 32] = [
        "\\u0000", "\\u0001", "\\u0002", "\\u0003", "\\u0004", "\\u0005", "\\u0006", "\\u0007", "\\u0008", "\\t",
        "\\n", "\\u000b", "\\f", "\\r", "\\u000e", "\\u000f", "\\u0010", "\\u0011", "\\u0012", "\\u0013", "\\u0014",
        "\\u0015", "\\u0016", "\\u0017", "\\u0018", "\\u0019", "\\u001a", "\\u001b", "\\u001c", "\\u001d", "\\u001e",
        "\\u001f",
    ];
    LOW.get(c as usize).copied()
}

fn js_str_table(c: char) -> Option<&'static str> {
    Some(match c {
        '"' => "\\u0022",
        '`' => "\\u0060",
        '&' => "\\u0026",
        '\'' => "\\u0027",
        '+' => "\\u002b",
        '/' => "\\/",
        '<' => "\\u003c",
        '>' => "\\u003e",
        '\\' => "\\\\",
        _ => return None,
    })
}

fn js_bq_table(c: char) -> Option<&'static str> {
    Some(match c {
        '$' => "\\u0024",
        '{' => "\\u007b",
        '}' => "\\u007d",
        c => return js_str_table(c),
    })
}

fn js_regexp_table(c: char) -> Option<&'static str> {
    Some(match c {
        '"' => "\\u0022",
        '$' => "\\$",
        '&' => "\\u0026",
        '\'' => "\\u0027",
        '(' => "\\(",
        ')' => "\\)",
        '*' => "\\*",
        '+' => "\\u002b",
        '-' => "\\-",
        '.' => "\\.",
        '/' => "\\/",
        '<' => "\\u003c",
        '>' => "\\u003e",
        '?' => "\\?",
        '[' => "\\[",
        '\\' => "\\\\",
        ']' => "\\]",
        '^' => "\\^",
        '{' => "\\{",
        '|' => "\\|",
        '}' => "\\}",
        _ => return None,
    })
}

/// js.go's `replace`.
fn replace(s: &str, table: fn(char) -> Option<&'static str>, out: &mut Vec<u8>) {
    for ch in s.chars() {
        let repl = low_unicode(ch).or_else(|| table(ch)).or(match ch {
            '\u{2028}' => Some("\\u2028"),
            '\u{2029}' => Some("\\u2029"),
            _ => None,
        });
        match repl {
            Some(r) => out.extend_from_slice(r.as_bytes()),
            None => push_char(out, ch),
        }
    }
}

fn css_table(c: char) -> Option<&'static str> {
    Some(match c {
        '\0' => "\\0",
        '\t' => "\\9",
        '\n' => "\\a",
        '\x0c' => "\\c",
        '\r' => "\\d",
        '"' => "\\22",
        '&' => "\\26",
        '\'' => "\\27",
        '(' => "\\28",
        ')' => "\\29",
        '+' => "\\2b",
        '/' => "\\2f",
        ':' => "\\3a",
        ';' => "\\3b",
        '<' => "\\3c",
        '>' => "\\3e",
        '\\' => "\\\\",
        '{' => "\\7b",
        '}' => "\\7d",
        _ => return None,
    })
}

fn css_escaper(s: &str, out: &mut Vec<u8>) {
    for (i, ch) in s.char_indices() {
        let Some(repl) = css_table(ch) else {
            push_char(out, ch);
            continue;
        };
        out.extend_from_slice(repl.as_bytes());
        let written = i + ch.len_utf8();
        if repl != "\\\\" {
            match s.as_bytes().get(written) {
                None => out.push(b' '),
                Some(&b) if hex_val(b).is_some() || CSS_SPACE.contains(&b) => out.push(b' '),
                _ => {}
            }
        }
    }
}

fn css_value_filter(s: &str, out: &mut Vec<u8>) {
    let b = decode_css(s.as_bytes());
    // The last ten name characters, lowered: enough to spot the two
    // words refused anywhere in the run of them.
    let mut win = [0u8; 10];
    let mut bad = false;
    for (i, &c) in b.iter().enumerate() {
        match c {
            0 | b'"' | b'\'' | b'(' | b')' | b'/' | b';' | b'@' | b'[' | b'\\' | b']' | b'`' | b'{' | b'}' | b'<'
            | b'>' => {
                out.extend_from_slice(FILTER_FAILSAFE.as_bytes());
                return;
            }
            b'-' if i != 0 && b.get(i - 1) == Some(&b'-') => {
                out.extend_from_slice(FILTER_FAILSAFE.as_bytes());
                return;
            }
            _ => {
                if c < 0x80 && is_css_nmchar(char::from(c)) {
                    win.rotate_left(1);
                    if let Some(last) = win.last_mut() {
                        *last = c.to_ascii_lowercase();
                    }
                    bad |= &win == b"expression" || &win == b"mozbinding";
                }
            }
        }
    }
    if bad {
        out.extend_from_slice(FILTER_FAILSAFE.as_bytes());
        return;
    }
    out.extend_from_slice(&b);
}

fn is_safe_url(s: &str) -> bool {
    if let Some((protocol, _)) = s.split_once(':') {
        if !protocol.contains('/') {
            return protocol.eq_ignore_ascii_case("http")
                || protocol.eq_ignore_ascii_case("https")
                || protocol.eq_ignore_ascii_case("mailto");
        }
    }
    true
}

/// `processURLOnto`, always writing.
fn process_url(s: &str, norm: bool, out: &mut Vec<u8>) {
    let b = s.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        let keep = match c {
            b'!' | b'#' | b'$' | b'&' | b'*' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' | b'[' | b']' => {
                norm
            }
            b'-' | b'.' | b'_' | b'~' => true,
            b'%' => {
                norm && i + 2 < b.len()
                    && b.get(i + 1).copied().and_then(hex_val).is_some()
                    && b.get(i + 2).copied().and_then(hex_val).is_some()
            }
            c => c.is_ascii_alphanumeric(),
        };
        if keep {
            out.push(c);
        } else {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.push(b'%');
            out.push(HEX.get(usize::from(c >> 4)).copied().unwrap_or(b'0'));
            out.push(HEX.get(usize::from(c & 15)).copied().unwrap_or(b'0'));
        }
    }
}

fn is_html_space(c: u8) -> bool {
    matches!(c, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

fn srcset_escaper(s: &str, out: &mut Vec<u8>) {
    let mut written = 0;
    for (i, c) in s.bytes().enumerate() {
        if c == b',' {
            filter_srcset_element(s, written, i, out);
            out.push(b',');
            written = i + 1;
        }
    }
    filter_srcset_element(s, written, s.len(), out);
}

fn filter_srcset_element(s: &str, left: usize, right: usize, out: &mut Vec<u8>) {
    let b = s.as_bytes();
    let mut start = left;
    while start < right && b.get(start).is_some_and(|&c| is_html_space(c)) {
        start += 1;
    }
    let mut end = right;
    for i in start..right {
        if b.get(i).is_some_and(|&c| is_html_space(c)) {
            end = i;
            break;
        }
    }
    let url = s.get(start..end).unwrap_or("");
    if is_safe_url(url)
        && b.get(end..right).unwrap_or_default().iter().all(|&c| is_html_space(c) || c.is_ascii_alphanumeric())
    {
        out.extend_from_slice(b.get(left..start).unwrap_or_default());
        process_url(url, true, out);
        out.extend_from_slice(b.get(end..right).unwrap_or_default());
        return;
    }
    out.extend_from_slice(b"#ZgotmplZ");
}

// ---------------------------------------------------------------------------
// jsValEscaper and the JSON it writes

fn js_val_escaper(args: &[A<'_>], out: &mut Vec<u8>, tmp: &mut Vec<u8>) {
    let start = out.len();
    // A space first, kept if the value starts or ends like an identifier.
    out.push(b' ');
    let r = if let [a] = args {
        json_value(a, out)
    } else {
        tmp.clear();
        gofmt::sprint(args, tmp);
        json_string(core::str::from_utf8(tmp).unwrap_or(""), out);
        Ok(())
    };
    if let Err(e) = r {
        out.truncate(start);
        let e = escape_script_tags_in(&e).replace("*/", "* /").replace("<!--", "\\x3C!--");
        out.extend_from_slice(format!(" /* {e} */null ").as_bytes());
        return;
    }
    let json = out.get(start + 1..).unwrap_or_default();
    if json.is_empty() {
        out.truncate(start);
        out.extend_from_slice(b" null ");
        return;
    }
    // JSON is ASCII-led and -ended here, or a string in quotes.
    let first = json.first().copied().map(char::from).unwrap_or(' ');
    let last = json.last().copied().map(char::from).unwrap_or(' ');
    if is_js_ident_part(first) || is_js_ident_part(last) {
        out.push(b' ');
    } else {
        out.remove(start);
    }
}

/// `(?i)<(/?)script` → `\x3C${1}script`.
fn escape_script_tags_in(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b.get(i) == Some(&b'<') {
            let slash = usize::from(b.get(i + 1) == Some(&b'/'));
            if has_prefix_fold(b.get(i + 1 + slash..).unwrap_or_default(), b"script") {
                out.extend_from_slice(b"\\x3C");
                out.extend_from_slice(b.get(i + 1..i + 1 + slash + 6).unwrap_or_default());
                i += 1 + slash + 6;
                continue;
            }
        }
        out.extend(b.get(i).copied());
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `json.Marshal`.
fn json_value(a: &A<'_>, out: &mut Vec<u8>) -> Result<(), String> {
    match a {
        A::Nil => out.extend_from_slice(b"null"),
        A::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        A::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
        A::Float(f) => json_float(*f, out)?,
        A::Complex(..) => return Err("json: unsupported type: complex128".into()),
        A::Str(s) => json_string(s, out),
        A::Data(d) => json_data(d, out)?,
        A::Items(items) => json_array(items, out)?,
        A::Time(t) => {
            let year = t.fields().first().copied().unwrap_or(0);
            if !(0..=9999).contains(&year) {
                return Err("json: error calling MarshalJSON for type usecases.zonedTime: Time.MarshalJSON: year outside of range [0,9999]".into());
            }
            out.push(b'"');
            t.format("2006-01-02T15:04:05.999999999Z07:00", out);
            out.push(b'"');
        }
    }
    Ok(())
}

fn json_float(f: f64, out: &mut Vec<u8>) -> Result<(), String> {
    if f.is_nan() || f.is_infinite() {
        return Err(format!("json: unsupported value: {}", gofmt::format_float(f, 'g', -1)));
    }
    let abs = f.abs();
    let e = abs != 0.0 && !(1e-6..1e21).contains(&abs);
    if !e && abs < 1e15 && f.fract() == 0.0 {
        // An integer: Go writes its digits.
        let _ = write!(out, "{}", f as i64);
        return Ok(());
    }
    let mut s = NUM.with(Cell::take);
    s.clear();
    gofmt::format_float_into(f, if e { 'e' } else { 'f' }, -1, &mut s);
    if e {
        // e-09 → e-9
        let n = s.len();
        let b = s.as_bytes();
        if n >= 4 && b.get(n - 4) == Some(&b'e') && b.get(n - 3) == Some(&b'-') && b.get(n - 2) == Some(&b'0') {
            s.remove(n - 2);
        }
    }
    out.extend_from_slice(s.as_bytes());
    NUM.with(|c| c.set(s));
    Ok(())
}

thread_local! {
    static NUM: Cell<String> = const { Cell::new(String::new()) };
}

fn json_string(s: &str, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 || c == '<' || c == '>' || c == '&' => {
                let v = c as u32;
                out.extend_from_slice(b"\\u00");
                out.push(HEX.get((v >> 4) as usize).copied().unwrap_or(b'0'));
                out.push(HEX.get((v & 15) as usize).copied().unwrap_or(b'0'));
            }
            '\u{2028}' => out.extend_from_slice(b"\\u2028"),
            '\u{2029}' => out.extend_from_slice(b"\\u2029"),
            c => push_char(out, c),
        }
    }
    out.push(b'"');
}

fn json_array(items: &[Data], out: &mut Vec<u8>) -> Result<(), String> {
    out.push(b'[');
    for (i, d) in items.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        json_data(d, out)?;
    }
    out.push(b']');
    Ok(())
}

fn json_data(d: &Data, out: &mut Vec<u8>) -> Result<(), String> {
    match d {
        Data::Null => out.extend_from_slice(b"null"),
        Data::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Data::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
        Data::Num(f) => json_float(*f, out)?,
        Data::Str(s) => json_string(s, out),
        Data::Array(a) => json_array(a, out)?,
        Data::Object(m) => {
            // Keys in order, each once (the first, as lookups take it).
            out.push(b'{');
            let mut last: Option<&str> = None;
            for i in 0..m.len() {
                let next = m.iter().filter(|(k, _)| last.is_none_or(|l| k.as_str() > l)).min_by(|a, b| a.0.cmp(&b.0));
                let Some((k, v)) = next else { break };
                last = Some(k);
                if i > 0 {
                    out.push(b',');
                }
                json_string(k, out);
                out.push(b':');
                json_data(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}
