//! Go's text/template parser (text/template/parse/parse.go and node.go):
//! the same tree, the same error messages, the same line numbers.

use super::fmt::quote;
use super::lex::{Item, Kind, Lexer};

#[derive(Debug, Clone)]
pub(crate) struct List {
    pub nodes: Vec<Node>,
}

#[derive(Debug, Clone)]
pub(crate) enum Node {
    Text {
        pos: usize,
        text: String,
    },
    Action {
        pos: usize,
        pipe: Pipe,
    },
    If(Box<Branch>),
    Range(Box<Branch>),
    With(Box<Branch>),
    Template {
        pos: usize,
        name: String,
        pipe: Option<Pipe>,
    },
    Break {
        pos: usize,
    },
    Continue {
        pos: usize,
    },
    Comment,
    /// `{{end}}` and `{{else}}`, only while parsing.
    End {
        pos: usize,
    },
    Else {
        pos: usize,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct Branch {
    pub pos: usize,
    pub pipe: Pipe,
    pub list: List,
    pub else_list: Option<List>,
}

#[derive(Debug, Clone)]
pub(crate) struct Pipe {
    pub pos: usize,
    pub is_assign: bool,
    pub decl: Vec<Var>,
    pub cmds: Vec<Cmd>,
}

#[derive(Debug, Clone)]
pub(crate) struct Var {
    pub pos: usize,
    pub ident: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct Cmd {
    pub pos: usize,
    pub args: Vec<Arg>,
}

#[derive(Debug, Clone)]
pub(crate) struct Number {
    pub text: String,
    pub is_int: bool,
    pub is_uint: bool,
    pub is_float: bool,
    pub is_complex: bool,
    pub int: i64,
    pub uint: u64,
    pub float: f64,
    pub complex: (f64, f64),
}

#[derive(Debug, Clone)]
pub(crate) enum Arg {
    Field { pos: usize, ident: Vec<String> },
    Chain { pos: usize, node: Box<Arg>, fields: Vec<String> },
    Ident { pos: usize, name: String },
    Pipe(Box<Pipe>),
    Var(Var),
    Dot { pos: usize },
    Nil { pos: usize },
    Bool { pos: usize, val: bool },
    Number { pos: usize, num: Box<Number> },
    String { pos: usize, quoted: String, text: String },
}

impl Arg {
    pub fn pos(&self) -> usize {
        match self {
            Arg::Field { pos, .. }
            | Arg::Chain { pos, .. }
            | Arg::Ident { pos, .. }
            | Arg::Dot { pos }
            | Arg::Nil { pos }
            | Arg::Bool { pos, .. }
            | Arg::Number { pos, .. }
            | Arg::String { pos, .. } => *pos,
            Arg::Pipe(p) => p.pos,
            Arg::Var(v) => v.pos,
        }
    }
}

// --- String(), as node.go writes each node ---

impl core::fmt::Display for Var {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.ident.join("."))
    }
}

impl core::fmt::Display for Pipe {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if !self.decl.is_empty() {
            for (i, v) in self.decl.iter().enumerate() {
                if i > 0 {
                    f.write_str(", ")?;
                }
                write!(f, "{v}")?;
            }
            f.write_str(if self.is_assign { " = " } else { " := " })?;
        }
        for (i, c) in self.cmds.iter().enumerate() {
            if i > 0 {
                f.write_str(" | ")?;
            }
            write!(f, "{c}")?;
        }
        Ok(())
    }
}

impl core::fmt::Display for Cmd {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (i, a) in self.args.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            if let Arg::Pipe(p) = a {
                write!(f, "({p})")?;
                continue;
            }
            write!(f, "{a}")?;
        }
        Ok(())
    }
}

impl core::fmt::Display for Arg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Arg::Field { ident, .. } => {
                for i in ident {
                    write!(f, ".{i}")?;
                }
                Ok(())
            }
            Arg::Chain { node, fields, .. } => {
                if let Arg::Pipe(p) = &**node {
                    write!(f, "({p})")?;
                } else {
                    write!(f, "{node}")?;
                }
                for x in fields {
                    write!(f, ".{x}")?;
                }
                Ok(())
            }
            Arg::Ident { name, .. } => f.write_str(name),
            Arg::Pipe(p) => write!(f, "{p}"),
            Arg::Var(v) => write!(f, "{v}"),
            Arg::Dot { .. } => f.write_str("."),
            Arg::Nil { .. } => f.write_str("nil"),
            Arg::Bool { val, .. } => f.write_str(if *val { "true" } else { "false" }),
            Arg::Number { num, .. } => f.write_str(&num.text),
            Arg::String { quoted, .. } => f.write_str(quoted),
        }
    }
}

impl core::fmt::Display for List {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for n in &self.nodes {
            write!(f, "{n}")?;
        }
        Ok(())
    }
}

impl core::fmt::Display for Node {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Node::Text { text, .. } => write!(f, "{}", quote(text)),
            Node::Action { pipe, .. } => write!(f, "{{{{{pipe}}}}}"),
            Node::If(b) => branch(f, "if", b),
            Node::Range(b) => branch(f, "range", b),
            Node::With(b) => branch(f, "with", b),
            Node::Template { name, pipe, .. } => {
                write!(f, "{{{{template {}", quote(name))?;
                if let Some(p) = pipe {
                    write!(f, " {p}")?;
                }
                f.write_str("}}")
            }
            Node::Break { .. } => f.write_str("{{break}}"),
            Node::Continue { .. } => f.write_str("{{continue}}"),
            Node::Comment => Ok(()),
            Node::End { .. } => f.write_str("{{end}}"),
            Node::Else { .. } => f.write_str("{{else}}"),
        }
    }
}

fn branch(f: &mut core::fmt::Formatter<'_>, name: &str, b: &Branch) -> core::fmt::Result {
    write!(f, "{{{{{name} {}}}}}{}", b.pipe, b.list)?;
    if let Some(e) = &b.else_list {
        write!(f, "{{{{else}}}}{e}")?;
    }
    f.write_str("{{end}}")
}

/// A parse failure: Go's message, ready to return.
#[derive(Debug)]
pub(crate) struct ParseError(pub String);

type R<T> = Result<T, ParseError>;

/// The templates one source defines: the top one first, then each
/// `{{define}}` and `{{block}}`.
pub(crate) struct Set {
    pub trees: Vec<(String, List)>,
}

struct Tree<'s, 'l> {
    name: String,
    lex: &'l mut Lexer<'s>,
    token: [Option<Item<'s>>; 3],
    peek_count: usize,
    vars: Vec<String>,
    action_line: usize,
    range_depth: usize,
    /// Open control structures and parenthesized pipelines.
    nest: usize,
    funcs: &'l dyn Fn(&str) -> bool,
    set: &'l mut Vec<(String, List)>,
}

const EOF: Item<'static> = Item { kind: Kind::Eof, pos: 0, val: super::lex::ItemVal::Src("EOF"), line: 0 };

/// `template.New(name).Funcs(...).Parse(src)`. `funcs` answers whether a
/// function name is defined.
pub(crate) fn parse(name: &str, src: &str, funcs: &dyn Fn(&str) -> bool) -> Result<Set, ParseError> {
    let mut lex = Lexer::new(src);
    let mut trees = Vec::new();
    let (root, line) = {
        let mut t = Tree::new(name, &mut lex, funcs, &mut trees);
        let root = t.parse()?;
        (root, t.tok(0).line)
    };
    add(&mut trees, name, root).map_err(|e| ParseError(format!("template: tpl:{line}: {}", e.0)))?;
    // The top template first.
    if let Some(i) = trees.iter().position(|(n, _)| n == name) {
        let top = trees.remove(i);
        trees.insert(0, top);
    }
    Ok(Set { trees })
}

fn is_empty_tree(l: &List) -> bool {
    l.nodes.iter().all(|n| match n {
        Node::Comment => true,
        Node::Text { text, .. } => text.trim_matches(|c: char| c.is_whitespace()).is_empty(),
        _ => false,
    })
}

/// Deepest nesting of control structures and parentheses accepted.
pub(crate) const MAX_NEST: usize = 100;

fn add(set: &mut Vec<(String, List)>, name: &str, root: List) -> R<()> {
    match set.iter_mut().find(|(n, _)| n == name) {
        None => set.push((name.to_owned(), root)),
        Some((_, existing)) if is_empty_tree(existing) => *existing = root,
        Some(_) if !is_empty_tree(&root) => {
            return Err(ParseError(format!("template: multiple definition of template {}", quote(name))));
        }
        Some(_) => {}
    }
    Ok(())
}

impl<'s, 'l> Tree<'s, 'l> {
    fn new(
        name: &str,
        lex: &'l mut Lexer<'s>,
        funcs: &'l dyn Fn(&str) -> bool,
        set: &'l mut Vec<(String, List)>,
    ) -> Self {
        Tree {
            name: name.to_owned(),
            lex,
            token: [None, None, None],
            peek_count: 0,
            vars: vec!["$".to_owned()],
            action_line: 0,
            range_depth: 0,
            nest: 0,
            funcs,
            set,
        }
    }

    fn tok(&self, i: usize) -> Item<'s> {
        self.token.get(i).cloned().flatten().unwrap_or(EOF)
    }

    fn set_tok(&mut self, i: usize, it: Item<'s>) {
        if let Some(slot) = self.token.get_mut(i) {
            *slot = Some(it);
        }
    }

    fn next(&mut self) -> Item<'s> {
        if self.peek_count > 0 {
            self.peek_count -= 1;
        } else {
            let it = self.lex.next_item();
            self.set_tok(0, it);
        }
        self.tok(self.peek_count)
    }

    fn backup(&mut self) {
        self.peek_count += 1;
    }

    fn backup2(&mut self, t1: Item<'s>) {
        self.set_tok(1, t1);
        self.peek_count = 2;
    }

    fn backup3(&mut self, t2: Item<'s>, t1: Item<'s>) {
        self.set_tok(1, t1);
        self.set_tok(2, t2);
        self.peek_count = 3;
    }

    fn peek(&mut self) -> Item<'s> {
        if self.peek_count > 0 {
            return self.tok(self.peek_count - 1);
        }
        self.peek_count = 1;
        let it = self.lex.next_item();
        self.set_tok(0, it);
        self.tok(0)
    }

    fn next_non_space(&mut self) -> Item<'s> {
        loop {
            let t = self.next();
            if t.kind != Kind::Space {
                return t;
            }
        }
    }

    fn peek_non_space(&mut self) -> Item<'s> {
        let t = self.next_non_space();
        self.backup();
        t
    }

    fn errorf<T>(&self, msg: impl core::fmt::Display) -> R<T> {
        Err(ParseError(format!("template: {}:{}: {}", self.name_for_errors(), self.tok(0).line, msg)))
    }

    fn name_for_errors(&self) -> &str {
        // ParseName: the top-level template's name.
        "tpl"
    }

    fn expect(&mut self, kind: Kind, context: &str) -> R<Item<'s>> {
        let t = self.next_non_space();
        if t.kind != kind {
            return self.unexpected(&t, context);
        }
        Ok(t)
    }

    fn expect_one_of(&mut self, a: Kind, b: Kind, context: &str) -> R<Item<'s>> {
        let t = self.next_non_space();
        if t.kind != a && t.kind != b {
            return self.unexpected(&t, context);
        }
        Ok(t)
    }

    fn unexpected<T>(&self, t: &Item<'s>, context: &str) -> R<T> {
        if t.kind == Kind::Error {
            let mut extra = String::new();
            if self.action_line != 0 && self.action_line != t.line {
                extra = format!(" in action started at {}:{}", self.name_for_errors(), self.action_line);
                if t.val().ends_with(" action") {
                    extra = extra.get(" in action".len()..).unwrap_or("").to_owned();
                }
            }
            return self.errorf(format_args!("{t}{extra}"));
        }
        self.errorf(format_args!("unexpected {t} in {context}"))
    }

    fn parse(&mut self) -> R<List> {
        let mut root = List { nodes: Vec::new() };
        while self.peek().kind != Kind::Eof {
            if self.peek().kind == Kind::LeftDelim {
                let delim = self.next();
                if self.next_non_space().kind == Kind::Define {
                    let mut t = Tree::new("definition", self.lex, self.funcs, self.set);
                    t.parse_definition()?;
                    continue;
                }
                self.backup2(delim);
            }
            let n = self.text_or_action()?;
            match n {
                Node::End { .. } | Node::Else { .. } => return self.errorf(format_args!("unexpected {n}")),
                n => root.nodes.push(n),
            }
        }
        Ok(root)
    }

    fn parse_definition(&mut self) -> R<()> {
        let context = "define clause";
        let name = self.expect_one_of(Kind::String, Kind::RawString, context)?;
        self.name = match unquote(name.val()) {
            Ok(n) => n,
            Err(e) => return self.errorf(e),
        };
        self.expect(Kind::RightDelim, context)?;
        let (root, end) = self.item_list()?;
        if !matches!(end, Node::End { .. }) {
            return self.errorf(format_args!("unexpected {end} in {context}"));
        }
        let name = self.name.clone();
        add(self.set, &name, root).or_else(|e| self.errorf(e.0))
    }

    fn item_list(&mut self) -> R<(List, Node)> {
        let mut list = List { nodes: Vec::new() };
        while self.peek_non_space().kind != Kind::Eof {
            let n = self.text_or_action()?;
            if matches!(n, Node::End { .. } | Node::Else { .. }) {
                return Ok((list, n));
            }
            list.nodes.push(n);
        }
        self.errorf("unexpected EOF")
    }

    fn text_or_action(&mut self) -> R<Node> {
        let t = self.next_non_space();
        match t.kind {
            Kind::Text => Ok(Node::Text { pos: t.pos, text: t.val().to_owned() }),
            Kind::LeftDelim => {
                self.action_line = t.line;
                let r = self.action();
                self.action_line = 0;
                r
            }
            Kind::Comment => Ok(Node::Comment),
            _ => self.unexpected(&t, "input"),
        }
    }

    fn action(&mut self) -> R<Node> {
        let t = self.next_non_space();
        match t.kind {
            Kind::Block => return self.block_control(),
            Kind::Break => return self.break_control(t.pos, "{{break}}", true),
            Kind::Continue => return self.break_control(t.pos, "{{continue}}", false),
            Kind::Else => return self.else_control(),
            Kind::End => return Ok(Node::End { pos: self.expect(Kind::RightDelim, "end")?.pos }),
            Kind::If => return self.if_control(),
            Kind::Range => return self.range_control(),
            Kind::Template => return self.template_control(),
            Kind::With => return self.with_control(),
            _ => {}
        }
        self.backup();
        let t = self.peek();
        let pipe = self.pipeline("command", Kind::RightDelim)?;
        Ok(Node::Action { pos: t.pos, pipe })
    }

    fn break_control(&mut self, pos: usize, what: &str, is_break: bool) -> R<Node> {
        let t = self.next_non_space();
        if t.kind != Kind::RightDelim {
            return self.unexpected(&t, what);
        }
        if self.range_depth == 0 {
            return self.errorf(format_args!("{what} outside {{{{range}}}}"));
        }
        Ok(if is_break { Node::Break { pos } } else { Node::Continue { pos } })
    }

    fn pipeline(&mut self, context: &str, end: Kind) -> R<Pipe> {
        let t = self.peek_non_space();
        let mut pipe = Pipe { pos: t.pos, is_assign: false, decl: Vec::new(), cmds: Vec::new() };
        'decls: loop {
            let v = self.peek_non_space();
            if v.kind == Kind::Variable {
                self.next();
                let after = self.peek();
                let next = self.peek_non_space();
                if next.kind == Kind::Assign || next.kind == Kind::Declare {
                    pipe.is_assign = next.kind == Kind::Assign;
                    self.next_non_space();
                    pipe.decl.push(new_var(v.pos, v.val()));
                    self.vars.push(v.val().to_owned());
                } else if next.kind == Kind::Char && next.val() == "," {
                    self.next_non_space();
                    pipe.decl.push(new_var(v.pos, v.val()));
                    self.vars.push(v.val().to_owned());
                    if context == "range" && pipe.decl.len() < 2 {
                        match self.peek_non_space().kind {
                            Kind::Variable | Kind::RightDelim | Kind::RightParen => continue 'decls,
                            _ => return self.errorf("range can only initialize variables"),
                        }
                    }
                    return self.errorf(format_args!("too many declarations in {context}"));
                } else if after.kind == Kind::Space {
                    self.backup3(v, after);
                } else {
                    self.backup2(v);
                }
            }
            break;
        }
        loop {
            let t = self.next_non_space();
            match t.kind {
                k if k == end => {
                    self.check_pipeline(&pipe, context)?;
                    return Ok(pipe);
                }
                Kind::Bool
                | Kind::CharConstant
                | Kind::Complex
                | Kind::Dot
                | Kind::Field
                | Kind::Identifier
                | Kind::Number
                | Kind::Nil
                | Kind::RawString
                | Kind::String
                | Kind::Variable
                | Kind::LeftParen => {
                    self.backup();
                    let c = self.command()?;
                    pipe.cmds.push(c);
                }
                _ => return self.unexpected(&t, context),
            }
        }
    }

    fn check_pipeline(&self, pipe: &Pipe, context: &str) -> R<()> {
        if pipe.cmds.is_empty() {
            return self.errorf(format_args!("missing value for {context}"));
        }
        for (i, c) in pipe.cmds.iter().enumerate().skip(1) {
            if matches!(
                c.args.first(),
                Some(Arg::Bool { .. } | Arg::Dot { .. } | Arg::Nil { .. } | Arg::Number { .. } | Arg::String { .. })
            ) {
                return self.errorf(format_args!("non executable command in pipeline stage {}", i + 1));
            }
        }
        Ok(())
    }

    fn parse_control(&mut self, context: &str) -> R<Branch> {
        self.enter()?;
        let mark = self.vars.len();
        let r = self.parse_control_inner(context);
        self.vars.truncate(mark);
        self.nest -= 1;
        r
    }

    /// Go's parser recurses without bound; a native stack cannot, so
    /// nesting deeper than [`MAX_NEST`] is a parse error.
    fn enter(&mut self) -> R<()> {
        if self.nest >= MAX_NEST {
            return self.errorf("template nests too deeply");
        }
        self.nest += 1;
        Ok(())
    }

    fn parse_control_inner(&mut self, context: &str) -> R<Branch> {
        let pipe = self.pipeline(context, Kind::RightDelim)?;
        if context == "range" {
            self.range_depth += 1;
        }
        let r = self.item_list();
        if context == "range" {
            self.range_depth -= 1;
        }
        let (list, next) = r?;
        let mut else_list = None;
        if let Node::Else { pos } = next {
            if context == "if" && self.peek().kind == Kind::If {
                self.next();
                let n = self.if_control()?;
                else_list = Some(List { nodes: vec![n] });
            } else if context == "with" && self.peek().kind == Kind::With {
                self.next();
                let n = self.with_control()?;
                else_list = Some(List { nodes: vec![n] });
            } else {
                let (l, next) = self.item_list()?;
                if !matches!(next, Node::End { .. }) {
                    return self.errorf(format_args!("expected end; found {next}"));
                }
                else_list = Some(l);
            }
            let _ = pos;
        }
        Ok(Branch { pos: pipe.pos, pipe, list, else_list })
    }

    fn if_control(&mut self) -> R<Node> {
        Ok(Node::If(Box::new(self.parse_control("if")?)))
    }

    fn range_control(&mut self) -> R<Node> {
        Ok(Node::Range(Box::new(self.parse_control("range")?)))
    }

    fn with_control(&mut self) -> R<Node> {
        Ok(Node::With(Box::new(self.parse_control("with")?)))
    }

    fn else_control(&mut self) -> R<Node> {
        let p = self.peek_non_space();
        if p.kind == Kind::If || p.kind == Kind::With {
            return Ok(Node::Else { pos: p.pos });
        }
        let t = self.expect(Kind::RightDelim, "else")?;
        Ok(Node::Else { pos: t.pos })
    }

    fn block_control(&mut self) -> R<Node> {
        let context = "block clause";
        let t = self.next_non_space();
        let name = self.parse_template_name(&t, context)?;
        let pipe = self.pipeline(context, Kind::RightDelim)?;
        let (root, end) = {
            let mut b = Tree::new(&name, self.lex, self.funcs, self.set);
            b.item_list()?
        };
        if !matches!(end, Node::End { .. }) {
            return self.errorf(format_args!("unexpected {end} in {context}"));
        }
        add(self.set, &name, root).or_else(|e| self.errorf(e.0))?;
        Ok(Node::Template { pos: t.pos, name, pipe: Some(pipe) })
    }

    fn template_control(&mut self) -> R<Node> {
        let context = "template clause";
        let t = self.next_non_space();
        let name = self.parse_template_name(&t, context)?;
        let mut pipe = None;
        if self.next_non_space().kind != Kind::RightDelim {
            self.backup();
            pipe = Some(self.pipeline(context, Kind::RightDelim)?);
        }
        Ok(Node::Template { pos: t.pos, name, pipe })
    }

    fn parse_template_name(&self, t: &Item<'s>, context: &str) -> R<String> {
        match t.kind {
            Kind::String | Kind::RawString => unquote(t.val()).or_else(|e| self.errorf(e)),
            _ => self.unexpected(t, context),
        }
    }

    fn command(&mut self) -> R<Cmd> {
        let pos = self.peek_non_space().pos;
        let mut cmd = Cmd { pos, args: Vec::new() };
        loop {
            self.peek_non_space();
            if let Some(op) = self.operand()? {
                cmd.args.push(op);
            }
            let t = self.next();
            match t.kind {
                Kind::Space => continue,
                Kind::RightDelim | Kind::RightParen => self.backup(),
                Kind::Pipe => {}
                _ => return self.unexpected(&t, "operand"),
            }
            break;
        }
        if cmd.args.is_empty() {
            return self.errorf("empty command");
        }
        Ok(cmd)
    }

    fn operand(&mut self) -> R<Option<Arg>> {
        let Some(node) = self.term()? else { return Ok(None) };
        if self.peek().kind != Kind::Field {
            return Ok(Some(node));
        }
        let pos = self.peek().pos;
        let mut fields = Vec::new();
        while self.peek().kind == Kind::Field {
            let f = self.next();
            fields.push(f.val().get(1..).unwrap_or("").to_owned());
        }
        Ok(Some(match node {
            Arg::Field { ident, .. } => {
                let mut ident = ident;
                ident.extend(fields);
                Arg::Field { pos, ident }
            }
            Arg::Var(v) => {
                let mut ident = v.ident;
                ident.extend(fields);
                Arg::Var(Var { pos, ident })
            }
            Arg::Bool { .. } | Arg::String { .. } | Arg::Number { .. } | Arg::Nil { .. } | Arg::Dot { .. } => {
                return self.errorf(format_args!("unexpected . after term {}", quote(&node.to_string())));
            }
            node => Arg::Chain { pos, node: Box::new(node), fields },
        }))
    }

    fn term(&mut self) -> R<Option<Arg>> {
        let t = self.next_non_space();
        let pos = t.pos;
        Ok(Some(match t.kind {
            Kind::Identifier => {
                if !(self.funcs)(t.val()) {
                    return self.errorf(format_args!("function {} not defined", quote(t.val())));
                }
                Arg::Ident { pos, name: t.val().to_owned() }
            }
            Kind::Dot => Arg::Dot { pos },
            Kind::Nil => Arg::Nil { pos },
            Kind::Variable => {
                let v = new_var(pos, t.val());
                let first = v.ident.first().map(String::as_str).unwrap_or("");
                if !self.vars.iter().any(|n| n == first) {
                    return self.errorf(format_args!("undefined variable {}", quote(first)));
                }
                Arg::Var(v)
            }
            Kind::Field => {
                Arg::Field { pos, ident: t.val().get(1..).unwrap_or("").split('.').map(str::to_owned).collect() }
            }
            Kind::Bool => Arg::Bool { pos, val: t.val() == "true" },
            Kind::CharConstant | Kind::Complex | Kind::Number => match new_number(t.val(), t.kind) {
                Ok(num) => Arg::Number { pos, num: Box::new(num) },
                Err(e) => return self.errorf(e),
            },
            Kind::LeftParen => {
                self.enter()?;
                let p = self.pipeline("parenthesized pipeline", Kind::RightParen);
                self.nest -= 1;
                Arg::Pipe(Box::new(p?))
            }
            Kind::String | Kind::RawString => match unquote(t.val()) {
                Ok(s) => Arg::String { pos, quoted: t.val().to_owned(), text: s },
                Err(e) => return self.errorf(e),
            },
            _ => {
                self.backup();
                return Ok(None);
            }
        }))
    }
}

fn new_var(pos: usize, ident: &str) -> Var {
    Var { pos, ident: ident.split('.').map(str::to_owned).collect() }
}

/// `strconv.Unquote` for the three quote styles; Go's error is always
/// "invalid syntax".
pub(crate) fn unquote(s: &str) -> Result<String, &'static str> {
    const BAD: &str = "invalid syntax";
    let b = s.as_bytes();
    if b.len() < 2 {
        return Err(BAD);
    }
    let (q, last) = (*b.first().ok_or(BAD)?, *b.last().ok_or(BAD)?);
    if q != last {
        return Err(BAD);
    }
    let body = s.get(1..s.len() - 1).ok_or(BAD)?;
    match q {
        b'`' => {
            if body.contains('`') {
                return Err(BAD);
            }
            Ok(body.replace('\r', ""))
        }
        b'"' | b'\'' => {
            if body.contains('\n') {
                return Err(BAD);
            }
            let mut out = String::new();
            let mut rest = body;
            while !rest.is_empty() {
                if q == b'\'' && !out.is_empty() {
                    return Err(BAD);
                }
                let (c, tail) = unquote_char(rest, q)?;
                match c {
                    Unq::Char(c) => out.push(c),
                    Unq::Byte(byte) => {
                        // A \x or octal escape is a raw byte; keep valid UTF-8.
                        if byte < 0x80 {
                            out.push(byte as char);
                        } else {
                            out.push('\u{FFFD}');
                        }
                    }
                }
                rest = tail;
            }
            if q == b'\'' && out.chars().count() != 1 {
                return Err(BAD);
            }
            Ok(out)
        }
        _ => Err(BAD),
    }
}

pub(crate) enum Unq {
    Char(char),
    Byte(u8),
}

/// `strconv.UnquoteChar`.
pub(crate) fn unquote_char(s: &str, quote: u8) -> Result<(Unq, &str), &'static str> {
    const BAD: &str = "invalid syntax";
    let mut it = s.chars();
    let c = it.next().ok_or(BAD)?;
    if c as u32 == u32::from(quote) && (quote == b'\'' || quote == b'"') {
        return Err(BAD);
    }
    if c != '\\' {
        return Ok((Unq::Char(c), it.as_str()));
    }
    let e = it.next().ok_or(BAD)?;
    let rest = it.as_str();
    let simple = match e {
        'a' => Some('\x07'),
        'b' => Some('\x08'),
        'f' => Some('\x0c'),
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        'v' => Some('\x0b'),
        '\\' => Some('\\'),
        '\'' | '"' => {
            if e as u32 != u32::from(quote) {
                return Err(BAD);
            }
            Some(e)
        }
        _ => None,
    };
    if let Some(c) = simple {
        return Ok((Unq::Char(c), rest));
    }
    match e {
        'x' | 'u' | 'U' => {
            let n = match e {
                'x' => 2,
                'u' => 4,
                _ => 8,
            };
            let hex = rest.get(..n).ok_or(BAD)?;
            let v = u32::from_str_radix(hex, 16).map_err(|_| BAD)?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(BAD);
            }
            let rest = rest.get(n..).ok_or(BAD)?;
            if e == 'x' {
                return Ok((Unq::Byte(v as u8), rest));
            }
            let c = char::from_u32(v).ok_or(BAD)?;
            Ok((Unq::Char(c), rest))
        }
        '0'..='7' => {
            let oct = rest.get(..2).ok_or(BAD)?;
            let mut v = e as u32 - '0' as u32;
            for b in oct.bytes() {
                if !(b'0'..=b'7').contains(&b) {
                    return Err(BAD);
                }
                v = v * 8 + u32::from(b - b'0');
            }
            if v > 255 {
                return Err(BAD);
            }
            Ok((Unq::Byte(v as u8), rest.get(2..).ok_or(BAD)?))
        }
        _ => Err(BAD),
    }
}

fn new_number(text: &str, kind: Kind) -> Result<Number, String> {
    let mut n = Number {
        text: text.to_owned(),
        is_int: false,
        is_uint: false,
        is_float: false,
        is_complex: false,
        int: 0,
        uint: 0,
        float: 0.0,
        complex: (0.0, 0.0),
    };
    match kind {
        Kind::CharConstant => {
            let body = text.get(1..).unwrap_or("");
            let (c, tail) = unquote_char(body, b'\'').map_err(str::to_owned)?;
            if tail != "'" {
                return Err(format!("malformed character constant: {text}"));
            }
            let r = match c {
                Unq::Char(c) => c as i64,
                Unq::Byte(b) => i64::from(b),
            };
            n.int = r;
            n.is_int = true;
            n.uint = r as u64;
            n.is_uint = true;
            n.float = r as f64;
            n.is_float = true;
            return Ok(n);
        }
        Kind::Complex => {
            // "a+bi": rare enough to parse simply.
            let body = text.strip_suffix('i').unwrap_or(text);
            let split = body
                .char_indices()
                .skip(1)
                .filter(|&(i, c)| {
                    (c == '+' || c == '-')
                        && !matches!(body.as_bytes().get(i.wrapping_sub(1)), Some(b'e' | b'E' | b'p' | b'P'))
                })
                .last();
            let (re, im) = match split {
                Some((i, _)) => (body.get(..i).unwrap_or(""), body.get(i..).unwrap_or("")),
                None => ("0", body),
            };
            let re = parse_float(re).ok_or_else(|| "expected integer".to_string())?;
            let im = parse_float(im).ok_or_else(|| "expected integer".to_string())?;
            n.is_complex = true;
            n.complex = (re, im);
            simplify_complex(&mut n);
            return Ok(n);
        }
        _ => {}
    }
    if let Some(body) = text.strip_suffix('i') {
        if let Some(f) = parse_float(body) {
            n.is_complex = true;
            n.complex = (0.0, f);
            simplify_complex(&mut n);
            return Ok(n);
        }
    }
    let u = parse_uint(text);
    if let Some(u) = u {
        n.is_uint = true;
        n.uint = u;
    }
    if let Some(i) = parse_int(text) {
        n.is_int = true;
        n.int = i;
        if i == 0 {
            n.is_uint = true;
            n.uint = u.unwrap_or(0);
        }
    }
    if n.is_int {
        n.is_float = true;
        n.float = n.int as f64;
    } else if n.is_uint {
        n.is_float = true;
        n.float = n.uint as f64;
    } else if let Some(f) = parse_float(text) {
        if !text.contains(['.', 'e', 'E', 'p', 'P']) {
            return Err(format!("integer overflow: {}", quote(text)));
        }
        n.is_float = true;
        n.float = f;
        if !n.is_int && (f as i64) as f64 == f {
            n.is_int = true;
            n.int = f as i64;
        }
        if !n.is_uint && (f as u64) as f64 == f {
            n.is_uint = true;
            n.uint = f as u64;
        }
    }
    if !n.is_int && !n.is_uint && !n.is_float {
        return Err(format!("illegal number syntax: {}", quote(text)));
    }
    Ok(n)
}

fn simplify_complex(n: &mut Number) {
    let (re, im) = n.complex;
    if im == 0.0 {
        n.is_float = true;
        n.float = re;
        if (re as i64) as f64 == re {
            n.is_int = true;
            n.int = re as i64;
        }
        if (re as u64) as f64 == re {
            n.is_uint = true;
            n.uint = re as u64;
        }
    }
}

/// Go integer literal syntax with base prefixes and underscores
/// (`strconv.ParseUint(s, 0, 64)`).
fn parse_uint(s: &str) -> Option<u64> {
    let (radix, digits) = int_body(s)?;
    u64::from_str_radix(&digits, radix).ok()
}

fn parse_int(s: &str) -> Option<i64> {
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..)?),
        Some(b'+') => (false, s.get(1..)?),
        _ => (false, s),
    };
    let (radix, digits) = int_body(body)?;
    let u = u128::from_str_radix(&digits, radix).ok()?;
    if neg {
        if u > 1u128 << 63 {
            return None;
        }
        Some((u as i128).wrapping_neg() as i64)
    } else {
        i64::try_from(u).ok()
    }
}

fn int_body(s: &str) -> Option<(u32, String)> {
    let b = s.as_bytes();
    let (radix, body, prefixed) = match (b.first(), b.get(1)) {
        (Some(b'0'), Some(b'x' | b'X')) => (16, s.get(2..)?, true),
        (Some(b'0'), Some(b'o' | b'O')) => (8, s.get(2..)?, true),
        (Some(b'0'), Some(b'b' | b'B')) => (2, s.get(2..)?, true),
        (Some(b'0'), Some(_)) => (8, s.get(1..)?, true),
        _ => (10, s, false),
    };
    // Underscores only between digits (or after a base prefix).
    if body.is_empty() || body.ends_with('_') || body.contains("__") || (!prefixed && body.starts_with('_')) {
        return None;
    }
    if body.starts_with('_') && radix == 8 && !s.starts_with("0o") && !s.starts_with("0O") {
        return None;
    }
    let digits: String = body.chars().filter(|&c| c != '_').collect();
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    Some((radix, digits))
}

/// `strconv.ParseFloat(s, 64)` for decimal and hex floats with underscores.
pub(crate) fn parse_float(s: &str) -> Option<f64> {
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..)?),
        Some(b'+') => (false, s.get(1..)?),
        _ => (false, s),
    };
    if body.contains('_') {
        // Underscores are allowed only with a base prefix in ParseFloat.
        if !(body.starts_with("0x") || body.starts_with("0X")) {
            return None;
        }
    }
    let lower = body.to_ascii_lowercase();
    let v = if let Some(hex) = lower.strip_prefix("0x") {
        parse_hex_float(&hex.replace('_', ""))?
    } else {
        if lower == "inf" || lower == "infinity" {
            f64::INFINITY
        } else if lower == "nan" {
            f64::NAN
        } else {
            if !lower.bytes().all(|c| c.is_ascii_digit() || c == b'.' || c == b'e' || c == b'+' || c == b'-') {
                return None;
            }
            lower.parse::<f64>().ok()?
        }
    };
    Some(if neg { -v } else { v })
}

fn parse_hex_float(s: &str) -> Option<f64> {
    let (mant, exp) = {
        let i = s.find('p')?;
        (s.get(..i)?, s.get(i + 1..)?.parse::<i32>().ok()?)
    };
    let (int, frac) = match mant.find('.') {
        Some(i) => (mant.get(..i)?, mant.get(i + 1..)?),
        None => (mant, ""),
    };
    if int.is_empty() && frac.is_empty() {
        return None;
    }
    let mut v = 0f64;
    for c in int.chars() {
        v = v * 16.0 + f64::from(c.to_digit(16)?);
    }
    let mut scale = 1.0 / 16.0;
    for c in frac.chars() {
        v += f64::from(c.to_digit(16)?) * scale;
        scale /= 16.0;
    }
    Some(v * 2f64.powi(exp))
}
