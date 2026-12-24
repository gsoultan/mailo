//! The parsed template, following raymond's `ast` package.

/// Whitespace control flags of a statement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Strip {
    pub open: bool,
    pub close: bool,
    pub open_standalone: bool,
    pub close_standalone: bool,
    pub inline_standalone: bool,
}

impl Strip {
    /// From the opening and closing token texts (`{{~` / `~}}`).
    pub fn new(open: &str, close: &str) -> Strip {
        Strip {
            open: open.len() > 2 && open.as_bytes().get(2) == Some(&b'~'),
            close: close.len() > 2 && close.as_bytes().get(close.len() - 3) == Some(&b'~'),
            ..Strip::default()
        }
    }

    pub fn for_str(s: &str) -> Strip {
        Strip::new(s, s)
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Program {
    pub body: Vec<Stmt>,
    pub block_params: Vec<Box<str>>,
    pub chained: bool,
    pub strip: Option<Strip>,
}

#[derive(Debug, Clone)]
pub(crate) enum Stmt {
    Content(Content),
    Mustache(Mustache),
    Block(Box<Block>),
    Partial(Partial),
    Comment(Strip),
}

/// Literal text: the current value is `source[start..end]`, after
/// whitespace control; `orig_*` is the text as written.
#[derive(Debug, Clone)]
pub(crate) struct Content {
    pub start: usize,
    pub end: usize,
    pub orig_start: usize,
    pub orig_end: usize,
    pub left_stripped: bool,
    pub right_stripped: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct Mustache {
    pub expr: Expr,
    pub unescaped: bool,
    pub strip: Strip,
}

#[derive(Debug, Clone)]
pub(crate) struct Block {
    pub expr: Expr,
    pub program: Option<Program>,
    pub inverse: Option<Program>,
    pub open_strip: Option<Strip>,
    pub inverse_strip: Option<Strip>,
    pub close_strip: Option<Strip>,
}

#[derive(Debug, Clone)]
pub(crate) struct Partial {
    pub name: Param,
    // Kept as raymond parses them; rendering fails before it would read them.
    #[allow(dead_code)]
    pub params: Vec<Param>,
    #[allow(dead_code)]
    pub hash: Option<Hash>,
    pub strip: Strip,
    pub indent: (usize, usize),
}

#[derive(Debug, Clone)]
pub(crate) struct Expr {
    /// The built-in helper this expression calls, resolved when parsed.
    pub helper: Option<Helper>,
    pub path: Param,
    pub params: Vec<Param>,
    pub hash: Option<Hash>,
}

/// `key=value` pairs.
pub(crate) type Hash = Vec<(Box<str>, Param)>;

#[derive(Debug, Clone)]
pub(crate) enum Param {
    Path(Path),
    Str(Box<str>),
    Num { value: f64, is_int: bool },
    Bool(bool),
    Sub(Box<Expr>),
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Path {
    pub data: bool,
    pub parts: Vec<Box<str>>,
    pub depth: usize,
    pub scoped: bool,
    pub original: String,
}

impl Path {
    pub fn part(&mut self, part: &str) {
        self.original.push_str(part);
        match part {
            ".." => {
                self.depth += 1;
                self.scoped = true;
            }
            "." | "this" => self.scoped = true,
            _ => self.parts.push(Box::from(part)),
        }
    }

    pub fn is_data_root(&self) -> bool {
        self.data && self.parts.first().is_some_and(|p| &**p == "root")
    }
}

/// raymond's built-in helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Helper {
    If,
    Unless,
    With,
    Each,
    Log,
    Lookup,
    Equal,
}

impl Helper {
    pub fn from_name(name: &str) -> Option<Helper> {
        Some(match name {
            "if" => Helper::If,
            "unless" => Helper::Unless,
            "with" => Helper::With,
            "each" => Helper::Each,
            "log" => Helper::Log,
            "lookup" => Helper::Lookup,
            "equal" => Helper::Equal,
            _ => return None,
        })
    }

    pub fn arity_error(self) -> &'static str {
        match self {
            Helper::If => "helper 'if' takes one argument",
            Helper::Unless => "helper 'unless' takes one argument",
            Helper::With => "helper 'with' takes one argument",
            Helper::Each => "helper 'each' takes one argument",
            Helper::Log => "helper 'log' takes one argument",
            Helper::Lookup => "helper 'lookup' takes two arguments",
            Helper::Equal => "helper 'equal' takes two arguments",
        }
    }

    /// Parameters the helper takes, besides its options.
    pub fn arity(self) -> usize {
        match self {
            Helper::Lookup | Helper::Equal => 2,
            _ => 1,
        }
    }
}

impl Expr {
    /// The helper name, if this expression could call one.
    pub fn helper_name(&self) -> Option<&str> {
        match &self.path {
            Param::Path(p) if !p.data && p.parts.len() == 1 && p.depth == 0 && !p.scoped => {
                p.parts.first().map(|s| &**s)
            }
            _ => None,
        }
    }
}

/// raymond's `HelperNameStr`: the path as written (brackets removed) or
/// the literal's text.
pub(crate) fn helper_name_str(p: &Param) -> Option<String> {
    match p {
        Param::Path(path) => {
            let o = path.original.as_str();
            Some(o.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(o).to_owned())
        }
        _ => literal_str(p),
    }
}

/// raymond's `LiteralStr`.
pub(crate) fn literal_str(p: &Param) -> Option<String> {
    match p {
        Param::Str(s) => Some(s.to_string()),
        Param::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
        Param::Num { value, is_int } => {
            Some(if *is_int { format!("{value:.0}") } else { crate::value::go_float_f(*value) })
        }
        _ => None,
    }
}
