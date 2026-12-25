//! The Handlebars engine.
//!
//! [`parse`] turns a template into a flat list of nodes in one pass: a
//! block is followed by the nodes of its two branches, so rendering walks
//! ranges of the list and follows no pointers. [`render`] keeps its scopes
//! on the call stack and its few buffers in [`Scratch`].

mod parse;
mod render;
mod space;

use crate::{Data, Error};
use core::ops::Range;

pub(crate) use render::Scratch;

/// Blocks and parentheses may nest this deep.
const MAX_NESTING: usize = 64;

/// A parsed Handlebars template.
#[derive(Debug, Clone)]
pub struct Handlebars {
    src: Box<str>,
    nodes: Vec<Node>,
    calls: Vec<Call>,
    args: Vec<Arg>,
    paths: Vec<Path>,
}

#[derive(Debug, Clone)]
enum Node {
    /// A piece of the source, as it is.
    Text { start: u32, end: u32 },
    /// `{{x}}`, or `{{{x}}}` when `raw`.
    Print { call: u32, raw: bool },
    /// The nodes up to `middle` are the first branch, those from there to
    /// `end` the second.
    Block(Block),
    /// `{{> x}}`: there are none to include.
    Partial,
}

#[derive(Debug, Clone)]
struct Block {
    call: u32,
    middle: u32,
    end: u32,
    /// `{{^x}}`: the first branch is the one for a falsy `x`.
    inverted: bool,
    /// `as |item index|`.
    names: [Option<Box<str>>; 2],
}

/// A path or a helper, applied to arguments.
#[derive(Debug, Clone)]
struct Call {
    head: Head,
    /// Positional arguments, in `Handlebars::args`.
    args: Range<u32>,
    /// Named arguments, in `Handlebars::args`.
    named: Range<u32>,
    /// Which of them is `includeZero`.
    include_zero: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
enum Head {
    Path(u32),
    Helper(Helper),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Helper {
    If,
    Unless,
    With,
    Each,
    Lookup,
    Equal,
    Log,
}

impl Helper {
    fn named(name: &str) -> Option<Helper> {
        Some(match name {
            "if" => Helper::If,
            "unless" => Helper::Unless,
            "with" => Helper::With,
            "each" => Helper::Each,
            "lookup" => Helper::Lookup,
            "equal" => Helper::Equal,
            "log" => Helper::Log,
            _ => return None,
        })
    }

    fn arity(self) -> usize {
        if matches!(self, Helper::Lookup | Helper::Equal) { 2 } else { 1 }
    }
}

#[derive(Debug, Clone)]
enum Arg {
    Path(u32),
    Str(Box<str>),
    Int(i64),
    Num(f64),
    Bool(bool),
    Call(u32),
}

#[derive(Debug, Clone)]
struct Path {
    root: Root,
    /// How many `../` it starts with.
    up: u32,
    /// Its first name is one an enclosing block may have bound.
    bound: bool,
    keys: Box<[Key]>,
}

/// Where a path starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Root {
    /// The current context, or one around it.
    Context,
    /// A literal in the place of a path: a field of the current context only.
    Literal,
    /// `@name`.
    Var(Var),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Var {
    Root,
    Index,
    Key,
    First,
    Last,
    Unknown,
}

/// A member name, or an array index.
#[derive(Debug, Clone)]
struct Key {
    name: Box<str>,
    index: Index,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Index {
    NotOne,
    Negative,
    At(usize),
}

impl Index {
    fn of(name: &str) -> Index {
        match name.parse::<i64>() {
            Ok(n) => usize::try_from(n).map_or(Index::Negative, Index::At),
            Err(_) => Index::NotOne,
        }
    }
}

impl Handlebars {
    /// Parse a template.
    pub fn parse(src: &str) -> Result<Handlebars, Error> {
        parse::parse(src)
    }

    /// Render with `data`, appending to `out`. With `html` false, data
    /// strings are written as they are (panmail's plain-text mode, used for
    /// subjects and text bodies); with `html` true they are HTML-escaped.
    /// On error nothing is appended.
    pub fn render(
        &self,
        data: &Data,
        html: bool,
        out: &mut Vec<u8>,
        scratch: &mut crate::Scratch,
    ) -> Result<(), Error> {
        let start = out.len();
        let done = render::render(self, data, html, out, &mut scratch.handlebars);
        if done.is_err() {
            out.truncate(start);
        }
        done
    }

    /// Render into a new string.
    pub fn render_to_string(&self, data: &Data, html: bool) -> Result<String, Error> {
        let mut out = Vec::new();
        self.render(data, html, &mut out, &mut crate::Scratch::new())?;
        Ok(crate::into_string(out))
    }
}
