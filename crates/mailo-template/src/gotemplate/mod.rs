//! Templates in the language of Go's `text/template` and `html/template`.
//!
//! [`parse`] turns source into a flat list of nodes, [`escape`] works out where
//! in an HTML page each value lands, and [`run`] walks the nodes.

mod builtins;
mod contexts;
mod escape;
mod escapers;
mod lex;
mod parse;
mod printf;
mod run;
mod show;
pub(crate) mod text;
mod value;

use std::borrow::Cow;
use std::sync::Arc;

use crate::{Data, Error, Scratch as Buffers};
use escapers::Escaper;
pub(crate) use run::Scratch;

/// What a template prints as itself, or calls, is called this.
const ROOT: &str = "tpl";

/// A place in [`Program::text`], or in one of the tables of a [`Program`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Span {
    start: u32,
    end: u32,
}

impl Span {
    fn new(start: usize, end: usize) -> Span {
        // The parser refuses source, and tables, that do not fit.
        Span { start: start as u32, end: end as u32 }
    }

    fn of<T>(self, table: &[T]) -> &[T] {
        table.get(self.start as usize..self.end as usize).unwrap_or_default()
    }

    fn len(self) -> usize {
        self.end.saturating_sub(self.start) as usize
    }
}

/// Stands for "no such thing" where an index goes.
const NONE: u32 = u32::MAX;

/// A parsed template. Nodes refer to each other, and to the other tables, by
/// index.
#[derive(Default)]
struct Program {
    /// The source, then the text that parsing and escaping made.
    text: Vec<u8>,
    source: u32,
    nodes: Vec<Node>,
    pipes: Vec<Pipe>,
    /// Ranges of `operands`.
    commands: Vec<Span>,
    operands: Vec<Operand>,
    /// The names in `.a.b`.
    fields: Vec<Span>,
    variables: Vec<Variable>,
    calls: Vec<Call>,
    definitions: Vec<Definition>,
    functions: Vec<(Box<str>, Function)>,
    html: bool,
}

/// A template that has a name.
#[derive(Debug, Clone, Copy)]
struct Definition {
    name: Span,
    /// Where its nodes start; they end with a [`Node::Return`].
    first: u32,
    /// How messages call it: the name, and in HTML the context it is for.
    label: Span,
    /// Whether another definition may take its place.
    empty: bool,
    /// Where it starts in the source.
    start: u32,
}

#[derive(Debug, Clone, Copy)]
enum Node {
    Text(Span),
    /// A pipe whose value is printed, through the escapers.
    Print {
        pipe: u32,
        escapers: Escapers,
    },
    /// A pipe that sets variables.
    Set(u32),
    /// `no` is where to go on when the value is not true.
    If {
        pipe: u32,
        no: u32,
    },
    With {
        pipe: u32,
        no: u32,
    },
    Range {
        pipe: u32,
        no: u32,
    },
    /// The end of the first branch; `end` is the block's [`Node::End`].
    Else {
        kind: Block,
        end: u32,
    },
    /// The end of a block.
    End,
    Break {
        pos: u32,
    },
    Continue {
        pos: u32,
    },
    /// `{{break}}` in the second branch of a `range`, where all it ends is
    /// that branch and so many `with` blocks in it.
    Leave {
        blocks: u32,
        end: u32,
    },
    Call(u32),
    Return,
}

impl Node {
    /// The node, when the list that it is in starts `by` further on. That wraps
    /// around, to move it back.
    fn moved(self, by: u32) -> Node {
        match self {
            Node::If { pipe, no } => Node::If { pipe, no: no.wrapping_add(by) },
            Node::With { pipe, no } => Node::With { pipe, no: no.wrapping_add(by) },
            Node::Range { pipe, no } => Node::Range { pipe, no: no.wrapping_add(by) },
            Node::Else { kind, end } => Node::Else { kind, end: end.wrapping_add(by) },
            Node::Leave { blocks, end } => Node::Leave { blocks, end: end.wrapping_add(by) },
            node => node,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Block {
    If,
    With,
    Range,
}

/// Up to three escapers in a row, with the `html` or `urlquery` that the
/// author wrote among them.
type Escapers = [Option<Escaper>; 4];

/// `{{template "name" pipe}}`.
#[derive(Debug, Clone, Copy)]
struct Call {
    name: Span,
    pipe: Option<u32>,
    pos: u32,
    /// The definition, or [`NONE`].
    target: u32,
}

#[derive(Debug, Clone, Copy)]
struct Pipe {
    pos: u32,
    /// The variables it sets.
    variables: Span,
    /// Whether they exist already.
    assigns: bool,
    commands: Span,
}

#[derive(Debug, Clone, Copy)]
struct Variable {
    name: Span,
    /// Its place among the variables, or [`NONE`] if it is not set when this
    /// is reached.
    slot: u32,
}

#[derive(Debug, Clone, Copy)]
struct Operand {
    pos: u32,
    term: Term,
}

/// `fields` are names looked up in the value, one in the other.
#[derive(Debug, Clone, Copy)]
enum Term {
    Dot,
    Nil,
    Bool(bool),
    Number {
        value: Number,
        source: Span,
    },
    /// `value` is what `source`, which has quotes, stands for.
    Str {
        value: Span,
        source: Span,
    },
    Field {
        fields: Span,
    },
    Variable {
        variable: Variable,
        fields: Span,
    },
    Function {
        function: Called,
        name: Span,
        fields: Span,
    },
    Pipe {
        pipe: u32,
        fields: Span,
    },
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Number {
    Int(i64),
    /// A whole number that `Int` cannot hold.
    TooBig,
    Float(f64),
    Complex(f64, f64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Called {
    Builtin(builtins::Builtin),
    /// An index into [`Program::functions`].
    Custom(u32),
}

impl Program {
    fn bytes(&self, span: Span) -> &[u8] {
        span.of(&self.text)
    }

    /// A name from the source.
    fn name(&self, span: Span) -> &str {
        core::str::from_utf8(self.bytes(span)).unwrap_or_default()
    }

    /// The definition called `name`, or [`NONE`].
    fn definition(&self, name: &[u8]) -> u32 {
        self.definitions.iter().position(|d| self.bytes(d.name) == name).map_or(NONE, |index| index as u32)
    }

    fn add_text(&mut self, text: &[u8]) -> Span {
        let start = self.text.len();
        self.text.extend_from_slice(text);
        Span::new(start, self.text.len())
    }

    /// The line and column of a place in the source.
    fn position(&self, pos: u32) -> (usize, usize) {
        let before = self.text.get(..pos as usize).unwrap_or_default();
        let line = 1 + before.iter().filter(|b| **b == b'\n').count();
        let column = before.iter().rev().take_while(|b| **b != b'\n').count();
        (line, column)
    }
}

/// A function that templates can call: it gets the arguments, and returns a
/// value or what went wrong.
type Function = Arc<dyn Fn(&[Cow<'_, Data>]) -> Result<Data, String> + Send + Sync>;

/// Functions of your own for [`GoTemplate`]s to call, as Go's `FuncMap`.
///
/// ```
/// use mailo_template::{Data, Functions, GoTemplate, Scratch};
///
/// let mut functions = Functions::new();
/// functions.add("upper", |args| match args {
///     [text] => match text.as_ref() {
///         Data::Str(text) => Ok(Data::Str(text.to_uppercase())),
///         _ => Err("upper needs text".to_owned()),
///     },
///     _ => Err("upper takes one argument".to_owned()),
/// });
/// let template = GoTemplate::parse_text_with("Hi {{upper .name}}", &functions)?;
/// let mut out = Vec::new();
/// template.execute(&Data::from_json(r#"{"name":"Ana"}"#)?, &mut out, &mut Scratch::new())?;
/// assert_eq!(out, b"Hi ANA");
/// # Ok::<(), mailo_template::Error>(())
/// ```
#[derive(Clone, Default)]
pub struct Functions {
    list: Vec<(Box<str>, Function)>,
}

impl Functions {
    /// No functions.
    pub fn new() -> Functions {
        Functions::default()
    }

    /// Let templates call `function` by `name`, instead of any function that
    /// had the name, built in or not. The error it returns becomes part of
    /// the message of the failed render.
    pub fn add(
        &mut self,
        name: &str,
        function: impl Fn(&[Cow<'_, Data>]) -> Result<Data, String> + Send + Sync + 'static,
    ) -> &mut Functions {
        self.list.retain(|(known, _)| **known != *name);
        self.list.push((Box::from(name), Arc::new(function)));
        self
    }
}

impl core::fmt::Debug for Functions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_set().entries(self.list.iter().map(|(name, _)| name)).finish()
    }
}

/// A parsed template in the language of Go's `text/template`, or of
/// `html/template`, which escapes each value for the place in the page where
/// it lands.
///
/// Templates can call the functions that Go has built in, panmail's
/// `formatDate` and `inZone`, and [`Functions`] of your own.
pub struct GoTemplate {
    program: Program,
    /// Why values cannot be escaped, which Go tells when it renders.
    broken: Option<String>,
}

impl core::fmt::Debug for GoTemplate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let source = self.program.text.get(..self.program.source as usize).unwrap_or_default();
        f.debug_struct("GoTemplate")
            .field("html", &self.program.html)
            .field("source", &String::from_utf8_lossy(source))
            .finish()
    }
}

impl GoTemplate {
    /// Parse a template for plain text.
    pub fn parse_text(src: &str) -> Result<GoTemplate, Error> {
        GoTemplate::parse(src, false, &Functions::new())
    }

    /// Parse a template for HTML, whose values will be escaped.
    pub fn parse_html(src: &str) -> Result<GoTemplate, Error> {
        GoTemplate::parse(src, true, &Functions::new())
    }

    /// [`GoTemplate::parse_text`], with functions of your own.
    pub fn parse_text_with(src: &str, functions: &Functions) -> Result<GoTemplate, Error> {
        GoTemplate::parse(src, false, functions)
    }

    /// [`GoTemplate::parse_html`], with functions of your own. What they
    /// return is escaped like any other value.
    pub fn parse_html_with(src: &str, functions: &Functions) -> Result<GoTemplate, Error> {
        GoTemplate::parse(src, true, functions)
    }

    fn parse(src: &str, html: bool, functions: &Functions) -> Result<GoTemplate, Error> {
        let mut program = parse::parse(src, functions).map_err(Error::Parse)?;
        program.html = html;
        let broken = if html { escape::escape(&mut program).err() } else { None };
        Ok(GoTemplate { program, broken })
    }

    /// Render with `data`, appending to `out`. A failed render leaves `out`
    /// as it was.
    pub fn execute(&self, data: &Data, out: &mut Vec<u8>, scratch: &mut Buffers) -> Result<(), Error> {
        if let Some(message) = &self.broken {
            return Err(Error::Render(message.clone()));
        }
        let start = out.len();
        run::run(&self.program, data, out, &mut scratch.go).map_err(|message| {
            out.truncate(start);
            Error::Render(message)
        })
    }
}
