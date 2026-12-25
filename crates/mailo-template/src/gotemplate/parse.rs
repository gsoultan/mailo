//! Tokens to nodes.

use std::collections::HashMap;

use super::builtins::Builtin;
use super::lex::{Kind, Lexer, Token};
use super::text::{quote, quote_bytes, unquote};
use super::{
    Block, Call, Called, Definition, Functions, NONE, Node, Number, Operand, Pipe, Program, ROOT, Span, Term, Variable,
};

/// How messages call what a `{{block}}` has in it.
const BLOCK: &str = "block clause";

type Result<T> = core::result::Result<T, String>;

/// Blocks within blocks, and parentheses within parentheses.
const MAX_NESTING: usize = 100;

pub(super) fn parse(src: &str, functions: &Functions) -> Result<Program> {
    // Leaves room for what is added to the text and the tables.
    if src.len() > 1 << 28 {
        return Err("template is too long".to_owned());
    }
    let program = Program {
        text: src.as_bytes().to_vec(),
        source: src.len() as u32,
        functions: functions.list.clone(),
        ..Program::default()
    };
    let mut parser = Parser {
        src,
        lexer: Lexer::new(src),
        program,
        action_line: 0,
        variables: Vec::new(),
        open: Vec::new(),
        finished: Vec::new(),
        names: HashMap::new(),
        parens: 0,
        operands: Vec::new(),
        commands: Vec::new(),
    };
    parser.source()?;
    let mut program = parser.program;
    program.nodes = parser.finished;
    for index in 0..program.calls.len() {
        let target = program.calls.get(index).and_then(|call| parser.names.get(program.bytes(call.name)));
        if let Some(call) = program.calls.get_mut(index) {
            call.target = target.copied().unwrap_or(NONE);
        }
    }
    Ok(program)
}

struct Parser<'s> {
    src: &'s str,
    lexer: Lexer<'s>,
    program: Program,
    /// The line of the last `{{`, or 0 where messages do not have it.
    action_line: u32,
    /// The variables that can be used here.
    variables: Vec<Known>,
    /// What this is in, up to where the source starts.
    open: Vec<Open>,
    /// The definitions by name.
    names: HashMap<Box<[u8]>, u32>,
    /// The nodes of the definitions that are finished.
    finished: Vec<Node>,
    parens: usize,
    /// The parts of commands and pipes that are not finished.
    operands: Vec<Operand>,
    commands: Vec<Span>,
}

#[derive(Clone, Copy)]
struct Known {
    name: Span,
    /// Not while the pipe that sets it is being parsed.
    ready: bool,
}

/// `$` is not looked for by name, so it does without one.
const ROOT_VARIABLE: Known = Known { name: Span { start: 0, end: 0 }, ready: true };

/// Something whose `{{end}}` has not come.
enum Open {
    Block {
        kind: Block,
        /// Its first node.
        start: usize,
        /// Its `{{else}}`, when that has come.
        middle: Option<usize>,
        /// Whether it is an `{{else if}}`, which ends with the block it is in.
        chained: bool,
        /// How many variables there were before it, and with those of its
        /// pipe.
        variables: usize,
        with_pipe: usize,
    },
    /// A definition, and what was being parsed when it came.
    Definition { name: Span, context: &'static str, line: u32, start: u32, nodes: Vec<Node>, variables: Vec<Known> },
}

impl Parser<'_> {
    fn fail<T>(&self, message: impl core::fmt::Display) -> Result<T> {
        Err(format!("template: {ROOT}:{}: {message}", self.lexer.line))
    }

    fn unexpected<T>(&self, token: Token, context: &str) -> Result<T> {
        let text = self.program.name(token.at);
        match token.kind {
            Kind::Error => match self.action_line {
                0 => self.fail(&self.lexer.error),
                line if line == token.line => self.fail(&self.lexer.error),
                line => {
                    let joint = if self.lexer.error.ends_with(" action") { "" } else { " in action" };
                    self.fail(format!("{}{joint} started at {ROOT}:{line}", self.lexer.error))
                }
            },
            Kind::Finish => self.fail("unexpected EOF"),
            kind if kind.is_keyword() => self.fail(format!("unexpected <{text}> in {context}")),
            _ => {
                let short = text.char_indices().nth(10).and_then(|(at, _)| text.get(..at));
                match short {
                    Some(short) => self.fail(format!("unexpected {}... in {context}", quote(short))),
                    None => self.fail(format!("unexpected {} in {context}", quote(text))),
                }
            }
        }
    }

    fn close(&mut self, context: &str) -> Result<()> {
        let token = self.lexer.next_solid();
        if token.kind == Kind::Close { Ok(()) } else { self.unexpected(token, context) }
    }

    fn node(&mut self, node: Node) {
        self.program.nodes.push(node);
    }

    fn source(&mut self) -> Result<()> {
        self.variables = vec![ROOT_VARIABLE];
        loop {
            let token = self.lexer.next();
            match token.kind {
                Kind::Text => self.node(Node::Text(token.at)),
                Kind::Open => {
                    self.action_line = token.line;
                    let starts = matches!(self.lexer.peek_solid().kind, Kind::If | Kind::With | Kind::Range);
                    self.action()?;
                    if !starts {
                        self.action_line = 0;
                    }
                }
                Kind::Finish if self.open.is_empty() => break,
                _ => return self.unexpected(token, "input"),
            }
        }
        let name = self.program.add_text(ROOT.as_bytes());
        self.define(name, 0)
    }

    /// What follows a `{{`.
    fn action(&mut self) -> Result<()> {
        let token = self.lexer.peek_solid();
        if !token.kind.is_keyword()
            || matches!(token.kind, Kind::Dot | Kind::Nil)
            || (token.kind == Kind::Define && !self.open.is_empty())
        {
            let pipe = self.pipeline("command", Kind::Close)?;
            let sets = self.program.pipes.get(pipe as usize).is_some_and(|pipe| pipe.variables.len() > 0);
            self.node(if sets { Node::Set(pipe) } else { Node::Print { pipe, escapers: [None; 4] } });
            return Ok(());
        }
        self.lexer.next();
        match token.kind {
            Kind::Define => {
                self.action_line = 0;
                let context = "define clause";
                let name = self.template_name(context)?;
                let name = self.string(name)?;
                self.close(context)?;
                self.definition(name, context)
            }
            Kind::Block => {
                let context = BLOCK;
                let name = self.template_name(context)?;
                let pipe = self.pipeline(context, Kind::Close)?;
                let name = self.call(name, Some(pipe))?;
                self.definition(name, context)
            }
            Kind::Template => {
                let context = "template clause";
                let name = self.template_name(context)?;
                let pipe = if self.lexer.peek_solid().kind == Kind::Close {
                    self.lexer.next();
                    None
                } else {
                    Some(self.pipeline(context, Kind::Close)?)
                };
                self.call(name, pipe).map(|_| ())
            }
            Kind::If => self.block(Block::If, false),
            Kind::With => self.block(Block::With, false),
            Kind::Range => self.block(Block::Range, false),
            Kind::Else => self.otherwise(),
            Kind::End => self.end(),
            Kind::Break => self.leave("{{break}}", Node::Break { pos: token.at.start }),
            _ => self.leave("{{continue}}", Node::Continue { pos: token.at.start }),
        }
    }

    fn template_name(&mut self, context: &str) -> Result<Token> {
        let token = self.lexer.next_solid();
        match token.kind {
            Kind::String | Kind::RawString => Ok(token),
            _ => self.unexpected(token, context),
        }
    }

    /// The value of a string or character constant.
    fn string(&mut self, token: Token) -> Result<Span> {
        let inner = Span { start: token.at.start + 1, end: token.at.end - 1 };
        let text = self.src.get(inner.start as usize..inner.end as usize).unwrap_or_default();
        if token.kind == Kind::RawString && text.contains('\r') {
            return Ok(self.program.add_text(text.replace('\r', "").as_bytes()));
        }
        if token.kind == Kind::RawString || !text.contains('\\') {
            return Ok(inner);
        }
        let start = self.program.text.len();
        match unquote(text, '"', &mut self.program.text) {
            Some(()) => Ok(Span::new(start, self.program.text.len())),
            None => self.fail("invalid syntax"),
        }
    }

    fn open(&mut self, open: Open) -> Result<()> {
        if self.open.len() >= MAX_NESTING {
            return self.fail("template nests too deeply");
        }
        self.open.push(open);
        Ok(())
    }

    fn definition(&mut self, name: Span, context: &'static str) -> Result<()> {
        let nodes = core::mem::take(&mut self.program.nodes);
        let variables = core::mem::replace(&mut self.variables, vec![ROOT_VARIABLE]);
        let (line, start) = (self.lexer.line, self.lexer.at());
        self.open(Open::Definition { name, context, line, start, nodes, variables })
    }

    fn block(&mut self, kind: Block, chained: bool) -> Result<()> {
        let variables = self.variables.len();
        let context = match kind {
            Block::If => "if",
            Block::With => "with",
            Block::Range => "range",
        };
        let pipe = self.pipeline(context, Kind::Close)?;
        let start = self.program.nodes.len();
        self.node(match kind {
            Block::If => Node::If { pipe, no: NONE },
            Block::With => Node::With { pipe, no: NONE },
            Block::Range => Node::Range { pipe, no: NONE },
        });
        let with_pipe = self.variables.len();
        self.open(Open::Block { kind, start, middle: None, chained, variables, with_pipe })
    }

    fn otherwise(&mut self) -> Result<()> {
        let next = self.lexer.peek_solid();
        let chains = matches!(next.kind, Kind::If | Kind::With);
        if !chains {
            self.close("else")?;
        }
        let at = self.program.nodes.len();
        let kind = match self.open.last_mut() {
            Some(Open::Block { kind, middle: middle @ None, with_pipe, .. }) => {
                *middle = Some(at);
                // Those of the first branch can be named here, but are not set.
                for known in self.variables.iter_mut().skip(*with_pipe) {
                    known.ready = false;
                }
                *kind
            }
            Some(Open::Block { .. }) => return self.fail("expected end; found {{else}}"),
            Some(Open::Definition { context, line, .. }) => {
                let context = *context;
                if context == BLOCK {
                    // Go tells where that starts.
                    self.lexer.line = *line;
                }
                return self.fail(format!("unexpected {{{{else}}}} in {context}"));
            }
            None => return self.fail("unexpected {{else}}"),
        };
        self.node(Node::Else { kind, end: NONE });
        if !chains {
            return Ok(());
        }
        self.action_line = 0;
        let next = self.lexer.next_solid();
        if !matches!((kind, next.kind), (Block::If, Kind::If) | (Block::With, Kind::With)) {
            return self.unexpected(next, "input");
        }
        self.block(kind, true)
    }

    fn end(&mut self) -> Result<()> {
        self.close("end")?;
        loop {
            match self.open.pop() {
                None => return self.fail("unexpected {{end}}"),
                Some(Open::Definition { name, start, nodes, variables, .. }) => {
                    self.define(name, start)?;
                    self.program.nodes = nodes;
                    self.variables = variables;
                    return Ok(());
                }
                Some(Open::Block { kind, start, middle, chained, variables, .. }) => {
                    self.end_block(kind, start, middle, variables);
                    if !chained {
                        return Ok(());
                    }
                }
            }
        }
    }

    fn end_block(&mut self, kind: Block, start: usize, middle: Option<usize>, variables: usize) {
        self.variables.truncate(variables);
        let middle = middle.or_else(|| {
            // The end of a round, or of a `with`, needs a node.
            (kind != Block::If).then(|| {
                self.node(Node::Else { kind, end: NONE });
                self.program.nodes.len() - 1
            })
        });
        let last = self.program.nodes.len() as u32;
        self.node(Node::End);
        if kind == Block::Range {
            for node in self.program.nodes.iter_mut().skip(middle.unwrap_or(start)) {
                match node {
                    Node::Leave { end, .. } if *end == NONE => *end = last,
                    _ => {}
                }
            }
        }
        if let Some(Node::Else { end, .. }) = middle.and_then(|middle| self.program.nodes.get_mut(middle)) {
            *end = last;
        }
        if let Some(Node::If { no, .. } | Node::With { no, .. } | Node::Range { no, .. }) =
            self.program.nodes.get_mut(start)
        {
            *no = middle.map_or(last, |middle| middle as u32 + 1);
        }
    }

    fn leave(&mut self, what: &str, node: Node) -> Result<()> {
        self.close(what)?;
        // The nearest `range`, if this is in its second branch, and the `with`
        // blocks up to it.
        let (mut second, mut blocks) = (false, 0);
        for open in self.open.iter().rev() {
            match open {
                Open::Definition { .. } => break,
                Open::Block { kind: Block::Range, middle: None, .. } => {
                    let breaks = matches!(node, Node::Break { .. });
                    self.node(if breaks && second { Node::Leave { blocks, end: NONE } } else { node });
                    return Ok(());
                }
                Open::Block { kind: Block::Range, .. } => second = true,
                Open::Block { kind: Block::With, middle: None, .. } if !second => blocks += 1,
                Open::Block { .. } => {}
            }
        }
        self.fail(format!("{what} outside {{{{range}}}}"))
    }

    /// Give the nodes so far a name.
    fn define(&mut self, name: Span, start: u32) -> Result<()> {
        let nodes = core::mem::take(&mut self.program.nodes);
        let program = &mut self.program;
        let blank = |text: Span| program.bytes(text).iter().all(u8::is_ascii_whitespace);
        let empty = nodes.iter().all(|node| matches!(node, Node::Text(text) if blank(*text)));
        let next = program.definitions.len() as u32;
        let known = *self.names.entry(Box::from(program.bytes(name))).or_insert(next);
        let known = program.definitions.get_mut(known as usize);
        if known.as_ref().is_some_and(|known| !known.empty) {
            if empty {
                return Ok(());
            }
            let name = quote_bytes(self.program.bytes(name));
            return self.fail(format!("template: multiple definition of template {name}"));
        }
        let first = self.finished.len() as u32;
        let definition = Definition { name, label: name, first, empty, start };
        match known {
            Some(known) => *known = definition,
            None => program.definitions.push(definition),
        }
        self.finished.extend(nodes.into_iter().map(|node| node.moved(first)));
        self.finished.push(Node::Return);
        Ok(())
    }

    fn call(&mut self, name: Token, pipe: Option<u32>) -> Result<Span> {
        let pos = name.at.start;
        let name = self.string(name)?;
        let call = self.program.calls.len() as u32;
        self.program.calls.push(Call { name, pipe, pos, target: NONE });
        self.node(Node::Call(call));
        Ok(name)
    }

    fn slot(&self, name: Span) -> Option<u32> {
        let wanted = self.program.bytes(name);
        if wanted == b"$" {
            return Some(0);
        }
        let named = || self.variables.iter().enumerate().rev().filter(|(_, v)| self.program.bytes(v.name) == wanted);
        let slot = named().find(|(_, known)| known.ready).map(|(slot, _)| slot as u32);
        slot.or_else(|| named().next().map(|_| NONE))
    }

    /// The variables that a pipe sets, if it starts with any. Returns them,
    /// and whether they exist already.
    fn declarations(&mut self, context: &str) -> Result<(Span, bool)> {
        let first = self.program.variables.len();
        let mut assigns = false;
        let mut set: [Option<Span>; 2] = [None; 2];
        let mut count = 0;
        loop {
            let token = self.lexer.peek_solid();
            if token.kind != Kind::Variable {
                break;
            }
            self.lexer.next_solid();
            let after = self.lexer.peek_solid();
            let more = match after.kind {
                Kind::Assign | Kind::Declare => false,
                Kind::Char if self.program.bytes(after.at) == b"," => true,
                _ => {
                    self.lexer.back_to(token);
                    break;
                }
            };
            self.lexer.next_solid();
            assigns = after.kind == Kind::Assign;
            if let Some(place) = set.get_mut(count) {
                *place = Some(token.at);
            }
            count += 1;
            if !more {
                break;
            }
            if context != "range" || count > 1 {
                return self.fail(format!("too many declarations in {context}"));
            }
            if !matches!(self.lexer.peek_solid().kind, Kind::Variable | Kind::Close | Kind::RightParen) {
                return self.fail("range can only initialize variables");
            }
        }
        for name in set.into_iter().flatten() {
            let known = if assigns { self.slot(name).filter(|slot| *slot != NONE) } else { None };
            let slot = match known {
                Some(slot) => slot,
                None => {
                    self.variables.push(Known { name, ready: false });
                    if assigns { NONE } else { self.variables.len() as u32 - 1 }
                }
            };
            self.program.variables.push(Variable { name, slot });
        }
        Ok((Span::new(first, self.program.variables.len()), assigns))
    }

    /// A pipe and the token that ends it.
    fn pipeline(&mut self, context: &str, end: Kind) -> Result<u32> {
        let pos = self.lexer.peek_solid().at.start;
        let known = self.variables.len();
        let (variables, assigns) = self.declarations(context)?;
        let mark = self.commands.len();
        loop {
            let token = self.lexer.peek_solid();
            match token.kind {
                kind if kind == end => {
                    self.lexer.next_solid();
                    break;
                }
                Kind::Bool
                | Kind::CharConstant
                | Kind::Complex
                | Kind::Dot
                | Kind::Field
                | Kind::Word
                | Kind::Number
                | Kind::Nil
                | Kind::RawString
                | Kind::String
                | Kind::Variable
                | Kind::LeftParen => {
                    let command = self.command()?;
                    self.commands.push(command);
                }
                _ => {
                    let token = self.lexer.next_solid();
                    return self.unexpected(token, context);
                }
            }
        }
        if self.commands.len() == mark {
            return self.fail(format!("missing value for {context}"));
        }
        for (stage, command) in self.commands.iter().enumerate().skip(mark + 1) {
            let first = command.of(&self.program.operands).first().map(|operand| operand.term);
            if let Some(Term::Bool(_) | Term::Dot | Term::Nil | Term::Number { .. } | Term::Str { .. }) = first {
                return self.fail(format!("non executable command in pipeline stage {}", stage - mark + 1));
            }
        }
        for known in self.variables.iter_mut().skip(known) {
            known.ready = true;
        }
        let start = self.program.commands.len();
        self.program.commands.extend(self.commands.drain(mark..));
        let commands = Span::new(start, self.program.commands.len());
        self.program.pipes.push(Pipe { pos, variables, assigns, commands });
        Ok(self.program.pipes.len() as u32 - 1)
    }

    fn command(&mut self) -> Result<Span> {
        let mark = self.operands.len();
        loop {
            self.lexer.peek_solid();
            if let Some(operand) = self.operand()? {
                self.operands.push(operand);
            }
            let after = self.lexer.peek();
            match after.kind {
                Kind::Space => continue,
                Kind::Close | Kind::RightParen => {}
                Kind::Pipe => {
                    self.lexer.next();
                }
                _ => {
                    let after = self.lexer.next();
                    return self.unexpected(after, "operand");
                }
            }
            break;
        }
        if self.operands.len() == mark {
            return self.fail("empty command");
        }
        let start = self.program.operands.len();
        self.program.operands.extend(self.operands.drain(mark..));
        Ok(Span::new(start, self.program.operands.len()))
    }

    fn operand(&mut self) -> Result<Option<Operand>> {
        let token = self.lexer.peek_solid();
        let Some(mut operand) = self.term(token)? else { return Ok(None) };
        if self.lexer.peek().kind != Kind::Field {
            return Ok(Some(operand));
        }
        let start = match operand.term {
            Term::Field { fields } => fields.start as usize,
            _ => self.program.fields.len(),
        };
        let pos = self.lexer.peek().at.start;
        while self.lexer.peek().kind == Kind::Field {
            let name = self.lexer.next().at;
            self.program.fields.push(Span { start: name.start + 1, end: name.end });
        }
        let all = Span::new(start, self.program.fields.len());
        match &mut operand.term {
            Term::Field { fields }
            | Term::Variable { fields, .. }
            | Term::Function { fields, .. }
            | Term::Pipe { fields, .. } => {
                *fields = all;
            }
            term => {
                let term = *term;
                let shown = super::show::operand(&self.program, &Operand { pos, term });
                return self.fail(format!("unexpected . after term {}", quote(&shown)));
            }
        }
        operand.pos = pos;
        Ok(Some(operand))
    }

    fn term(&mut self, token: Token) -> Result<Option<Operand>> {
        let none = Span::default();
        let term = match token.kind {
            Kind::Word => {
                self.lexer.next();
                Term::Function { function: self.function(token)?, name: token.at, fields: none }
            }
            Kind::Dot => Term::Dot,
            Kind::Nil => Term::Nil,
            Kind::Variable => {
                self.lexer.next();
                let name = token.at;
                let Some(slot) = self.slot(name) else {
                    return self.fail(format!("undefined variable {}", quote(self.program.name(name))));
                };
                Term::Variable { variable: Variable { name, slot }, fields: none }
            }
            Kind::Field => {
                let first = self.program.fields.len();
                self.program.fields.push(Span { start: token.at.start + 1, end: token.at.end });
                Term::Field { fields: Span::new(first, first + 1) }
            }
            Kind::Bool => Term::Bool(self.program.bytes(token.at) == b"true"),
            Kind::CharConstant | Kind::Complex | Kind::Number => {
                self.lexer.next();
                Term::Number { value: self.number(token)?, source: token.at }
            }
            Kind::LeftParen => {
                self.lexer.next();
                if self.parens >= MAX_NESTING {
                    return self.fail("template nests too deeply");
                }
                self.parens += 1;
                let pipe = self.pipeline("parenthesized pipeline", Kind::RightParen)?;
                self.parens -= 1;
                Term::Pipe { pipe, fields: none }
            }
            Kind::String | Kind::RawString => {
                self.lexer.next();
                Term::Str { value: self.string(token)?, source: token.at }
            }
            _ => return Ok(None),
        };
        if matches!(token.kind, Kind::Dot | Kind::Nil | Kind::Field | Kind::Bool) {
            self.lexer.next();
        }
        Ok(Some(Operand { pos: token.at.start, term }))
    }

    fn function(&self, token: Token) -> Result<Called> {
        let name = self.program.name(token.at);
        if let Some(index) = self.program.functions.iter().position(|(known, _)| **known == *name) {
            return Ok(Called::Custom(index as u32));
        }
        match Builtin::named(name) {
            Some(builtin) => Ok(Called::Builtin(builtin)),
            None => self.fail(format!("function {} not defined", quote(name))),
        }
    }

    fn number(&self, token: Token) -> Result<Number> {
        let text = self.program.name(token.at);
        if token.kind == Kind::CharConstant {
            let inner = text.get(1..text.len() - 1).unwrap_or_default();
            // The first character, which can be written as an escape.
            let mut value = Vec::new();
            let length = (1..=inner.len().min(10)).find(|length| {
                value.clear();
                inner.get(..*length).is_some_and(|first| unquote(first, '\'', &mut value).is_some())
            });
            let c = core::str::from_utf8(&value).ok().and_then(|value| value.chars().next());
            return match (length, c) {
                (Some(length), Some(c)) if length == inner.len() => Ok(Number::Int(u32::from(c).into())),
                (Some(_), Some(_)) => self.fail(format!("malformed character constant: {text}")),
                _ => self.fail("invalid syntax"),
            };
        }
        match read_number(text) {
            Ok(number) => Ok(number),
            Err(_) if token.kind == Kind::Complex => self.fail("syntax error scanning complex number"),
            Err(message) => self.fail(format!("{message}: {}", quote(text))),
        }
    }
}

fn read_number(text: &str) -> core::result::Result<Number, &'static str> {
    const ILLEGAL: &str = "illegal number syntax";
    if let Some(imaginary) = text.strip_suffix('i') {
        // `1+2i`: the sign is not that of an exponent.
        let split = imaginary.char_indices().rev().find(|(at, c)| {
            matches!(c, '+' | '-')
                && !imaginary.get(..*at).unwrap_or_default().ends_with(if is_hex(imaginary) {
                    ['p', 'P']
                } else {
                    ['e', 'E']
                })
        });
        let (real, imaginary) = match split {
            Some((at, _)) if at > 0 => imaginary.split_at_checked(at).ok_or(ILLEGAL)?,
            _ => ("0", imaginary),
        };
        return Ok(Number::Complex(read_float(real).ok_or(ILLEGAL)?, read_float(imaginary).ok_or(ILLEGAL)?));
    }
    match read_int(text) {
        Some(Ok(number)) => return Ok(number),
        Some(Err(())) if text.contains(['x', 'X', 'o', 'O', 'b', 'B']) => return Err(ILLEGAL),
        Some(Err(())) => return Err("integer overflow"),
        None => {}
    }
    let float = read_float(text).ok_or(ILLEGAL)?;
    if text.contains(['.', 'e', 'E', 'p', 'P']) { Ok(Number::Float(float)) } else { Err("integer overflow") }
}

fn is_hex(text: &str) -> bool {
    text.trim_start_matches(['+', '-']).starts_with(['0']) && text.contains(['x', 'X'])
}

/// The digits of a number without the `_` between them, which must be
/// between digits, or between those and the `0x` in front.
fn plain_digits(text: &str) -> Option<String> {
    let mut last = '_';
    let mut plain = String::with_capacity(text.len());
    let prefixed = text.starts_with('0') && text.get(1..2).is_some_and(|x| "xXoObB".contains(x));
    for (at, c) in text.char_indices() {
        if c == '_' {
            let follows = last.is_ascii_hexdigit() || (prefixed && at == 2);
            let leads = text.get(at + 1..).is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_hexdigit()));
            if !follows || !leads {
                return None;
            }
        } else {
            plain.push(c);
        }
        last = c;
    }
    Some(plain)
}

/// A whole number, in any base; `Err` when it is one but does not fit.
fn read_int(text: &str) -> Option<core::result::Result<Number, ()>> {
    let negative = text.starts_with('-');
    let digits = plain_digits(text.strip_prefix(['+', '-']).unwrap_or(text))?;
    let (digits, radix) = match digits.get(..2) {
        Some("0x" | "0X") => (digits.get(2..)?, 16),
        Some("0o" | "0O") => (digits.get(2..)?, 8),
        Some("0b" | "0B") => (digits.get(2..)?, 2),
        Some(two) if two.starts_with('0') => (digits.get(1..)?, 8),
        _ => (digits.as_str(), 10),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    let Ok(magnitude) = u64::from_str_radix(digits, radix) else { return Some(Err(())) };
    let int = if negative { 0i64.checked_sub_unsigned(magnitude) } else { i64::try_from(magnitude).ok() };
    match int {
        Some(int) => Some(Ok(Number::Int(int))),
        None if negative || text.starts_with('+') => Some(Err(())),
        None => Some(Ok(Number::TooBig)),
    }
}

fn read_float(text: &str) -> Option<f64> {
    let negative = text.starts_with('-');
    let digits = plain_digits(text.strip_prefix(['+', '-']).unwrap_or(text))?;
    let magnitude = match digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
        Some(hex) => read_hex_float(hex)?,
        None if digits.get(..2).is_some_and(|two| matches!(two, "0o" | "0O" | "0b" | "0B")) => {
            match read_int(&digits)? {
                Ok(Number::Int(int)) => int as f64,
                _ => return None,
            }
        }
        None => digits.parse().ok()?,
    };
    if !f64::is_finite(magnitude) {
        return None;
    }
    Some(if negative { -magnitude } else { magnitude })
}

/// `1.8p3`, whose digits are hexadecimal and whose exponent is one of two.
fn read_hex_float(text: &str) -> Option<f64> {
    let (digits, exponent) = text.split_once(['p', 'P'])?;
    let mut exponent: i64 = exponent.parse().ok()?;
    let (mut mantissa, mut any, mut point) = (0u64, false, false);
    for c in digits.chars() {
        if c == '.' && !point {
            point = true;
            continue;
        }
        let digit = u64::from(c.to_digit(16)?);
        any = true;
        if point {
            exponent = exponent.saturating_sub(4);
        }
        if mantissa >> 58 == 0 {
            mantissa = mantissa << 4 | digit;
        } else {
            // Past what a float can tell apart, but for whether it is zero.
            mantissa |= u64::from(digit != 0);
            exponent = exponent.saturating_add(4);
        }
    }
    if !any {
        return None;
    }
    // In two steps, as a tiny result can need a factor that is not a float.
    let exponent = exponent.clamp(-2_200, 2_200) as i32;
    let half = exponent / 2;
    Some(round_scaled(mantissa, half, exponent - half))
}

fn round_scaled(mantissa: u64, half: i32, rest: i32) -> f64 {
    mantissa as f64 * 2f64.powi(half) * 2f64.powi(rest)
}
