//! Runs a template.
//!
//! The nodes are walked with a counter and a stack of frames of its own, so
//! only parentheses, of which the parser allows so many, recurse.

use std::borrow::Cow;
use std::sync::Arc;

use super::builtins::{Builtin, Made, NULL, shown, time_method};
use super::printf::Printer;
use super::value::{Shape, Value, as_data, sort_members, weight};
use super::{Block, Called, Escapers, NONE, Node, Number, Operand, Program, Span, Term, Variable, escapers, show};
use crate::Data;
use crate::data::member_named;

type Result<T> = core::result::Result<T, String>;

/// Templates that call templates, as Go allows.
const MAX_CALLS: usize = 100_000;
/// Nodes, function calls and the like that a render can take.
const MAX_STEPS: usize = 1 << 24;
/// This much text copied counts as a step.
const BYTES_PER_STEP: usize = 4;
pub(super) const TOO_MUCH: &str = "the template takes too long or prints too much";
/// More frames than this are not kept for the next render.
const FRAMES_KEPT: usize = 1_024;

/// What a run needs, kept for the next one.
#[derive(Default)]
pub(crate) struct Scratch {
    text: Vec<u8>,
    values: Vec<Value<'static>>,
    variables: Vec<Value<'static>>,
    frames: Vec<Frame<'static>>,
    printer: Printer,
}

impl core::fmt::Debug for Scratch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Scratch").finish_non_exhaustive()
    }
}

/// What ends with the [`Node::End`] of a block, or the [`Node::Return`] of a
/// template.
struct Frame<'a> {
    kind: Entered<'a>,
    /// What `.` was before.
    dot: Value<'a>,
    /// How much of the text buffer was in use before.
    floor: usize,
}

enum Entered<'a> {
    With,
    Range {
        items: Items<'a>,
        /// The [`Node::Range`].
        node: usize,
        variables: Span,
    },
    Call {
        /// Where to go on.
        next: usize,
        base: usize,
        definition: u32,
    },
}

/// What a `range` still has to go through.
enum Items<'a> {
    /// Up to a number, in its own type.
    Numbers {
        next: i64,
        end: i64,
        of: fn(i64) -> Value<'a>,
    },
    List {
        items: &'a [Data],
        next: usize,
    },
    /// Where in `Printer::order` the members that are left are.
    Map {
        members: &'a [(String, Data)],
        start: usize,
        next: usize,
        end: usize,
    },
    Shared {
        data: Arc<Data>,
        next: usize,
        end: usize,
    },
}

/// Which part of the template a message is about.
#[derive(Clone, Copy)]
enum At<'a> {
    Pipe(u32),
    /// A pipe that is printed.
    Print(u32, &'a Escapers),
    Command(Span),
    Operand(&'a Operand),
    /// The name of a function.
    Word(Span),
    Call(u32),
}

pub(super) fn run(program: &Program, data: &Data, out: &mut Vec<u8>, scratch: &mut Scratch) -> Result<()> {
    let root = program.definition(super::ROOT.as_bytes());
    let Some(definition) = program.definitions.get(root as usize) else { return Ok(()) };
    let data = Value::Data(data).settled();
    let mut run = Run {
        program,
        out,
        // Dropped first, as nothing of an earlier render that panicked, or
        // failed, may stay.
        text: core::mem::take(&mut scratch.text),
        values: core::mem::take(&mut scratch.values),
        variables: core::mem::take(&mut scratch.variables),
        frames: core::mem::take(&mut scratch.frames),
        printer: core::mem::take(&mut scratch.printer),
        base: 0,
        dot: data.clone(),
        floor: 0,
        pinned: 0,
        steps: 0,
        calls: 0,
        definition: root,
        at: At::Pipe(NONE),
    };
    run.variables.push(data);
    let done = run.nodes(definition.first as usize);
    let Run { mut text, values, variables, mut frames, mut printer, .. } = run;
    text.clear();
    printer.reset();
    scratch.text = text;
    scratch.printer = printer;
    scratch.values = emptied(values);
    scratch.variables = emptied(variables);
    if frames.capacity() > FRAMES_KEPT {
        frames = Vec::new();
    }
    frames.clear();
    scratch.frames = frames.into_iter().map(|_| Frame { kind: Entered::With, dot: Value::Unset, floor: 0 }).collect();
    done
}

/// The vector without what is in it, whose memory can then be used for what
/// lives longer.
fn emptied(mut values: Vec<Value<'_>>) -> Vec<Value<'static>> {
    values.clear();
    values.into_iter().map(|_| Value::Unset).collect()
}

struct Run<'a, 'o> {
    program: &'a Program,
    out: &'o mut Vec<u8>,
    /// Strings that functions made. What is past `floor` is only for the
    /// node that is being run.
    text: Vec<u8>,
    floor: usize,
    /// What has to stay as well, because a variable from outside of the
    /// frame was set to it.
    pinned: usize,
    /// Arguments of the calls that are being made.
    values: Vec<Value<'a>>,
    /// Those of the template that runs start at `base`, with `$`.
    variables: Vec<Value<'a>>,
    base: usize,
    frames: Vec<Frame<'a>>,
    dot: Value<'a>,
    printer: Printer,
    steps: usize,
    calls: usize,
    /// The template that runs.
    definition: u32,
    at: At<'a>,
}

impl<'a> Run<'a, '_> {
    fn nodes(&mut self, first: usize) -> Result<()> {
        let program = self.program;
        let mut next = first;
        while let Some(node) = program.nodes.get(next) {
            next += 1;
            self.step(1)?;
            match node {
                Node::Text(text) => {
                    self.step(text.len() / BYTES_PER_STEP)?;
                    self.out.extend_from_slice(program.bytes(*text));
                    // Nothing to clean up.
                    continue;
                }
                Node::Print { pipe, escapers } => {
                    let value = match self.direct(*pipe) {
                        Some(data) => Value::Data(data),
                        None => {
                            self.at = At::Print(*pipe, escapers);
                            self.commands(*pipe)?
                        }
                    };
                    self.print(&value, escapers)?;
                }
                Node::Set(pipe) => {
                    self.pipe(*pipe)?;
                }
                Node::If { pipe, no } => {
                    let is_true = match self.direct(*pipe) {
                        Some(data) => Shape::from(data).is_true(),
                        None => self.pipe(*pipe)?.shape(&self.text).is_true(),
                    };
                    if !is_true {
                        next = *no as usize;
                    }
                }
                Node::With { pipe, no } => {
                    let value = self.pipe(*pipe)?;
                    if value.shape(&self.text).is_true() {
                        self.enter(Entered::With, value);
                    } else {
                        next = *no as usize;
                    }
                }
                Node::Range { pipe, no } => {
                    let value = self.pipe(*pipe)?;
                    let variables = program.pipes.get(*pipe as usize).map_or(Span::default(), |pipe| pipe.variables);
                    let items = self.items(value, variables)?;
                    self.enter(Entered::Range { items, node: next - 1, variables }, self.dot.clone());
                    next = self.round(*no as usize)?;
                }
                Node::Else { kind, end } => match kind {
                    Block::If => next = *end as usize,
                    Block::With => {
                        self.leave();
                        next = *end as usize;
                    }
                    Block::Range => next = self.round(*end as usize)?,
                },
                Node::Continue { .. } | Node::Break { .. } => {
                    while let Some(Frame { kind: Entered::With, .. }) = self.frames.last() {
                        self.leave();
                    }
                    let Some(Frame { kind: Entered::Range { node: range, .. }, .. }) = self.frames.last() else {
                        break;
                    };
                    let end = self.end_of_range(*range);
                    if let Node::Continue { .. } = node {
                        next = self.round(end)?;
                    } else {
                        self.leave();
                        next = end;
                    }
                }
                Node::Leave { blocks, end } => {
                    for _ in 0..*blocks {
                        self.leave();
                    }
                    next = *end as usize;
                }
                Node::End => {}
                Node::Call(call) => next = self.call_template(*call, next)?,
                Node::Return => match self.leave() {
                    Some(Entered::Call { next: back, base, definition }) => {
                        self.variables.truncate(self.base);
                        self.base = base;
                        self.definition = definition;
                        self.calls -= 1;
                        next = back;
                    }
                    _ => break,
                },
            }
            self.text.truncate(self.floor);
        }
        Ok(())
    }

    fn step(&mut self, steps: usize) -> Result<()> {
        self.steps = self.steps.saturating_add(steps);
        if self.steps > MAX_STEPS { self.fail(TOO_MUCH) } else { Ok(()) }
    }

    #[cold]
    fn fail<T>(&self, message: impl core::fmt::Display) -> Result<T> {
        let program = self.program;
        let pipe = |pipe: u32| {
            let pos = program.pipes.get(pipe as usize).map_or(0, |pipe| pipe.pos);
            (pos, show::pipe(program, pipe))
        };
        let (pos, node) = match self.at {
            At::Pipe(index) => pipe(index),
            At::Print(index, escapers) => {
                let (pos, mut node) = pipe(index);
                for escaper in escapers.iter().flatten() {
                    node.push_str(" | ");
                    node.push_str(escaper.name());
                }
                (pos, node)
            }
            At::Command(command) => {
                let first = command.of(&program.operands).first();
                (first.map_or(0, |operand| operand.pos), show::command(program, command))
            }
            At::Operand(operand) => (operand.pos, show::operand(program, operand)),
            At::Word(name) => (name.start, program.name(name).to_owned()),
            At::Call(call) => match program.calls.get(call as usize) {
                Some(call) => (call.pos, show::call(program, call)),
                None => (0, String::new()),
            },
        };
        let (line, column) = program.position(pos);
        let name = program.definitions.get(self.definition as usize).map_or(Span::default(), |known| known.label);
        let name = super::text::quote_bytes(program.bytes(name));
        Err(format!("template: {}:{line}:{column}: executing {name} at <{node}>: {message}", super::ROOT))
    }

    /// Start a block in which `.` is `dot`.
    fn enter(&mut self, kind: Entered<'a>, dot: Value<'a>) {
        let frame = Frame { kind, dot: core::mem::replace(&mut self.dot, dot), floor: self.floor };
        self.frames.push(frame);
        self.keep_dot();
    }

    /// See to it that the text of `.` stays.
    fn keep_dot(&mut self) {
        if let Value::Text(..) = self.dot {
            self.floor = self.text.len();
        }
    }

    fn leave(&mut self) -> Option<Entered<'a>> {
        let frame = self.frames.pop()?;
        self.dot = frame.dot;
        self.floor = frame.floor.max(self.pinned);
        if let Entered::Range { items: Items::Map { start, .. }, .. } = frame.kind {
            self.printer.order.truncate(start);
        }
        Some(frame.kind)
    }

    /// Where a `range` ends.
    fn end_of_range(&self, range: usize) -> usize {
        let Some(Node::Range { no, .. }) = self.program.nodes.get(range) else { return usize::MAX };
        // Just before its second branch is what ends the first.
        match self.program.nodes.get((*no as usize).wrapping_sub(1)) {
            Some(Node::Else { end, .. }) => *end as usize,
            _ => *no as usize,
        }
    }

    /// Start the next round of a `range` and return its first node, or end
    /// it and return `done`.
    fn round(&mut self, done: usize) -> Result<usize> {
        let Some(Frame { kind: Entered::Range { items, node, variables }, floor, .. }) = self.frames.last_mut() else {
            return Ok(done);
        };
        let (node, variables) = (*node, *variables);
        self.floor = (*floor).max(self.pinned);
        self.text.truncate(self.floor);
        let item = match items {
            Items::Numbers { next, end, of } if *next < *end => {
                *next += 1;
                Some((of(*next - 1), of(*next - 1)))
            }
            Items::List { items, next } => items.get(*next).map(|item| {
                *next += 1;
                (Value::Int(*next as i64 - 1), Value::Element(item))
            }),
            Items::Map { members, next, end, .. } if *next < *end => {
                let member = self.printer.order.get(*next).and_then(|index| members.get(*index as usize));
                *next += 1;
                member.map(|(name, value)| (Value::Bytes(name.as_bytes()), Value::Element(value)))
            }
            Items::Shared { data, next, end } if *next < *end => {
                *next += 1;
                let at = *next - 1;
                match &**data {
                    Data::Array(items) => items.get(at).map(|item| (Value::Int(at as i64), Value::owned(item.clone()))),
                    Data::Object(members) => members
                        .get(at)
                        .map(|(name, value)| (Value::owned(Data::Str(name.clone())), Value::owned(value.clone()))),
                    _ => None,
                }
            }
            _ => None,
        };
        let Some((index, item)) = item else {
            self.leave();
            return Ok(done);
        };
        let (index, item) = (self.settle(index)?, self.settle(item)?);
        match variables.of(&self.program.variables) {
            [] => {}
            [only] => self.set(*only, item.clone(), false)?,
            [first, second, ..] => {
                self.set(*first, index, false)?;
                self.set(*second, item.clone(), false)?;
            }
        }
        self.dot = item;
        self.keep_dot();
        Ok(node + 1)
    }

    fn items(&mut self, value: Value<'a>, variables: Span) -> Result<Items<'a>> {
        let numbers = |end: i64, of| Items::Numbers { next: 0, end, of };
        let items = match value {
            Value::Element(Data::Array(items)) | Value::Data(Data::Array(items)) => Items::List { items, next: 0 },
            Value::List(items, length) => Items::List { items: items.get(..length).unwrap_or_default(), next: 0 },
            Value::Element(Data::Object(members)) | Value::Data(Data::Object(members)) => {
                self.step(members.len())?;
                let sorted = sort_members(members, &mut self.printer.order);
                Items::Map { members, start: sorted.start, next: sorted.start, end: sorted.end }
            }
            Value::Shared(mut data) => {
                if let Data::Object(members) = &*data {
                    if !members.is_sorted_by(|a, b| a.0 < b.0) {
                        let mut members = members.clone();
                        members.sort_by(|a, b| a.0.cmp(&b.0));
                        members.dedup_by(|a, b| a.0 == b.0);
                        data = Arc::new(Data::Object(members));
                    }
                }
                let end = match &*data {
                    Data::Array(items) => items.len(),
                    Data::Object(members) => members.len(),
                    _ => 0,
                };
                Items::Shared { data, next: 0, end }
            }
            value => match value.shape(&self.text) {
                Shape::Nil => Items::List { items: &[], next: 0 },
                Shape::Int(end) => numbers(end, Value::Int),
                Shape::Byte(end) => numbers(end.into(), |n| Value::Byte(n as u8)),
                Shape::Month(end) => numbers(end.into(), |n| Value::Month(n as u32)),
                Shape::Weekday(end) => numbers(end.into(), |n| Value::Weekday(n as u32)),
                shape => {
                    let shown = shown(b"%v", shape);
                    return self.fail(format!("range can't iterate over {shown}"));
                }
            },
        };
        if let Items::Numbers { end, of, .. } = items {
            if variables.len() > 1 {
                let shown = shown(b"%v", of(end).shape(&[]));
                return self.fail(format!("can't use {shown} to iterate over more than one variable"));
            }
        }
        Ok(items)
    }

    /// Start a template, and return its first node.
    fn call_template(&mut self, index: u32, next: usize) -> Result<usize> {
        self.at = At::Call(index);
        let program = self.program;
        let Some(call) = program.calls.get(index as usize) else { return Ok(next) };
        let Some(definition) = program.definitions.get(call.target as usize) else {
            let name = super::text::quote_bytes(program.bytes(call.name));
            return self.fail(format!("template {name} not defined"));
        };
        if self.calls >= MAX_CALLS {
            return self.fail(format!("exceeded maximum template depth ({MAX_CALLS})"));
        }
        self.calls += 1;
        let value = match call.pipe {
            Some(pipe) => self.pipe(pipe)?,
            None => Value::Missing,
        };
        self.enter(Entered::Call { next, base: self.base, definition: self.definition }, value);
        self.base = self.variables.len();
        self.variables.push(self.dot.clone());
        self.definition = call.target;
        Ok(definition.first as usize)
    }

    /// Set a variable, or the one it was before if it is `assigned`.
    fn set(&mut self, variable: Variable, value: Value<'a>, assigned: bool) -> Result<()> {
        if variable.slot == NONE {
            return self.fail(format!("undefined variable: {}", self.program.name(variable.name)));
        }
        if let Value::Text(..) = value {
            self.floor = self.text.len();
            if assigned {
                self.pinned = self.floor;
            }
        }
        let slot = self.base + variable.slot as usize;
        if slot >= self.variables.len() {
            self.variables.resize(slot + 1, Value::Unset);
        }
        if let Some(place) = self.variables.get_mut(slot) {
            *place = value;
        }
        Ok(())
    }

    /// The value of a pipe that is but a path to a part of the data, as most
    /// are. Whatever else there is to it, [`Run::commands`] knows.
    #[inline]
    fn direct(&mut self, index: u32) -> Option<&'a Data> {
        let program = self.program;
        let pipe = program.pipes.get(index as usize)?;
        let [command] = pipe.commands.of(&program.commands) else { return None };
        let [operand] = command.of(&program.operands) else { return None };
        if pipe.variables.len() > 0 {
            return None;
        }
        self.steps += 1;
        self.direct_operand(operand)
    }

    #[inline]
    fn direct_operand(&mut self, operand: &'a Operand) -> Option<&'a Data> {
        let program = self.program;
        let (value, fields) = match operand.term {
            Term::Dot => (&self.dot, Span::default()),
            Term::Field { fields } => (&self.dot, fields),
            Term::Variable { variable, fields } => {
                (self.variables.get(self.base.saturating_add(variable.slot as usize))?, fields)
            }
            _ => return None,
        };
        let (Value::Element(mut data) | Value::Data(mut data)) = *value else { return None };
        for field in fields.of(&program.fields) {
            match data {
                Data::Object(members) if members.len() <= SMALL => {
                    data = member_named(members, program.bytes(*field))?;
                }
                _ => return None,
            }
        }
        self.at = At::Operand(operand);
        Some(data)
    }

    fn pipe(&mut self, index: u32) -> Result<Value<'a>> {
        if let Some(data) = self.direct(index) {
            return Ok(Value::Element(data).settled());
        }
        self.at = At::Pipe(index);
        self.commands(index)
    }

    /// The value of a pipe, once its variables are set to it.
    fn commands(&mut self, index: u32) -> Result<Value<'a>> {
        let Some(pipe) = self.program.pipes.get(index as usize) else { return Ok(Value::Missing) };
        let mut last = None;
        for command in pipe.commands.of(&self.program.commands) {
            last = Some(self.command(*command, last)?.settled());
        }
        let value = last.unwrap_or(Value::Missing);
        for variable in pipe.variables.of(&self.program.variables) {
            self.set(*variable, value.clone(), pipe.assigns)?;
        }
        Ok(value)
    }

    /// `last` is what the command before it in the pipe came to.
    fn command(&mut self, command: Span, last: Option<Value<'a>>) -> Result<Value<'a>> {
        self.step(1)?;
        let Some((first, arguments)) = command.of(&self.program.operands).split_first() else {
            return Ok(Value::Missing);
        };
        let bare = arguments.is_empty() && last.is_none();
        match first.term {
            Term::Field { fields } => {
                self.at = At::Operand(first);
                return self.fields(self.dot.clone(), fields, arguments, last);
            }
            Term::Function { function, name, fields } if fields.len() == 0 => {
                self.at = At::Word(name);
                return self.function(function, name, arguments, last, At::Command(command));
            }
            Term::Variable { fields, .. } | Term::Function { fields, .. } | Term::Pipe { fields, .. }
                if fields.len() > 0 =>
            {
                let value = self.start(first)?;
                return self.fields(value, fields, arguments, last);
            }
            Term::Pipe { pipe, .. } if bare => return self.pipe(pipe),
            Term::Pipe { pipe, .. } => {
                let shown = show::pipe(self.program, pipe);
                return self.fail(format!("can't give argument to non-function {shown}"));
            }
            _ => self.at = At::Operand(first),
        }
        if let Term::Variable { .. } = first.term {
            // Whether there is one comes first.
            self.start(first)?;
        }
        if !bare {
            let shown = show::operand(self.program, first);
            return self.fail(format!("can't give argument to non-function {shown}"));
        }
        if let Term::Nil = first.term {
            return self.fail("nil is not a command");
        }
        self.start(first)
    }

    /// The value of an operand before its fields are looked up.
    fn start(&mut self, operand: &'a Operand) -> Result<Value<'a>> {
        match operand.term {
            Term::Dot | Term::Field { .. } => Ok(self.dot.clone()),
            Term::Nil => Ok(Value::Missing),
            Term::Bool(value) => Ok(Value::Bool(value)),
            Term::Number { value, source } => match value {
                Number::Int(value) => Ok(Value::Int(value)),
                Number::Float(value) => Ok(Value::Float(value)),
                Number::Complex(real, imaginary) => Ok(Value::Complex(real, imaginary)),
                Number::TooBig => self.fail(format!("{} overflows int", self.program.name(source))),
            },
            Term::Str { value, .. } => Ok(Value::Bytes(self.program.bytes(value))),
            Term::Variable { variable, .. } => {
                self.at = At::Operand(operand);
                match self.variables.get(self.base.saturating_add(variable.slot as usize)) {
                    None | Some(Value::Unset) => {
                        self.fail(format!("undefined variable: {}", self.program.name(variable.name)))
                    }
                    Some(value) => Ok(value.clone()),
                }
            }
            Term::Function { function, name, .. } => {
                self.at = At::Word(name);
                self.function(function, name, &[], None, self.at)
            }
            Term::Pipe { pipe, .. } => self.pipe(pipe),
        }
    }

    fn argument(&mut self, operand: &'a Operand) -> Result<Value<'a>> {
        // Without a field, what the value came from tells its type.
        if let Term::Field { fields } | Term::Variable { fields, .. } = operand.term {
            if fields.len() > 0 {
                if let Some(data) = self.direct_operand(operand) {
                    return Ok(Value::Element(data));
                }
            }
        }
        self.at = At::Operand(operand);
        let value = self.start(operand)?;
        match operand.term {
            Term::Field { fields }
            | Term::Variable { fields, .. }
            | Term::Function { fields, .. }
            | Term::Pipe { fields, .. } => self.fields(value, fields, &[], None),
            _ => Ok(value),
        }
    }

    /// An argument that has to be a string.
    fn string_argument(&mut self, operand: &'a Operand) -> Result<Value<'a>> {
        let value = self.argument(operand)?;
        match operand.term {
            Term::Nil => self.fail("cannot assign nil to string"),
            Term::Number { .. } | Term::Bool(_) => {
                self.fail(format!("expected string; found {}", show::operand(self.program, operand)))
            }
            _ => self.check_string(value),
        }
    }

    fn check_string(&self, value: Value<'a>) -> Result<Value<'a>> {
        match (&value, value.shape(&self.text)) {
            (_, Shape::Str(_)) => Ok(value),
            (Value::Element(_), Shape::Nil) => self.fail("wrong type for value; expected string; got interface {}"),
            (_, Shape::Nil) => self.fail("invalid value; expected string"),
            (_, shape) => self.fail(format!("wrong type for value; expected string; got {}", shape.type_name())),
        }
    }

    /// Look names up in a value, one in the other. The arguments go to the
    /// last one, which has to be a method then.
    fn fields(
        &mut self,
        mut value: Value<'a>,
        fields: Span,
        arguments: &'a [Operand],
        mut last: Option<Value<'a>>,
    ) -> Result<Value<'a>> {
        let mut names = fields.of(&self.program.fields).iter();
        while let Some(name) = names.next() {
            let name = self.program.bytes(*name);
            let is_last = names.as_slice().is_empty();
            let given = is_last && (!arguments.is_empty() || last.is_some());
            let members = match &value {
                Value::Element(Data::Object(members)) | Value::Data(Data::Object(members)) => members.len(),
                Value::Missing | Value::Unset => return Ok(Value::Missing),
                Value::Element(Data::Null) => {
                    let name = String::from_utf8_lossy(name);
                    return self.fail(format!("nil pointer evaluating interface {{}}.{name}"));
                }
                Value::Shared(data) => {
                    if let Data::Object(members) = &**data {
                        members.len()
                    } else {
                        usize::MAX
                    }
                }
                _ => usize::MAX,
            };
            if members == usize::MAX {
                let (arguments, last) = if is_last { (arguments, last.take()) } else { (&[][..], None) };
                value = self.method(&value, name, arguments, last)?;
                continue;
            }
            self.step(members / BYTES_PER_STEP)?;
            if given {
                let name = String::from_utf8_lossy(name);
                return self.fail(format!("{name} is not a method but has arguments"));
            }
            value = match value.member(name) {
                Some(Value::Shared(data)) => self.settle(Value::Shared(data))?,
                Some(member) => member,
                None => Value::Missing,
            };
        }
        Ok(value)
    }

    fn method(
        &mut self,
        value: &Value<'a>,
        name: &[u8],
        arguments: &'a [Operand],
        last: Option<Value<'a>>,
    ) -> Result<Value<'a>> {
        let name = String::from_utf8_lossy(name);
        let given = arguments.len() + usize::from(last.is_some());
        if let (Value::Time(time), "Format") = (value, &*name) {
            if given != 1 {
                return self.fail(format!("wrong number of args for Format: want 1 got {given}"));
            }
            let layout = match (arguments.first(), last) {
                (Some(argument), _) => self.string_argument(argument)?,
                (None, last) => self.check_string(last.unwrap_or(Value::Missing))?,
            };
            self.printer.out.clear();
            if let Shape::Str(layout) = layout.shape(&self.text) {
                time.format(&String::from_utf8_lossy(layout), &mut self.printer.out);
            }
            return self.printed();
        }
        match time_method(value, &name, &mut self.printer) {
            Some(_) if given > 0 => self.fail(format!("wrong number of args for {name}: want 0 got {given}")),
            Some(Made::Value(value)) => Ok(value),
            Some(Made::Printed) => self.printed(),
            None => {
                let type_name = value.type_name();
                self.fail(format!("can't evaluate field {name} in type {type_name}"))
            }
        }
    }

    /// What the printer printed, as a value.
    fn printed(&mut self) -> Result<Value<'a>> {
        if let Some(message) = self.printer.failed.take() {
            return self.fail(message);
        }
        let start = self.text.len();
        self.step(self.printer.out.len() / BYTES_PER_STEP)?;
        self.text.extend_from_slice(&self.printer.out);
        Ok(Value::Text(start, self.text.len()))
    }

    /// Bring a string that a function returned to where strings are, and
    /// account for the copying that values from functions need.
    fn settle(&mut self, value: Value<'a>) -> Result<Value<'a>> {
        let Value::Shared(data) = &value else { return Ok(value) };
        self.step(weight(data))?;
        if let Data::Str(text) = &**data {
            let start = self.text.len();
            self.text.extend_from_slice(text.as_bytes());
            return Ok(Value::Text(start, self.text.len()));
        }
        Ok(value)
    }

    /// Call a function. `whole` is what a message from the function is about.
    fn function(
        &mut self,
        function: Called,
        name: Span,
        arguments: &'a [Operand],
        last: Option<Value<'a>>,
        whole: At<'a>,
    ) -> Result<Value<'a>> {
        let given = arguments.len() + usize::from(last.is_some());
        let program = self.program;
        let builtin = match function {
            Called::Builtin(builtin) => builtin,
            Called::Custom(index) => return self.custom(index, program.name(name), arguments, last, whole),
        };
        let arity = builtin.arity();
        if given < arity.least || (given > arity.least && !arity.more) {
            // Go does not count what comes from the pipe then.
            let (least, given) = if arity.more { ("at least ", arguments.len()) } else { ("", given) };
            let name = program.name(name);
            return self.fail(format!("wrong number of args for {name}: want {least}{} got {given}", arity.least));
        }
        if let Builtin::And | Builtin::Or = builtin {
            let mut value = Value::Missing;
            for argument in arguments {
                value = self.argument(argument)?;
                if value.shape(&self.text).is_true() == (builtin == Builtin::Or) {
                    return Ok(value);
                }
            }
            return Ok(last.unwrap_or(value));
        }
        let mark = self.values.len();
        for (index, argument) in arguments.iter().enumerate() {
            let value =
                if builtin.wants_string(index) { self.string_argument(argument)? } else { self.argument(argument)? };
            self.values.push(value);
        }
        if let Some(last) = last {
            let last = if builtin.wants_string(arguments.len()) { self.check_string(last)? } else { last };
            self.values.push(last);
        }
        self.step(1)?;
        // Room for what may be printed before it would be too much.
        self.printer.limit = (MAX_STEPS - self.steps.min(MAX_STEPS)).saturating_mul(BYTES_PER_STEP);
        let values = self.values.get(mark..).unwrap_or_default();
        let read: usize = values
            .iter()
            .map(|value| if let Shape::Str(text) = value.shape(&self.text) { text.len() / BYTES_PER_STEP } else { 0 })
            .sum();
        let made = match (builtin, values) {
            (Builtin::Call, [value, ..]) => Err(not_a_function(self.program, arguments.first(), value, &self.text)),
            _ => builtin.call(values, &self.text, &mut self.printer),
        };
        self.values.truncate(mark);
        self.at = match made {
            Ok(_) => self.at,
            Err(_) => whole,
        };
        self.step(read)?;
        match made {
            Ok(Made::Value(value)) => self.settle(value),
            Ok(Made::Printed) => self.printed(),
            Err(message) => self.fail(format!("error calling {}: {message}", program.name(name))),
        }
    }

    /// Call a function of [`super::Functions`].
    fn custom(
        &mut self,
        index: u32,
        name: &str,
        arguments: &'a [Operand],
        last: Option<Value<'a>>,
        whole: At<'a>,
    ) -> Result<Value<'a>> {
        let Some((_, function)) = self.program.functions.get(index as usize) else { return Ok(Value::Missing) };
        let mark = self.values.len();
        for argument in arguments {
            let value = self.argument(argument)?;
            self.values.push(value);
        }
        self.values.extend(last);
        self.step(1)?;
        let values = self.values.get(mark..).unwrap_or_default();
        let data = |index: usize| values.get(index).map_or(Cow::Borrowed(&NULL), |value| as_data(value, &self.text));
        // Few arguments need no memory of their own.
        let made = if values.len() <= FEW {
            let few: [Cow<'_, Data>; FEW] = core::array::from_fn(data);
            function(few.get(..values.len()).unwrap_or_default())
        } else {
            function(&(0..values.len()).map(data).collect::<Vec<_>>())
        };
        self.values.truncate(mark);
        match made {
            Ok(data) => self.settle(Value::owned(data)),
            Err(message) => {
                self.at = whole;
                self.fail(format!("error calling {name}: {message}"))
            }
        }
    }

    fn print(&mut self, value: &Value<'a>, escapers: &Escapers) -> Result<()> {
        let before = self.out.len();
        let shape = value.shape(&self.text);
        self.printer.limit = (MAX_STEPS - self.steps.min(MAX_STEPS)).saturating_mul(BYTES_PER_STEP);
        if let [Some(first), rest @ ..] = escapers {
            escapers::print(*first, rest, shape, self.out, &mut self.printer);
        } else {
            match shape {
                Shape::Nil => self.out.extend_from_slice(b"<no value>"),
                Shape::Str(text) => self.out.extend_from_slice(text),
                shape => {
                    // What is there already does not count.
                    self.printer.limit = self.printer.limit.saturating_add(before);
                    core::mem::swap(self.out, &mut self.printer.out);
                    self.printer.show(shape);
                    core::mem::swap(self.out, &mut self.printer.out);
                }
            }
        }
        if let Some(message) = self.printer.failed.take() {
            return self.fail(message);
        }
        self.step((self.out.len() - before) / BYTES_PER_STEP)
    }
}

/// Looking through an object of up to this many members counts as no work.
const SMALL: usize = 16;

/// Up to so many arguments for a function stay off the heap.
const FEW: usize = 6;

fn not_a_function(program: &Program, operand: Option<&Operand>, value: &Value<'_>, text: &[u8]) -> String {
    let shape = value.shape(text);
    if let Shape::Nil = shape {
        return "call of nil".to_owned();
    }
    let shown = match operand {
        Some(Operand { term: Term::Pipe { pipe, fields }, .. }) if fields.len() == 0 => show::pipe(program, *pipe),
        Some(operand) => show::operand(program, operand),
        None => match shape {
            Shape::Str(text) => String::from_utf8_lossy(text).into_owned(),
            shape => format!("<{} Value>", shape.type_name()),
        },
    };
    format!("non-function {shown} of type {}", shape.type_name())
}
