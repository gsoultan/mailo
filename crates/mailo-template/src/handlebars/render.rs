//! Nodes and data to output.

use super::{Arg, Block, Call, Handlebars, Head, Helper, Index, Key, MAX_NESTING, Node, Path, Root, Var};
use crate::data::member;
use crate::number::{write_g, write_int, write_plain};
use crate::{Data, Error};
use core::ops::Range;

type Result<T> = core::result::Result<T, Error>;

/// How much work one render may do: a step is a node, an element looked at,
/// or a few bytes of output. Bounds nested loops, and the output.
const MAX_STEPS: u64 = 1 << 24;
const BYTES_PER_STEP: usize = 4;
/// Blocks within blocks as they render. More than the parser allows, as a
/// helper can render the block it stands in once more.
const MAX_DEPTH: usize = MAX_NESTING + 16;
/// Values within values that can be printed: as many as JSON text can hold.
const MAX_DATA_DEPTH: usize = crate::json::MAX_DEPTH;

/// Buffers that one render leaves for the next.
#[derive(Debug, Default)]
pub(crate) struct Scratch {
    /// Text that helpers produced and that is used as a value.
    text: Vec<u8>,
    /// Members of the objects being printed, sorted by name.
    order: Vec<u32>,
    /// See [`Value::Mapped`].
    maps: Vec<Mapping>,
}

/// A path looked up in every element of an array, or in every value of
/// another mapping of that array.
#[derive(Debug, Clone, Copy)]
struct Mapping {
    path: u32,
    inner: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
enum Value<'a> {
    Data(&'a Data),
    Int(i64),
    Num(f64),
    Bool(bool),
    /// A string that is not from the data, so always escaped.
    Str(&'a str),
    /// What the data would print as; always escaped too.
    Shown(&'a Data),
    /// Text in [`Scratch::text`].
    Text(usize, usize),
    /// The values that `Scratch::maps[_]` finds in the array.
    Mapped(&'a [Data], u32),
}

const NULL: Value<'static> = Value::Data(&Data::Null);

/// What names mean where a node stands. The parts live on the call stack of
/// the blocks that made them.
#[derive(Clone, Copy)]
struct Scope<'a> {
    context: &'a Context<'a>,
    turn: Option<&'a Turn<'a>>,
    names: Option<&'a Names<'a>>,
    /// The innermost block, which helpers render when they are not blocks.
    block: Option<&'a BlockAt<'a>>,
}

struct Context<'a> {
    value: Value<'a>,
    outer: Option<&'a Context<'a>>,
}

/// One turn of a loop: `@index` and the like.
struct Turn<'a> {
    index: usize,
    last: bool,
    key: Option<&'a str>,
    outer: Option<&'a Turn<'a>>,
}

/// `as |a b|`.
struct Names<'a> {
    names: &'a [Option<Box<str>>; 2],
    values: [Option<Value<'a>>; 2],
    outer: Option<&'a Names<'a>>,
}

struct BlockAt<'a> {
    block: &'a Block,
    /// The nodes for a truthy value, and those for a falsy one.
    yes: Range<usize>,
    no: Range<usize>,
}

/// What a helper came to.
enum Made<'a> {
    Value(Value<'a>),
    /// It wrote its text to the output.
    Written,
}

pub(super) fn render(
    template: &Handlebars,
    data: &Data,
    html: bool,
    out: &mut Vec<u8>,
    scratch: &mut Scratch,
) -> Result<()> {
    scratch.text.clear();
    scratch.order.clear();
    scratch.maps.clear();
    let context = Context { value: Value::Data(data), outer: None };
    let scope = Scope { context: &context, turn: None, names: None, block: None };
    let mut render = Render { template, data, html, out, scratch, steps: 0, depth: 0 };
    render.nodes(0..template.nodes.len(), scope)
}

struct Render<'a, 'o> {
    template: &'a Handlebars,
    data: &'a Data,
    html: bool,
    out: &'o mut Vec<u8>,
    scratch: &'o mut Scratch,
    steps: u64,
    depth: usize,
}

fn fail<T>(what: &str) -> Result<T> {
    Err(Error::Render(what.to_owned()))
}

/// An index into the template's own tables, which are always in range.
fn at<T>(table: &[T], index: u32) -> Result<&T> {
    table.get(index as usize).ok_or_else(|| Error::Render("internal error".to_owned()))
}

impl<'a> Render<'a, '_> {
    fn step(&mut self, steps: usize) -> Result<()> {
        self.steps += steps as u64;
        if self.steps > MAX_STEPS { fail("the template takes too long or prints too much") } else { Ok(()) }
    }

    fn nodes(&mut self, range: Range<usize>, scope: Scope<'_>) -> Result<()> {
        if self.depth >= MAX_DEPTH {
            return fail("blocks nest too deeply");
        }
        self.depth += 1;
        let template = self.template;
        let mut next = range.start;
        while next < range.end {
            let Some(node) = template.nodes.get(next) else { break };
            self.step(1)?;
            next += 1;
            match node {
                Node::Text { start, end } => {
                    let text = template.src.as_bytes().get(*start as usize..*end as usize).unwrap_or_default();
                    self.write(text, false)?;
                }
                Node::Print { call, raw } => self.print(at(&template.calls, *call)?, !raw, scope)?,
                Node::Block(block) => {
                    self.block(block, next, scope)?;
                    next = block.end as usize;
                }
                Node::Partial => return fail("there are no partials"),
            }
        }
        self.depth -= 1;
        Ok(())
    }

    fn print(&mut self, call: &'a Call, escape: bool, scope: Scope<'_>) -> Result<()> {
        let helper = match call.head {
            Head::Path(path) => {
                let maps = self.scratch.maps.len();
                let value = self.path(path, scope)?;
                self.show(value, escape)?;
                self.scratch.maps.truncate(maps);
                return Ok(());
            }
            Head::Helper(helper) => helper,
        };
        let marks = self.marks();
        let start = self.out.len();
        match self.help(helper, call, scope)? {
            Made::Value(value) => self.show(value, escape)?,
            Made::Written if escape => {
                let from = self.scratch.text.len();
                self.move_to_text(start);
                self.show(Value::Text(from, self.scratch.text.len()), true)?;
            }
            Made::Written => {}
        }
        self.release(marks);
        Ok(())
    }

    /// `first` is the first node of the block's first branch.
    fn block(&mut self, block: &'a Block, first: usize, scope: Scope<'_>) -> Result<()> {
        let (middle, end) = (block.middle as usize, block.end as usize);
        let (yes, no) = if block.inverted { (middle..end, first..middle) } else { (first..middle, middle..end) };
        let here = BlockAt { block, yes, no };
        let scope = Scope { block: Some(&here), ..scope };
        let call = at(&self.template.calls, block.call)?;
        let marks = self.marks();
        match call.head {
            Head::Path(path) => {
                let value = self.path(path, scope)?;
                if self.list_length(value).is_some() && self.truthy(value)? {
                    self.each(value, scope)?;
                } else {
                    self.with(value, scope)?;
                }
            }
            Head::Helper(helper) => {
                if let Made::Value(value) = self.help(helper, call, scope)? {
                    self.show(value, false)?;
                }
            }
        }
        self.release(marks);
        Ok(())
    }

    /// How much scratch space is in use, to give back what comes after.
    fn marks(&self) -> (usize, usize) {
        (self.scratch.text.len(), self.scratch.maps.len())
    }

    fn release(&mut self, (text, maps): (usize, usize)) {
        self.scratch.text.truncate(text);
        self.scratch.maps.truncate(maps);
    }

    /// Take back what was written since `start`, for use as a value.
    fn move_to_text(&mut self, start: usize) {
        self.scratch.text.extend_from_slice(self.out.get(start..).unwrap_or_default());
        self.out.truncate(start);
    }

    /// The branch of the current block for a value that is truthy, or not.
    fn branch(&mut self, truthy: bool, scope: Scope<'_>) -> Result<()> {
        match scope.block {
            Some(at) if truthy => self.nodes(at.yes.clone(), scope),
            Some(at) => self.nodes(at.no.clone(), scope),
            None => Ok(()),
        }
    }

    fn with<'s>(&mut self, value: Value<'s>, scope: Scope<'s>) -> Result<()>
    where
        'a: 's,
    {
        if !self.truthy(value)? {
            return self.branch(false, scope);
        }
        self.enter(value, None, scope)
    }

    /// The truthy branch with `value` as the context.
    fn enter<'s>(&mut self, value: Value<'s>, turn: Option<&'s Turn<'s>>, scope: Scope<'s>) -> Result<()>
    where
        'a: 's,
    {
        let context = Context { value, outer: Some(scope.context) };
        // A null is no context: names keep meaning what they do outside.
        let context = if matches!(value, Value::Data(Data::Null)) { scope.context } else { &context };
        let inner = Scope { context, turn: turn.or(scope.turn), ..scope };
        match scope.block {
            Some(at) if at.block.names.iter().any(Option::is_some) => {
                let second = turn.map(|turn| match turn.key {
                    Some(key) => Value::Str(key),
                    None => Value::Int(turn.index as i64),
                });
                let names = Names { names: &at.block.names, values: [Some(value), second], outer: scope.names };
                self.branch(true, Scope { names: Some(&names), ..inner })
            }
            _ => self.branch(true, inner),
        }
    }

    fn each<'s>(&mut self, value: Value<'s>, scope: Scope<'s>) -> Result<()>
    where
        'a: 's,
    {
        if !self.truthy(value)? {
            return self.branch(false, scope);
        }
        let turn = |index, count: usize, key| Turn { index, last: index + 1 == count, key, outer: scope.turn };
        match value {
            Value::Data(Data::Array(items)) => {
                for (index, item) in items.iter().enumerate() {
                    self.step(1)?;
                    self.enter(Value::Data(item), Some(&turn(index, items.len(), None)), scope)?;
                }
            }
            Value::Data(Data::Object(members)) => {
                for (index, (key, item)) in members.iter().enumerate() {
                    self.step(1)?;
                    self.enter(Value::Data(item), Some(&turn(index, members.len(), Some(key))), scope)?;
                }
            }
            Value::Mapped(items, map) => {
                let count = self.list_length(value).unwrap_or(0);
                let mut index = 0;
                for item in items {
                    self.step(1)?;
                    if let Some(item) = self.mapped(item, map)? {
                        self.enter(Value::Data(item), Some(&turn(index, count, None)), scope)?;
                        index += 1;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn help<'s>(&mut self, helper: Helper, call: &'a Call, scope: Scope<'s>) -> Result<Made<'s>>
    where
        'a: 's,
    {
        let template = self.template;
        let args = template.args.get(call.args.start as usize..call.args.end as usize).unwrap_or_default();
        let (Some(first), 0..=1) = (args.first(), args.len().wrapping_sub(helper.arity())) else {
            return fail(ARGUMENTS);
        };
        // The text of `(equal a b)` is what the block around it renders to.
        // When that block is an `if`, it would print the same text again.
        if let (Helper::If | Helper::Unless, Arg::Call(inner), true) =
            (helper, first, args.len() == 1 && call.named.is_empty())
        {
            let inner = at(&template.calls, *inner)?;
            if matches!(inner.head, Head::Helper(Helper::Equal)) {
                let start = self.out.len();
                self.help(Helper::Equal, inner, scope)?;
                let truthy = self.out.len() > start;
                if (helper == Helper::If) != truthy {
                    self.out.truncate(start);
                    self.branch(false, scope)?;
                } else if helper == Helper::Unless {
                    self.branch(true, scope)?;
                }
                return Ok(Made::Written);
            }
        }
        let first = self.value(first, scope)?;
        let second = match args.get(1) {
            Some(second) => self.value(second, scope)?,
            None => NULL,
        };
        // One argument too many goes unnoticed if it is null and the helper
        // has no use for the block around it.
        if let Some(extra) = args.get(helper.arity()) {
            let idle = match helper {
                Helper::Lookup => true,
                Helper::Each => {
                    let list = self.list_length(first).is_some() || matches!(first, Value::Data(Data::Object(_)));
                    !list && self.truthy(first)?
                }
                _ => false,
            };
            if !idle || !matches!(self.value(extra, scope)?, Value::Data(Data::Null)) {
                return fail(ARGUMENTS);
            }
        }
        let mut include_zero = false;
        let named = template.args.get(call.named.start as usize..call.named.end as usize).unwrap_or_default();
        for (index, arg) in named.iter().enumerate() {
            let value = self.value(arg, scope)?;
            if call.include_zero == Some(index as u32) {
                include_zero = matches!(value, Value::Bool(true) | Value::Data(Data::Bool(true)));
            }
        }
        match helper {
            Helper::Log => return Ok(Made::Value(NULL)),
            Helper::Lookup => return self.lookup(first, second).map(Made::Value),
            Helper::With => self.with(first, scope)?,
            Helper::Each => self.each(first, scope)?,
            Helper::If | Helper::Unless => {
                let zero = include_zero && matches!(first, Value::Int(0) | Value::Data(Data::Int(0)));
                let truthy = zero || self.truthy(first)?;
                self.branch(truthy == (helper == Helper::If), scope)?;
            }
            Helper::Equal => {
                if self.equal(first, second)? {
                    self.branch(true, scope)?;
                }
            }
        }
        Ok(Made::Written)
    }

    fn value<'s>(&mut self, arg: &'a Arg, scope: Scope<'s>) -> Result<Value<'s>>
    where
        'a: 's,
    {
        Ok(match arg {
            Arg::Path(path) => self.path(*path, scope)?,
            Arg::Str(text) => Value::Str(text),
            Arg::Int(n) => Value::Int(*n),
            Arg::Num(n) => Value::Num(*n),
            Arg::Bool(b) => Value::Bool(*b),
            Arg::Call(call) => {
                let call = at(&self.template.calls, *call)?;
                match call.head {
                    Head::Path(path) => self.path(path, scope)?,
                    Head::Helper(helper) => {
                        self.step(1)?;
                        let start = self.out.len();
                        match self.help(helper, call, scope)? {
                            Made::Value(value) => value,
                            Made::Written => {
                                let from = self.scratch.text.len();
                                self.move_to_text(start);
                                Value::Text(from, self.scratch.text.len())
                            }
                        }
                    }
                }
            }
        })
    }

    /// What a path leads to; [`NULL`] if nowhere.
    fn path<'s>(&mut self, path: u32, scope: Scope<'s>) -> Result<Value<'s>>
    where
        'a: 's,
    {
        let id = path;
        let path: &'a Path = at(&self.template.paths, path)?;
        if let Root::Var(var) = path.root {
            if let Some(value) = self.variable(var, path.up, scope) {
                return self.walk(value, path.keys.get(1..).unwrap_or_default());
            }
            if path.keys.is_empty() {
                return fail("@ needs a name");
            }
        }
        if path.bound {
            if let Some((first, rest)) = path.keys.split_first() {
                if let Some(value) = bound(&first.name, scope.names) {
                    return self.walk(value, rest);
                }
            }
        }
        let mut context = Some(scope.context);
        for _ in 0..path.up {
            context = context.and_then(|context| context.outer);
        }
        // A name that is not in the context is looked for in those around it.
        while let Some(Context { value, outer }) = context {
            let value = *value;
            context = *outer;
            self.steps += 1;
            let Some((first, rest)) = path.keys.split_first() else { return Ok(value) };
            if path.root == Root::Literal {
                return Ok(self.key(value, first)?.map_or(NULL, Value::Data));
            }
            let (items, inner) = match value {
                Value::Data(Data::Array(items)) => (items.as_slice(), None),
                Value::Mapped(items, map) => (items, Some(map)),
                _ => match self.key(value, first)? {
                    Some(found) => return self.walk(Value::Data(found), rest),
                    None => continue,
                },
            };
            self.scratch.maps.push(Mapping { path: id, inner });
            return Ok(Value::Mapped(items, self.scratch.maps.len() as u32 - 1));
        }
        Ok(NULL)
    }

    fn variable<'s>(&self, var: Var, up: u32, scope: Scope<'s>) -> Option<Value<'s>>
    where
        'a: 's,
    {
        if var == Var::Root {
            return Some(Value::Data(self.data));
        }
        let mut turn = scope.turn;
        for _ in 0..up {
            turn = turn?.outer;
        }
        let turn = turn?;
        Some(match var {
            Var::Index => Value::Int(turn.index as i64),
            Var::First => Value::Bool(turn.index == 0),
            Var::Last => Value::Bool(turn.last),
            Var::Key => Value::Str(turn.key?),
            Var::Root | Var::Unknown => return None,
        })
    }

    fn walk<'s>(&mut self, value: Value<'s>, keys: &'a [Key]) -> Result<Value<'s>> {
        let mut value = value;
        for key in keys {
            value = self.key(value, key)?.map_or(NULL, Value::Data);
        }
        Ok(value)
    }

    /// The member or element `key` of a value.
    fn key<'s>(&mut self, value: Value<'s>, key: &Key) -> Result<Option<&'s Data>> {
        match (value, key.index) {
            (Value::Data(data), _) => child(data, key),
            (Value::Mapped(..), Index::Negative) => fail(NEGATIVE),
            (Value::Mapped(items, map), Index::At(index)) => {
                let mut left = index;
                for item in items {
                    self.step(1)?;
                    if let Some(found) = self.mapped(item, map)? {
                        if left == 0 {
                            return Ok(Some(found));
                        }
                        left -= 1;
                    }
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// What mapping `map` makes of `item`, if anything.
    fn mapped<'s>(&self, item: &'s Data, map: u32) -> Result<Option<&'s Data>> {
        let Mapping { path, inner } = *at(&self.scratch.maps, map)?;
        let mut found = match inner {
            Some(inner) => self.mapped(item, inner)?,
            None => Some(item),
        };
        for key in &at(&self.template.paths, path)?.keys {
            match found {
                Some(data) => found = child(data, key)?,
                None => break,
            }
        }
        Ok(found)
    }

    /// How many values a list has; `None` if this is not a list.
    fn list_length(&self, value: Value<'_>) -> Option<usize> {
        match value {
            Value::Data(Data::Array(items)) => Some(items.len()),
            Value::Mapped(items, map) => {
                Some(items.iter().filter(|item| matches!(self.mapped(item, map), Ok(Some(_)))).count())
            }
            _ => None,
        }
    }

    fn truthy(&mut self, value: Value<'_>) -> Result<bool> {
        Ok(match value {
            Value::Data(data) => match data {
                Data::Null => false,
                Data::Bool(b) => *b,
                Data::Int(n) => *n != 0,
                Data::Num(n) => *n != 0.0,
                Data::Str(text) => !text.is_empty(),
                Data::Array(items) => !items.is_empty(),
                Data::Object(members) => !members.is_empty(),
            },
            Value::Int(n) => n != 0,
            Value::Num(n) => n != 0.0,
            Value::Bool(b) => b,
            Value::Str(text) => !text.is_empty(),
            Value::Text(start, end) => end > start,
            Value::Shown(_) => {
                let start = self.out.len();
                self.show(value, false)?;
                let truthy = self.out.len() > start;
                self.out.truncate(start);
                truthy
            }
            Value::Mapped(items, map) => {
                self.step(items.len())?;
                let mut any = false;
                for item in items {
                    any = any || self.mapped(item, map)?.is_some();
                }
                any
            }
        })
    }

    /// `(lookup of key)`: always text, whatever the data has there.
    fn lookup<'s>(&mut self, of: Value<'s>, key: Value<'s>) -> Result<Value<'s>> {
        let found = match key {
            Value::Int(n) if self.list_length(of).is_some() => self
                .key(of, &Key { name: Box::default(), index: usize::try_from(n).map_or(Index::Negative, Index::At) })?,
            Value::Data(Data::Str(name)) => self.named(of, name)?,
            Value::Str(name) => self.named(of, name)?,
            _ => {
                // The name is what the key would print as.
                let start = self.out.len();
                self.show(key, false)?;
                let from = self.scratch.text.len();
                self.move_to_text(start);
                let text = core::mem::take(&mut self.scratch.text);
                let name = text.get(from..).and_then(|name| core::str::from_utf8(name).ok()).unwrap_or_default();
                let found = self.named(of, name);
                self.scratch.text = text;
                self.scratch.text.truncate(from);
                found?
            }
        };
        Ok(match found {
            Some(data) => Value::Shown(data),
            None => NULL,
        })
    }

    fn named<'s>(&mut self, of: Value<'s>, name: &str) -> Result<Option<&'s Data>> {
        match of {
            _ if name.is_empty() => Ok(None),
            Value::Data(Data::Object(members)) => Ok(member(members, name)),
            Value::Data(Data::Array(_)) | Value::Mapped(..) => {
                self.key(of, &Key { name: Box::default(), index: Index::of(name) })
            }
            _ => Ok(None),
        }
    }

    /// Whether two values print the same.
    fn equal(&mut self, a: Value<'_>, b: Value<'_>) -> Result<bool> {
        if let (Some(a), Some(b)) = (plain_text(a), plain_text(b)) {
            return Ok(a == b);
        }
        let start = self.out.len();
        self.show(a, false)?;
        let middle = self.out.len();
        self.show(b, false)?;
        let equal = self.out.get(start..middle) == self.out.get(middle..);
        self.out.truncate(start);
        Ok(equal)
    }

    fn write(&mut self, text: &[u8], escape: bool) -> Result<()> {
        self.step(text.len() / BYTES_PER_STEP)?;
        if escape {
            write_escaped(text, self.out)
        } else {
            self.out.extend_from_slice(text)
        }
        Ok(())
    }

    fn show(&mut self, value: Value<'_>, escape: bool) -> Result<()> {
        match value {
            Value::Data(Data::Str(text)) => self.write(text.as_bytes(), escape && self.html),
            Value::Data(data) | Value::Shown(data) => self.show_data(data, escape, 0),
            Value::Int(n) => {
                write_int(n, self.out);
                Ok(())
            }
            Value::Num(n) => {
                write_plain(n, self.out);
                Ok(())
            }
            Value::Bool(b) => self.write(if b { b"true" } else { b"false" }, false),
            Value::Str(text) => self.write(text.as_bytes(), escape),
            Value::Text(start, end) => {
                let text = core::mem::take(&mut self.scratch.text);
                let done = self.write(text.get(start..end).unwrap_or_default(), escape);
                self.scratch.text = text;
                done
            }
            Value::Mapped(items, map) => {
                for item in items {
                    self.step(1)?;
                    if let Some(item) = self.mapped(item, map)? {
                        self.show_data(item, escape, 0)?;
                    }
                }
                Ok(())
            }
        }
    }

    /// Lists print as their items, one after the other.
    fn show_data(&mut self, data: &Data, escape: bool, depth: usize) -> Result<()> {
        match data {
            Data::Null => {}
            Data::Bool(b) => return self.show(Value::Bool(*b), false),
            Data::Int(n) => write_int(*n, self.out),
            Data::Num(n) => write_plain(*n, self.out),
            Data::Str(text) => return self.write(text.as_bytes(), escape),
            Data::Array(items) => {
                if depth >= MAX_DATA_DEPTH {
                    return fail(TOO_DEEP);
                }
                self.step(items.len())?;
                for item in items {
                    self.show_data(item, escape, depth + 1)?;
                }
            }
            Data::Object(_) => return self.show_nested(data, escape, depth),
        }
        Ok(())
    }

    /// The text that Go's `%s` has for a map, and for what is in it.
    fn show_nested(&mut self, data: &Data, escape: bool, depth: usize) -> Result<()> {
        if depth >= MAX_DATA_DEPTH {
            return fail(TOO_DEEP);
        }
        self.step(1)?;
        match data {
            Data::Null => self.write(b"<nil>", escape)?,
            Data::Bool(true) => self.write(b"%!s(bool=true)", false)?,
            Data::Bool(false) => self.write(b"%!s(bool=false)", false)?,
            Data::Int(n) => {
                self.write(b"%!s(int=", false)?;
                write_int(*n, self.out);
                self.out.push(b')');
            }
            Data::Num(n) => {
                self.write(b"%!s(float64=", false)?;
                write_g(*n, self.out);
                self.out.push(b')');
            }
            Data::Str(text) => self.write(text.as_bytes(), escape)?,
            Data::Array(items) => {
                self.out.push(b'[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        self.out.push(b' ');
                    }
                    self.show_nested(item, escape, depth + 1)?;
                }
                self.out.push(b']');
            }
            Data::Object(members) => {
                self.out.extend_from_slice(b"map[");
                let start = self.scratch.order.len();
                self.scratch.order.extend(0..members.len() as u32);
                if let Some(order) = self.scratch.order.get_mut(start..) {
                    order.sort_unstable_by_key(|&index| members.get(index as usize).map(|(key, _)| key));
                }
                for index in start..start + members.len() {
                    let member = self.scratch.order.get(index).and_then(|&index| members.get(index as usize));
                    let Some((key, item)) = member else { continue };
                    if index > start {
                        self.out.push(b' ');
                    }
                    self.write(key.as_bytes(), escape)?;
                    self.out.push(b':');
                    self.show_nested(item, escape, depth + 1)?;
                }
                self.scratch.order.truncate(start);
                self.out.push(b']');
            }
        }
        Ok(())
    }
}

const ARGUMENTS: &str = "wrong number of arguments for a helper";
const NEGATIVE: &str = "a list has no negative indexes";
const TOO_DEEP: &str = "the data nests too deeply to print";

fn child<'s>(data: &'s Data, key: &Key) -> Result<Option<&'s Data>> {
    match (data, key.index) {
        (Data::Object(members), _) => Ok(member(members, &key.name)),
        (Data::Array(items), Index::At(index)) => Ok(items.get(index)),
        (Data::Array(_), Index::Negative) => fail(NEGATIVE),
        _ => Ok(None),
    }
}

fn bound<'s>(name: &str, names: Option<&'s Names<'s>>) -> Option<Value<'s>> {
    let mut names = names;
    while let Some(at) = names {
        for (bound, value) in at.names.iter().zip(at.values).rev() {
            if let (Some(value), true) = (value, bound.as_deref() == Some(name)) {
                return Some(value);
            }
        }
        names = at.outer;
    }
    None
}

fn plain_text(value: Value<'_>) -> Option<&str> {
    match value {
        Value::Str(text) => Some(text),
        Value::Data(Data::Str(text)) | Value::Shown(Data::Str(text)) => Some(text),
        _ => None,
    }
}

fn write_escaped(text: &[u8], out: &mut Vec<u8>) {
    let mut rest = text;
    while let Some(found) = rest.iter().position(|b| matches!(b, b'&' | b'\'' | b'<' | b'>' | b'"')) {
        let Some((plain, [special, after @ ..])) = rest.split_at_checked(found) else { break };
        out.extend_from_slice(plain);
        out.extend_from_slice(match special {
            b'&' => b"&amp;",
            b'\'' => b"&apos;",
            b'<' => b"&lt;",
            b'>' => b"&gt;",
            _ => b"&quot;",
        });
        rest = after;
    }
    out.extend_from_slice(rest);
}
