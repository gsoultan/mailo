//! Source text to nodes.

use super::space::{self, Item, Section};
use super::{Arg, Call, Handlebars, Head, Helper, Index, Key, MAX_NESTING, Path, Root, Var};
use crate::Error;
use crate::number::write_plain;

type Result<T> = core::result::Result<T, Error>;

pub(super) fn parse(src: &str) -> Result<Handlebars> {
    if u32::try_from(src.len()).is_err() {
        return Err(Error::Parse("the template is too long".to_owned()));
    }
    let program =
        Handlebars { src: Box::from(src), nodes: Vec::new(), calls: Vec::new(), args: Vec::new(), paths: Vec::new() };
    let mut parser = Parser { src, at: 0, done: 0, program, items: Vec::new(), open: Vec::new(), names: Vec::new() };
    parser.template()?;
    let Parser { mut program, mut items, .. } = parser;
    space::trim(src, &mut items);
    space::flatten(items, &mut program.nodes);
    Ok(program)
}

struct Parser<'s> {
    src: &'s str,
    at: usize,
    /// Where the text that is not an item yet starts.
    done: usize,
    program: Handlebars,
    /// What the innermost open block, or the template, has so far.
    items: Vec<Item>,
    open: Vec<Open>,
    /// The names that open blocks bind.
    names: Vec<Box<str>>,
}

/// A block whose end has not been seen.
struct Open {
    section: Section,
    /// What came before it.
    before: Vec<Item>,
    /// What `{{/…}}` has to repeat.
    name: String,
    /// Opened by `{{else …}}`, so closed along with the block around it.
    chained: bool,
    /// How many names were bound outside it.
    names: usize,
}

/// White space that may surround `else` and names.
fn blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c')
}

/// White space that separates words within a tag.
fn gap(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n')
}

/// A character of a plain name.
fn word(b: u8) -> bool {
    !matches!(b, b' ' | b'\t' | b'\n' | b'!'..=b'#' | b'%'..=b',' | b'.' | b'/' | b';'..=b'>' | b'@' | b'['..=b'^' | b'`' | b'{'..=b'~')
}

/// The parsed first word of a tag or parenthesis.
enum Start {
    Path { path: Path, name: String, simple: bool, bracketed: bool },
    Literal { name: String, arg: Arg },
}

impl<'s> Parser<'s> {
    fn fail<T>(&self, what: &str) -> Result<T> {
        let line = self.src.as_bytes().iter().take(self.at).filter(|&&b| b == b'\n').count() + 1;
        Err(Error::Parse(format!("line {line}: {what}")))
    }

    fn rest(&self) -> &'s str {
        self.src.get(self.at..).unwrap_or_default()
    }

    fn peek(&self) -> Option<u8> {
        self.byte(0)
    }

    fn byte(&self, ahead: usize) -> Option<u8> {
        self.src.as_bytes().get(self.at + ahead).copied()
    }

    fn eat(&mut self, token: &str) -> bool {
        let found = self.rest().starts_with(token);
        if found {
            self.at += token.len();
        }
        found
    }

    fn expect(&mut self, token: &str) -> Result<()> {
        if self.eat(token) { Ok(()) } else { self.fail(&format!("expected {token:?}")) }
    }

    fn skip_gap(&mut self) {
        while self.peek().is_some_and(gap) {
            self.at += 1;
        }
    }

    fn template(&mut self) -> Result<()> {
        while let Some(found) = self.rest().find("{{") {
            let tag = self.at + found;
            let before = self.src.as_bytes().get(self.done..tag).unwrap_or_default();
            if before.ends_with(b"\\\\") {
                // An escaped backslash, then a tag.
                self.text(tag - 1);
            } else if before.ends_with(b"\\") {
                // An escaped tag: text up to the next one.
                self.text(tag - 1);
                self.done = tag;
                self.at = tag;
                while self.eat("{") {}
                continue;
            } else {
                self.text(tag);
            }
            self.at = tag;
            self.tag()?;
        }
        self.text(self.src.len());
        if self.open.is_empty() { Ok(()) } else { self.fail("a block is not closed") }
    }

    /// The text up to `end` is part of the template.
    fn text(&mut self, end: usize) {
        if self.done < end {
            self.items.push(Item::Text { start: self.done, end, cut: [false; 2] });
        }
        self.done = end;
    }

    /// The tag that ends here became `item`.
    fn push(&mut self, item: Item) {
        self.items.push(item);
        self.done = self.at;
    }

    fn tag(&mut self) -> Result<()> {
        if self.rest().starts_with("{{{{") {
            return self.raw_block();
        }
        self.at += 2;
        let before = self.eat("~");
        if self.eat("!") {
            return self.comment(before);
        }
        if self.eat("{") {
            let call = self.call_until_close()?;
            self.expect("}")?;
            return self.print(before, call, true);
        }
        if self.eat("&") {
            let call = self.call_until_close()?;
            return self.print(before, call, true);
        }
        if self.eat(">") {
            self.skip_gap();
            if self.peek() == Some(b'(') {
                self.arg(0)?;
            } else {
                self.start()?;
            }
            self.arguments(0)?;
            let after = self.close()?;
            self.push(Item::Partial { before, after });
            return Ok(());
        }
        if self.eat("#") {
            return self.block(before, false, false);
        }
        if self.eat("/") {
            return self.end(before);
        }
        if self.eat("^") {
            return match self.bare_close() {
                Some(after) => self.otherwise(before, after),
                None => self.block(before, true, false),
            };
        }
        let head = self.at;
        while self.peek().is_some_and(blank) {
            self.at += 1;
        }
        if self.eat("else") {
            return match self.bare_close() {
                Some(after) => self.otherwise(before, after),
                None => self.block(before, false, true),
            };
        }
        self.at = head;
        let call = self.call_until_close()?;
        self.print(before, call, false)
    }

    /// `}}` or `~}}`, after white space. True if there was a `~`.
    fn close(&mut self) -> Result<bool> {
        self.skip_gap();
        let after = self.eat("~");
        self.expect("}}")?;
        if !after && self.peek() == Some(b'}') { self.fail("one } too many") } else { Ok(after) }
    }

    /// The same, if nothing else comes first.
    fn bare_close(&mut self) -> Option<bool> {
        let found = self.rest().trim_start_matches(|c| u8::try_from(c).is_ok_and(blank));
        let after = found.starts_with('~');
        let end = found.strip_prefix('~').unwrap_or(found).strip_prefix("}}")?;
        self.at = self.src.len() - end.len();
        Some(after)
    }

    fn comment(&mut self, before: bool) -> Result<()> {
        let body = self.rest();
        let end = if body.starts_with("--") {
            let ends = ["--}}", "--~}}"].map(|end| body.find(end).map(|at| (at, end.len())));
            ends.into_iter().flatten().min()
        } else {
            body.find("}}").map(|at| (at, 2))
        };
        let Some((at, len)) = end else { return self.fail("a comment is not closed") };
        self.at += at + len;
        let after = self.src.as_bytes().get(self.at - 3) == Some(&b'~');
        self.push(Item::Comment { before, after });
        Ok(())
    }

    fn call_until_close(&mut self) -> Result<u32> {
        self.skip_gap();
        let start = self.start()?;
        let call = self.call(start, false, 0)?;
        self.skip_gap();
        Ok(call)
    }

    fn print(&mut self, before: bool, call: u32, raw: bool) -> Result<()> {
        let after = self.close()?;
        self.push(Item::Print { call, raw, before, after });
        Ok(())
    }

    fn block(&mut self, before: bool, inverted: bool, chained: bool) -> Result<()> {
        if chained {
            // The new block will be all there is to the `else` branch.
            self.start_else(|section| section.chain = true)?;
        }
        self.skip_gap();
        let head = self.start()?;
        let name = head.name().to_owned();
        let call = self.call(head, true, 0)?;
        let names = self.block_names()?;
        let after = self.close()?;
        if chained {
            if let Some(outer) = self.open.last_mut() {
                outer.section.after_else = after;
            }
        }
        self.open_block(
            name,
            chained,
            Section { call, inverted, names, before, after_open: after, ..Section::default() },
        )
    }

    fn open_block(&mut self, name: String, chained: bool, section: Section) -> Result<()> {
        if self.open.len() >= MAX_NESTING {
            return self.fail("blocks nest too deeply");
        }
        let names = self.names.len();
        self.names.extend(section.names.iter().flatten().cloned());
        let before = core::mem::take(&mut self.items);
        self.open.push(Open { section, before, name, chained, names });
        self.done = self.at;
        Ok(())
    }

    /// `as |a b|`. Names after the second are never bound.
    fn block_names(&mut self) -> Result<[Option<Box<str>>; 2]> {
        let mut names = [None, None];
        self.skip_gap();
        let Some(list) = self.names_follow() else { return Ok(names) };
        self.at = list;
        let mut count = 0;
        loop {
            self.skip_gap();
            if self.eat("|") {
                break;
            }
            let Some(name) = self.name() else { return self.fail("expected a name") };
            if let Some(slot) = names.get_mut(count) {
                *slot = Some(Box::from(name));
            }
            count += 1;
        }
        if count == 0 { self.fail("expected a name") } else { Ok(names) }
    }

    /// Where the names start, if this is `as |`.
    fn names_follow(&self) -> Option<usize> {
        let list = self.rest().strip_prefix("as")?;
        let trimmed = list.trim_start_matches(|c| u8::try_from(c).is_ok_and(blank));
        let names = trimmed.strip_prefix('|')?;
        (trimmed.len() < list.len()).then(|| self.src.len() - names.len())
    }

    fn otherwise(&mut self, before: bool, after: bool) -> Result<()> {
        self.done = self.at;
        self.start_else(|section| {
            section.before_else = before;
            section.after_else = after;
        })
    }

    /// The first branch of the innermost block ends here.
    fn start_else(&mut self, set: impl FnOnce(&mut Section)) -> Result<()> {
        let Some(open) = self.open.last_mut().filter(|open| open.section.first.is_none()) else {
            return self.fail("an else without a block");
        };
        set(&mut open.section);
        if open.section.chain && open.section.inverted {
            return self.fail("an else that its block cannot have");
        }
        open.section.first = Some(core::mem::take(&mut self.items));
        Ok(())
    }

    fn end(&mut self, before: bool) -> Result<()> {
        self.skip_gap();
        let name = self.start()?.name().to_owned();
        let after = self.close()?;
        self.close_block(&name, before, after)
    }

    fn close_block(&mut self, name: &str, before: bool, after: bool) -> Result<()> {
        self.done = self.at;
        while let Some(Open { mut section, before: outer, name: opened, chained, names }) = self.open.pop() {
            section.last = core::mem::replace(&mut self.items, outer);
            section.before_close = before;
            section.after = after && !chained;
            self.items.push(Item::Block(Box::new(section)));
            self.names.truncate(names);
            if !chained {
                return if opened == name { Ok(()) } else { self.fail(&format!("{name:?} ends {opened:?}")) };
            }
        }
        self.fail(&format!("{name:?} was not open"))
    }

    /// `{{{{name}}}}`, then text, then `{{{{/name}}}}`.
    fn raw_block(&mut self) -> Result<()> {
        self.at += 4;
        self.skip_gap();
        let head = self.start()?;
        let name = head.name().to_owned();
        let call = self.call(head, true, 0)?;
        self.skip_gap();
        self.expect("}}}}")?;
        self.open_block(name, false, Section { call, ..Section::default() })?;
        let end = match self.rest().find("{{{{/") {
            Some(length) if length > 0 => self.at + length,
            _ => return self.fail("expected text and the end of the block"),
        };
        self.text(end);
        self.at = end + 5;
        self.skip_gap();
        let name = self.start()?.name().to_owned();
        self.skip_gap();
        self.expect("}}}}")?;
        self.close_block(&name, false, false)
    }

    /// The arguments of `start`, which is to be called or looked up.
    fn call(&mut self, start: Start, block: bool, depth: usize) -> Result<u32> {
        let helper = match &start {
            Start::Path { name, simple: true, bracketed, .. } if block || !bracketed => Helper::named(name),
            Start::Literal { name, .. } if block => Helper::named(name),
            _ => None,
        };
        let (arguments, include_zero) = self.arguments(depth)?;
        let mut call = Call { head: Head::Path(0), args: 0..0, named: 0..0, include_zero };
        match (helper, start) {
            (Some(helper), _) => {
                call.head = Head::Helper(helper);
                call.args = self.keep(arguments.0);
                call.named = self.keep(arguments.1);
            }
            // Arguments mean nothing to a field.
            (None, Start::Path { path, .. }) => call.head = Head::Path(self.path(path)),
            (None, Start::Literal { name, .. }) => {
                call.head = Head::Path(self.path(Path {
                    root: Root::Literal,
                    up: 0,
                    bound: false,
                    keys: Box::from([Key::new(&name)]),
                }));
            }
        }
        self.program.calls.push(call);
        Ok(self.program.calls.len() as u32 - 1)
    }

    fn keep(&mut self, args: Vec<Arg>) -> core::ops::Range<u32> {
        let start = self.program.args.len() as u32;
        self.program.args.extend(args);
        start..self.program.args.len() as u32
    }

    fn path(&mut self, path: Path) -> u32 {
        self.program.paths.push(path);
        self.program.paths.len() as u32 - 1
    }

    /// Arguments up to something that is not one: first those by position,
    /// then those by name.
    #[allow(clippy::type_complexity)]
    fn arguments(&mut self, depth: usize) -> Result<((Vec<Arg>, Vec<Arg>), Option<u32>)> {
        let (mut args, mut named, mut include_zero) = (Vec::new(), Vec::new(), None);
        loop {
            self.skip_gap();
            let more = match self.peek() {
                None | Some(b'}' | b'~' | b')' | b'|') => false,
                _ => self.names_follow().is_none(),
            };
            if !more {
                return Ok(((args, named), include_zero));
            }
            if let Some(name) = self.argument_name() {
                if name == "includeZero" {
                    include_zero = Some(named.len() as u32);
                }
                self.skip_gap();
                named.push(self.arg(depth)?);
            } else if named.is_empty() {
                args.push(self.arg(depth)?);
            } else {
                return self.fail("an argument after a named one");
            }
        }
    }

    /// `name=`, if that is what follows.
    fn argument_name(&mut self) -> Option<&'s str> {
        let start = self.at;
        let name = self.name();
        self.skip_gap();
        if name.is_some() && self.eat("=") {
            return name;
        }
        self.at = start;
        None
    }

    fn arg(&mut self, depth: usize) -> Result<Arg> {
        if self.eat("(") {
            if depth >= MAX_NESTING {
                return self.fail("parentheses nest too deeply");
            }
            self.skip_gap();
            let start = self.start()?;
            let call = self.call(start, false, depth + 1)?;
            self.skip_gap();
            self.expect(")")?;
            return Ok(Arg::Call(call));
        }
        Ok(match self.start()? {
            Start::Path { path, .. } => Arg::Path(self.path(path)),
            Start::Literal { arg, .. } => arg,
        })
    }

    /// A path or a literal.
    fn start(&mut self) -> Result<Start> {
        match self.peek() {
            Some(quote @ (b'"' | b'\'')) => self.string(quote),
            Some(b'+' | b'-' | b'0'..=b'9') => self.number(),
            _ => {
                let Some(value) = self.boolean() else { return self.path_or_name() };
                self.at += value.to_string().len();
                Ok(Start::Literal { name: value.to_string(), arg: Arg::Bool(value) })
            }
        }
    }

    /// `true` or `false`, if that is what follows.
    fn boolean(&self) -> Option<bool> {
        let follows = |text: &str| self.rest().strip_prefix(text).is_some_and(ends_literal);
        if follows("true") { Some(true) } else { follows("false").then_some(false) }
    }

    /// A string on one line. Only its quote can be escaped.
    fn string(&mut self, quote: u8) -> Result<Start> {
        self.at += 1;
        let mut text = String::new();
        loop {
            let rest = self.rest();
            let end = rest.find([char::from(quote), '\n']).unwrap_or(rest.len());
            if rest.as_bytes().get(end) != Some(&quote) {
                return self.fail("a string is not closed");
            }
            self.at += end + 1;
            let part = rest.get(..end).unwrap_or_default();
            let Some(part) = part.strip_suffix('\\') else {
                text.push_str(part);
                return Ok(Start::Literal { name: text.clone(), arg: Arg::Str(text.into_boxed_str()) });
            };
            text.push_str(part);
            text.push(char::from(quote));
        }
    }

    fn number(&mut self) -> Result<Start> {
        let start = self.at;
        let digits = |p: &mut Self| {
            while p.peek().is_some_and(|b| b.is_ascii_digit()) {
                p.at += 1;
            }
        };
        self.at += usize::from(matches!(self.peek(), Some(b'+' | b'-')));
        digits(self);
        let mut whole = true;
        if self.eat(".") {
            digits(self);
            whole = false;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            self.at += usize::from(matches!(self.peek(), Some(b'+' | b'-')));
            digits(self);
            whole = false;
        }
        let text = self.src.get(start..self.at).unwrap_or_default();
        let joined = self.rest().chars().next().is_some_and(|c| c.is_alphanumeric() || "_+-".contains(c));
        let value = text.parse::<f64>().ok().filter(|n| n.is_finite() && !joined);
        let Some(value) = value else { return self.fail("not a number") };
        let mut name = Vec::new();
        write_plain(if whole && value == 0.0 { 0.0 } else { value }, &mut name);
        let arg = match text.parse() {
            Ok(n) if whole => Arg::Int(n),
            _ => Arg::Num(value),
        };
        Ok(Start::Literal { name: crate::into_string(name), arg })
    }

    /// One plain or bracketed name, `.` or `..`.
    fn name(&mut self) -> Option<&'s str> {
        let rest = self.rest();
        let bytes = rest.as_bytes();
        let length = match bytes.first()? {
            b'.' if bytes.get(1) == Some(&b'.') => 2,
            b'.' if ends_name(bytes.get(1)) => 1,
            b'[' => rest.find([']', '\n']).filter(|&at| bytes.get(at) == Some(&b']'))? + 1,
            b'-' | b'0'..=b'9' => 0,
            _ => bytes.iter().take_while(|&&b| word(b)).count(),
        };
        self.at += length;
        rest.get(..length).filter(|name| !name.is_empty())
    }

    fn path_or_name(&mut self) -> Result<Start> {
        let var = self.eat("@");
        if var {
            self.skip_gap();
        }
        let mut name = if var { "@".to_owned() } else { String::new() };
        let mut keys: Vec<Key> = Vec::new();
        let (mut up, mut parts, mut bracketed) = (0, 0, false);
        loop {
            let part = if self.boolean().is_none() { self.name() } else { None };
            let Some(part) = part else { return self.fail("expected a name") };
            parts += 1;
            name.push_str(part);
            match part {
                "." | ".." | "this" if keys.is_empty() => up += u32::from(part == ".."),
                "." | ".." | "this" => return self.fail("a path goes back up"),
                _ => {
                    let inner = part.strip_prefix('[').and_then(|part| part.strip_suffix(']'));
                    bracketed |= keys.is_empty() && inner.is_some();
                    keys.push(Key::new(inner.unwrap_or(part)));
                }
            }
            let end = self.at;
            self.skip_gap();
            let bytes = self.rest().as_bytes();
            match bytes.first() {
                Some(b'/') => {}
                Some(b'.') if bytes.get(1) != Some(&b'.') && !ends_name(bytes.get(1)) => {}
                _ => {
                    self.at = end;
                    break;
                }
            }
            name.push_str(self.rest().get(..1).unwrap_or_default());
            self.at += 1;
            self.skip_gap();
        }
        let simple = parts == 1 && !var;
        if let (true, true, Some(key)) = (simple, bracketed, keys.first()) {
            name = key.name.to_string();
        }
        let first = keys.first().filter(|_| !bracketed).map(|key| &*key.name);
        let root = match (var, first) {
            (false, _) => Root::Context,
            (true, Some("root")) => Root::Var(Var::Root),
            (true, Some("index")) => Root::Var(Var::Index),
            (true, Some("key")) => Root::Var(Var::Key),
            (true, Some("first")) => Root::Var(Var::First),
            (true, Some("last")) => Root::Var(Var::Last),
            (true, _) => Root::Var(Var::Unknown),
        };
        let bound = up == 0 && first.is_some_and(|first| self.names.iter().any(|name| **name == *first));
        let path = Path { root, up, bound, keys: keys.into_boxed_slice() };
        Ok(Start::Path { path, name, simple, bracketed })
    }
}

impl Start {
    fn name(&self) -> &str {
        match self {
            Start::Path { name, .. } | Start::Literal { name, .. } => name,
        }
    }
}

impl Key {
    fn new(name: &str) -> Key {
        Key { name: Box::from(name), index: Index::of(name) }
    }
}

/// True if a `.` before this byte is a whole name.
fn ends_name(next: Option<&u8>) -> bool {
    next.is_none_or(|&b| blank(b) || matches!(b, b'=' | b'~' | b'}' | b'/' | b'.' | b')' | b'|'))
}

/// True if `true` or `false` before this is the literal.
fn ends_literal(rest: &str) -> bool {
    rest.as_bytes().first().is_none_or(|&b| blank(b) || matches!(b, b'~' | b'}' | b')'))
}
