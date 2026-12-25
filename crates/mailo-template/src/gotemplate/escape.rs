//! Gives each value that a template prints the escapers for the place in the
//! page where it lands.
//!
//! What a template means depends on where it is called: `{{template "x"}}` in
//! a script is not the same as in text. So each definition is made anew for
//! every context that it is called in.

use std::collections::HashMap;

use super::builtins::Builtin;
use super::contexts::{Context, Delim, State, UrlPart, read};
use super::escapers::Escaper;
use super::{Block, Called, Definition, Escapers, NONE, Node, Operand, Pipe, Program, ROOT, Span, Term, show};

/// How much work this may be: so many bytes of text, where every node counts
/// as this many. Templates of a usual shape are read once or twice.
const MAX_WORK: usize = 1 << 24;
const NODE_WORK: usize = 64;

/// How often a definition that calls itself is tried, each time with what the
/// last try ended in.
const MAX_TRIES: usize = 6;

/// What went wrong, and where, if messages can tell.
struct Fail {
    message: String,
    place: Place,
}

enum Place {
    Unknown,
    Line(usize),
    At(u32),
}

type Result<T> = core::result::Result<T, Fail>;

fn fail<T>(place: Place, message: String) -> Result<T> {
    Err(Fail { message, place })
}

/// Escape all that the template can print.
pub(super) fn escape(program: &mut Program) -> core::result::Result<(), String> {
    let texts = program.nodes.iter().map(|node| if let Node::Text(text) = node { text.len() } else { 0 });
    let once = texts.sum::<usize>() + program.nodes.len() * NODE_WORK;
    let mut walk = Walk {
        text: program.text.len(),
        nodes: Vec::new(),
        made: Vec::new(),
        known: HashMap::new(),
        frames: Vec::new(),
        left: MAX_WORK.max(once.saturating_mul(4)),
        spread: Span::default(),
        program,
    };
    walk.spread = walk.program.add_text(b"_eval_args_");
    match walk.run() {
        Ok(()) => {
            let definitions = walk.made.iter().map(|made| made.definition).collect();
            let nodes = walk.nodes;
            program.nodes = nodes;
            program.definitions = definitions;
            Ok(())
        }
        Err(Fail { message, place }) => Err(match place {
            Place::Unknown => format!("html/template:{ROOT}: {message}"),
            Place::Line(line) => format!("html/template:{ROOT}:{line}: {message}"),
            Place::At(pos) => {
                let (line, column) = program.position(pos);
                format!("html/template:{ROOT}:{line}:{column}: {message}")
            }
        }),
    }
}

/// A definition, for one context.
struct Made {
    definition: Definition,
    key: (u32, Context),
    /// What it ends in. While it is being read, that is a guess.
    end: Context,
    /// Whether it was called while that was a guess.
    guessed: bool,
}

/// A definition that is being read.
struct Frame {
    /// Its index in `made`, and that of the definition as parsed.
    made: usize,
    source: Definition,
    /// The next node, as parsed.
    next: usize,
    context: Context,
    blocks: Vec<Open>,
    /// The nodes so far, one for each that was parsed.
    nodes: Vec<Node>,
    tries: usize,
    /// How long `nodes` and `text` were when it began.
    nodes_before: usize,
    text_before: usize,
}

/// A block that is being read.
struct Open {
    kind: Block,
    pipe: u32,
    /// Where its body is, as parsed.
    body: usize,
    start: Context,
    /// What the first branch ends in, once that has been read.
    first: Option<Context>,
    /// What rounds of a `range` that were left early end in.
    left: Vec<Left>,
    /// What the second branch was left in.
    left_second: Option<Context>,
    /// Whether the body is being read again, now after itself.
    again: bool,
}

struct Left {
    context: Context,
    pos: u32,
    by: &'static str,
}

struct Walk<'p> {
    program: &'p mut Program,
    /// How long the program's text was at first.
    text: usize,
    nodes: Vec<Node>,
    made: Vec<Made>,
    known: HashMap<(u32, Context), usize>,
    frames: Vec<Frame>,
    left: usize,
    /// The name of [`Builtin::Spread`].
    spread: Span,
}

impl Walk<'_> {
    fn run(&mut self) -> Result<()> {
        let root = self.program.definition(ROOT.as_bytes());
        self.begin(root, Context::TEXT);
        while let Some(mut frame) = self.frames.pop() {
            match self.node(&mut frame) {
                Ok(Next::Same) => self.frames.push(frame),
                Ok(Next::Call(definition, context)) => {
                    self.frames.push(frame);
                    self.begin(definition, context);
                }
                Ok(Next::Done) => {}
                Err(error) => {
                    self.frames.push(frame);
                    return Err(self.again(error));
                }
            }
        }
        match self.made.first().map(|made| &made.end) {
            Some(end) if !matches!(end.state, State::Text | State::Dead) => {
                fail(Place::Unknown, format!("ends in a non-text context: {end}"))
            }
            _ => Ok(()),
        }
    }

    /// An error, with the ranges that were being read again.
    fn again(&self, mut error: Fail) -> Fail {
        let blocks = self.frames.iter().rev().flat_map(|frame| frame.blocks.iter().rev());
        for block in blocks.filter(|block| block.again) {
            error.message.insert_str(0, "on range loop re-entry: ");
            if let Place::Unknown | Place::Line(_) = error.place {
                let pos = self.program.pipes.get(block.pipe as usize).map_or(0, |pipe| pipe.pos);
                error.place = Place::Line(self.program.position(pos).0);
            }
            if error.message.len() > 1 << 12 {
                break;
            }
        }
        error
    }

    /// Start to read a definition from a context on.
    fn begin(&mut self, index: u32, context: Context) {
        let Some(source) = self.program.definitions.get(index as usize).copied() else { return };
        let made = self.made.len();
        let text_before = self.program.text.len();
        let label = if context.state == State::Text {
            source.label
        } else {
            let label = context.label(self.program.bytes(source.name));
            self.program.add_text(&label)
        };
        let key = (index, context.clone());
        self.known.insert(key.clone(), made);
        // Until that is known, it ends as it starts.
        self.made.push(Made {
            definition: Definition { label, first: 0, ..source },
            key,
            end: context.clone(),
            guessed: false,
        });
        self.frames.push(Frame {
            made,
            source,
            next: source.first as usize,
            context,
            blocks: Vec::new(),
            nodes: Vec::new(),
            tries: 1,
            nodes_before: self.nodes.len(),
            text_before: text_before.max(self.program.text.len()),
        });
    }

    /// Read the next node of a definition.
    fn node(&mut self, frame: &mut Frame) -> Result<Next> {
        let index = frame.next;
        let Some(node) = self.program.nodes.get(index).copied() else { return Ok(Next::Done) };
        let length = if let Node::Text(text) = node { text.len() } else { 0 };
        self.left = match self.left.checked_sub(length + NODE_WORK) {
            Some(left) => left,
            None => return fail(Place::Unknown, "too complex to escape".to_owned()),
        };
        frame.next += 1;
        let mut new = node;
        match node {
            Node::Text(text) => {
                if frame.context.state != State::Dead {
                    let read = read(&mut frame.context, self.program.bytes(text));
                    match read {
                        Ok(None) => {}
                        Ok(Some(other)) => {
                            self.left = self.left.saturating_sub(other.len());
                            // Only the first time does it get printed.
                            if !frame.is_again() {
                                new = Node::Text(self.program.add_text(&other));
                            }
                        }
                        Err(message) => return fail(Place::Unknown, message),
                    }
                }
            }
            Node::Print { pipe, .. } => {
                if frame.context.state != State::Dead {
                    let escapers = self.escapers(&mut frame.context, pipe)?;
                    new = self.printed(pipe, escapers, &frame.context)?;
                }
            }
            Node::If { pipe, .. } => frame.open(Block::If, pipe, index),
            Node::With { pipe, .. } => frame.open(Block::With, pipe, index),
            Node::Range { pipe, .. } => frame.open(Block::Range, pipe, index),
            Node::Else { .. } => self.second(frame)?,
            Node::End => self.end(frame)?,
            Node::Break { pos } => frame.leave("break", pos),
            Node::Continue { pos } => frame.leave("continue", pos),
            Node::Leave { .. } => {
                // This only ends the second branch of a `range`.
                let context = core::mem::replace(&mut frame.context, Context::dead());
                let block = frame.blocks.iter_mut().rev().find(|b| b.kind == Block::Range && b.first.is_some());
                if let Some(block) = block {
                    let pos = self.program.pipes.get(block.pipe as usize).map_or(0, |pipe| pipe.pos);
                    let before = block.left_second.take();
                    block.left_second = Some(match before {
                        Some(before) => join(before, context, Block::Range, pos, "")?,
                        None => context,
                    });
                }
            }
            Node::Call(call) => {
                let Some(mut call) = self.program.calls.get(call as usize).copied() else { return Ok(Next::Same) };
                if frame.context.state != State::Dead {
                    if call.target == NONE {
                        let name = super::text::quote_bytes(self.program.bytes(call.name));
                        return fail(Place::At(call.pos), format!("no such template {name}"));
                    }
                    let key = (call.target, frame.context.clone());
                    let Some(made) = self.known.get(&key).copied() else {
                        // Come back here when it is known.
                        frame.next = index;
                        return Ok(Next::Call(key.0, key.1));
                    };
                    if let Some(known) = self.made.get_mut(made) {
                        known.guessed = true;
                        frame.context = known.end.clone();
                        call.name = known.definition.label;
                    }
                    call.target = made as u32;
                    if !frame.is_again() {
                        new = Node::Call(self.program.calls.len() as u32);
                        self.program.calls.push(call);
                    }
                }
            }
            Node::Set(_) => {}
            Node::Return => {
                frame.nodes.push(new);
                return self.finish(frame);
            }
        }
        if frame.nodes.len() + frame.source.first as usize == index {
            frame.nodes.push(new);
        }
        Ok(Next::Same)
    }

    /// The end of the first branch.
    fn second(&mut self, frame: &mut Frame) -> Result<()> {
        let context = frame.context.clone();
        let Some(block) = frame.blocks.last_mut() else { return Ok(()) };
        let pos = self.program.pipes.get(block.pipe as usize).map_or(0, |pipe| pipe.pos);
        let mut end = context;
        for left in block.left.drain(..) {
            end = join(end, left.context, Block::Range, left.pos, left.by)?;
        }
        if let Some(before) = block.first.take() {
            // This was a `range` again.
            end = join(before, end, block.kind, pos, "")?;
            block.again = false;
        } else if block.kind == Block::Range && end != block.start && end.state != State::Dead {
            block.again = true;
            block.first = Some(end.clone());
            frame.context = end;
            frame.next = block.body;
            return Ok(());
        }
        block.first = Some(end);
        frame.context = block.start.clone();
        Ok(())
    }

    fn end(&mut self, frame: &mut Frame) -> Result<()> {
        let Some(block) = frame.blocks.pop() else { return Ok(()) };
        let pos = self.program.pipes.get(block.pipe as usize).map_or(0, |pipe| pipe.pos);
        let last = core::mem::replace(&mut frame.context, Context::TEXT);
        let (first, mut second) = match block.first {
            Some(first) => (first, last),
            None => (last, block.start),
        };
        if let Some(left) = block.left_second {
            second = join(second, left, block.kind, pos, "")?;
        }
        frame.context = join(first, second, block.kind, pos, "")?;
        Ok(())
    }

    /// A definition has been read.
    fn finish(&mut self, frame: &mut Frame) -> Result<Next> {
        let Some(made) = self.made.get_mut(frame.made) else { return Ok(Next::Done) };
        if made.guessed && made.end != frame.context {
            let place = Place::At(frame.source.start);
            if frame.tries >= MAX_TRIES {
                let label = String::from_utf8_lossy(self.program.bytes(made.definition.label));
                return fail(place, format!("cannot compute output context for template {label}"));
            }
            // It called itself, and the guess was wrong. So is what was made
            // with it since.
            made.end = core::mem::replace(&mut frame.context, made.key.1.clone());
            made.guessed = false;
            for made in self.made.drain(frame.made + 1..) {
                self.known.remove(&made.key);
            }
            self.nodes.truncate(frame.nodes_before);
            self.program.text.truncate(frame.text_before.max(self.text));
            frame.nodes.clear();
            frame.next = frame.source.first as usize;
            frame.tries += 1;
            return Ok(Next::Same);
        }
        made.end = core::mem::replace(&mut frame.context, Context::TEXT);
        let first = self.nodes.len() as u32;
        made.definition.first = first;
        let by = first.wrapping_sub(frame.source.first);
        self.nodes.extend(frame.nodes.iter().map(|node| node.moved(by)));
        Ok(Next::Done)
    }

    /// The escapers for a value that is printed here, and the context after
    /// it.
    fn escapers(&mut self, context: &mut Context, pipe: u32) -> Result<Escapers> {
        *context = core::mem::replace(context, Context::TEXT).nudged();
        let (first, second) = match context.state {
            State::Url
            | State::CssDouble
            | State::CssSingle
            | State::CssDoubleUrl
            | State::CssSingleUrl
            | State::CssUrl => {
                let in_string = matches!(context.state, State::CssDouble | State::CssSingle);
                let rest = if in_string { Escaper::CssString } else { Escaper::UrlNormalizer };
                match context.url {
                    UrlPart::None => (Some(Escaper::UrlFilter), Some(rest)),
                    UrlPart::BeforeQuery => (Some(rest), None),
                    UrlPart::Query => (Some(Escaper::UrlPart), None),
                    UrlPart::Unknown => {
                        let pos = self.program.pipes.get(pipe as usize).map_or(0, |pipe| pipe.pos);
                        let shown = show::pipe(self.program, pipe);
                        let message = format!("{{{{{shown}}}}} appears in an ambiguous context within a URL");
                        return fail(Place::At(pos), message);
                    }
                }
            }
            State::Js => {
                context.slash = super::contexts::Slash::Division;
                (Some(Escaper::JsValue), None)
            }
            State::JsDouble | State::JsSingle => (Some(Escaper::JsString), None),
            State::JsTemplate => (Some(Escaper::JsTemplate), None),
            State::JsRegexp => (Some(Escaper::JsRegexp), None),
            State::Css => (Some(Escaper::CssValue), None),
            State::Text => (Some(Escaper::Html), None),
            State::Rcdata => (Some(Escaper::Rcdata), None),
            State::Attr => (None, None),
            State::Srcset => (Some(Escaper::Srcset), None),
            State::Tag | State::AttrName | State::AfterName | State::BeforeValue => (Some(Escaper::Name), None),
            State::HtmlComment
            | State::JsBlockComment
            | State::JsLineComment
            | State::JsOpenComment
            | State::JsCloseComment
            | State::CssBlockComment
            | State::CssLineComment
            | State::Dead => (Some(Escaper::Comment), None),
        };
        let quotes = match context.delim {
            Delim::None => None,
            Delim::Space => Some(Escaper::Unquoted),
            Delim::Double | Delim::Single => Some(Escaper::Attribute),
        };
        let mut escapers = [None; 4];
        for (place, escaper) in escapers.iter_mut().zip([first, second, quotes].into_iter().flatten()) {
            *place = Some(escaper);
        }
        Ok(escapers)
    }

    /// The node for a printed pipe. If that ends with `html` or `urlquery`,
    /// the author's escaper takes the place of ours that does the same.
    fn printed(&mut self, index: u32, mut escapers: Escapers, context: &Context) -> Result<Node> {
        let ours = Node::Print { pipe: index, escapers: without_needless(escapers) };
        let Some(pipe) = self.program.pipes.get(index as usize).copied() else { return Ok(ours) };
        let commands = pipe.commands.of(&self.program.commands);
        let escaper = |command: &Span| match command.of(&self.program.operands).first()?.term {
            Term::Function { function: Called::Builtin(Builtin::Html), fields, .. } if fields.len() == 0 => {
                Some(Escaper::OwnHtml)
            }
            Term::Function { function: Called::Builtin(Builtin::UrlQuery), fields, .. } if fields.len() == 0 => {
                Some(Escaper::OwnUrlQuery)
            }
            _ => None,
        };
        let Some((last, before)) = commands.split_last() else { return Ok(ours) };
        let own = escaper(last);
        let bare = context.state == State::Attr && context.delim == Delim::Space;
        let wrong = before.iter().find_map(escaper).or(own.filter(|own| *own == Escaper::OwnHtml && bare));
        if let Some(wrong) = wrong {
            let message = format!("predefined escaper {:?} disallowed in template", wrong.name());
            return fail(Place::At(pipe.pos), message);
        }
        let Some(own) = own else { return Ok(ours) };
        let same = |ours: &&mut Option<Escaper>| match own {
            Escaper::OwnHtml => {
                matches!(ours, Some(Escaper::Html | Escaper::Rcdata | Escaper::Attribute))
            }
            _ => matches!(ours, Some(Escaper::UrlPart | Escaper::UrlNormalizer)),
        };
        // Where ours do not do the same, it stays in the pipe.
        let place = escapers.iter_mut().find(same);
        let stays = place.is_none();
        if let Some(place) = place {
            *place = Some(own);
        }
        let (count, last) = (before.len(), *last);
        let commands = match last.of(&self.program.operands).split_first() {
            // `html a b` escapes what `print a b` would print.
            Some((name, arguments)) if count == 0 => {
                let (name, arguments) = (*name, arguments.to_vec());
                let function = Called::Builtin(Builtin::Spread);
                let term = Term::Function { function, name: self.spread, fields: Span::default() };
                let start = self.program.operands.len();
                self.program.operands.push(Operand { pos: name.pos, term });
                self.program.operands.extend(arguments);
                let end = self.program.operands.len();
                self.program.commands.push(Span::new(start, end));
                if stays {
                    self.program.operands.push(name);
                    self.program.commands.push(Span::new(end, end + 1));
                }
                let end = self.program.commands.len();
                Span::new(end - 1 - usize::from(stays), end)
            }
            _ if stays => return Ok(ours),
            _ => Span { end: pipe.commands.end - 1, ..pipe.commands },
        };
        self.program.pipes.push(Pipe { commands, ..pipe });
        Ok(Node::Print { pipe: self.program.pipes.len() as u32 - 1, escapers: without_needless(escapers) })
    }
}

/// Escapers without the one for attributes, after one that leaves nothing
/// which means something there.
fn without_needless(mut escapers: Escapers) -> Escapers {
    use Escaper::*;
    let mut before = None;
    for escaper in &mut escapers {
        if matches!(before, Some(JsString | JsTemplate | JsRegexp | CssString | Comment))
            && matches!(escaper, Some(Attribute | OwnHtml))
        {
            *escaper = None;
        }
        before = *escaper;
    }
    escapers
}

/// What to do after a node.
enum Next {
    Same,
    Call(u32, Context),
    Done,
}

impl Frame {
    /// Whether this has been read before, and is only checked.
    fn is_again(&self) -> bool {
        self.next <= self.nodes.len() + self.source.first as usize
    }

    fn open(&mut self, kind: Block, pipe: u32, index: usize) {
        self.blocks.push(Open {
            kind,
            pipe,
            body: index + 1,
            start: self.context.clone(),
            first: None,
            left: Vec::new(),
            left_second: None,
            again: false,
        });
    }

    /// `{{break}}` or `{{continue}}`.
    fn leave(&mut self, by: &'static str, pos: u32) {
        let context = core::mem::replace(&mut self.context, Context::dead());
        // The nearest `range` whose body this is in.
        let mut blocks = self.blocks.iter_mut().rev();
        let block = blocks.find(|b| b.kind == Block::Range && (b.first.is_none() || b.again));
        if let Some(block) = block {
            // Most leave in the same context as another did.
            if !block.left.iter().rev().take(4).any(|left| left.context == context) {
                block.left.push(Left { context, pos, by });
            }
        }
    }
}

/// The context after two branches of a block at `pos`, or after a round that
/// was left there by `by`.
fn join(a: Context, b: Context, kind: Block, pos: u32, by: &str) -> Result<Context> {
    if a.state == State::Dead {
        return Ok(b);
    }
    a.clone().join(b.clone()).map_or_else(
        || {
            let start = if by.is_empty() { String::new() } else { format!("at range loop {by}: ") };
            let kind = match kind {
                Block::If => "if",
                Block::With => "with",
                Block::Range => "range",
            };
            let message = format!("{start}{{{{{kind}}}}} branches end in different contexts: {a}, {b}");
            fail(Place::At(pos), message)
        },
        Ok,
    )
}
