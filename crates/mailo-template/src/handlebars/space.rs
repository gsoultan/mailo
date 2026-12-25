//! White space around tags, once the whole template has been read.
//!
//! A `~` takes all white space on its side. A tag that prints nothing and
//! has a line to itself takes the line. Tags are looked at from first to
//! last and from inner blocks to outer, each seeing the text as the ones
//! before have left it: that decides which of two neighbours gets a line.

use super::{Block, Node};

/// A piece of the template as it was read.
pub(super) enum Item {
    /// `cut` is whether the last tag that could took some of its start,
    /// and of its end.
    Text {
        start: usize,
        end: usize,
        cut: [bool; 2],
    },
    Print {
        call: u32,
        raw: bool,
        before: bool,
        after: bool,
    },
    Comment {
        before: bool,
        after: bool,
    },
    Partial {
        before: bool,
        after: bool,
    },
    Block(Box<Section>),
}

/// A block and all its tags. The `before` and `after` of a tag say whether
/// it has a `~` there.
#[derive(Default)]
pub(super) struct Section {
    pub call: u32,
    pub inverted: bool,
    pub names: [Option<Box<str>>; 2],
    /// What comes before `{{else}}`, if there is one.
    pub first: Option<Vec<Item>>,
    /// What comes before the end.
    pub last: Vec<Item>,
    /// The `else` is an `{{else if …}}`, which is then all of `last`.
    pub chain: bool,
    pub before: bool,
    pub after_open: bool,
    pub before_else: bool,
    pub after_else: bool,
    pub before_close: bool,
    pub after: bool,
}

struct Text<'s> {
    src: &'s [u8],
}

pub(super) fn trim(src: &str, items: &mut [Item]) {
    Text { src: src.as_bytes() }.items(items, true);
}

/// What a `~` takes.
fn space(b: &u8) -> bool {
    blank(b) || matches!(b, b'\n' | b'\x0c')
}

/// White space on a line. A carriage return may be the first half of its end.
fn blank(b: &u8) -> bool {
    margin(b) || *b == b'\r'
}

fn margin(b: &u8) -> bool {
    matches!(b, b' ' | b'\t')
}

impl Section {
    /// The branch for a truthy value.
    fn yes(&mut self) -> &mut [Item] {
        match &mut self.first {
            Some(first) if !self.inverted => first,
            _ => &mut self.last,
        }
    }

    /// The branch for a falsy one, or the only branch.
    fn no(&mut self) -> &mut [Item] {
        match &mut self.first {
            Some(first) if self.inverted => first,
            _ => &mut self.last,
        }
    }

    /// The same, but the truthy branch of the `{{else if …}}` in it.
    fn next(&mut self) -> &mut [Item] {
        if !self.chain {
            return self.no();
        }
        match self.last.as_mut_slice() {
            [Item::Block(chained)] => chained.yes(),
            last => last,
        }
    }
}

impl Text<'_> {
    /// Whether a tag before `items` is the last on its line.
    fn ends_line(&self, items: &[Item], outermost: bool) -> bool {
        match items.first() {
            Some(Item::Text { start, end, cut }) if start == end => cut[1],
            Some(Item::Text { start, end, .. }) => {
                let text = self.src.get(*start..*end).unwrap_or_default();
                text.iter().find(|&b| !blank(b)).map_or(outermost, |b| *b == b'\n')
            }
            Some(_) => false,
            None => outermost,
        }
    }

    /// Whether a tag after `items` is the first on its line.
    fn starts_line(&self, items: &[Item], outermost: bool) -> bool {
        match items {
            [.., Item::Text { start, end, cut }] if start == end => cut[0],
            [before @ .., Item::Text { start, end, .. }] => {
                let text = self.src.get(*start..*end).unwrap_or_default();
                let first = outermost && before.is_empty();
                text.iter().rfind(|&b| !blank(b)).map_or(first, |b| *b == b'\n')
            }
            [.., _] => false,
            [] => outermost,
        }
    }

    /// Take the start of the text `item`: all white space, or up to the
    /// end of the line.
    fn cut_start(&self, item: Option<&mut Item>, all: bool) {
        let Some(Item::Text { start, end, cut }) = item else { return };
        if cut[0] && !all {
            return;
        }
        let (text, before) = (self.src.get(*start..*end).unwrap_or_default(), *start);
        if all {
            *start += text.iter().take_while(|b| space(b)).count();
        } else {
            *start += text.iter().take_while(|b| margin(b)).count();
            for end_of_line in *b"\r\n" {
                *start += usize::from(*start < *end && self.src.get(*start) == Some(&end_of_line));
            }
        }
        cut[0] = *start > before;
    }

    /// Take the end of the text `item`: all white space, or what indents
    /// the tag after it.
    fn cut_end(&self, item: Option<&mut Item>, all: bool) {
        let Some(Item::Text { start, end, cut }) = item else { return };
        if cut[1] && !all {
            return;
        }
        let text = self.src.get(*start..*end).unwrap_or_default();
        let taken = text.iter().rev().take_while(|b| if all { space(b) } else { margin(b) }).count();
        *end -= taken;
        cut[1] = taken > 0;
    }

    fn items(&self, items: &mut [Item], outermost: bool) {
        for at in 0..items.len() {
            let Some((left, [item, right @ ..])) = items.split_at_mut_checked(at) else { return };
            let (before, after) = match item {
                Item::Text { .. } => continue,
                Item::Print { before, after, .. }
                | Item::Comment { before, after }
                | Item::Partial { before, after } => (*before, *after),
                Item::Block(section) => (section.before, section.after),
            };
            // Whether the start and the end of the item are alone on
            // their lines as far as its inside is concerned.
            let (inner_start, inner_end) = match item {
                Item::Block(section) => self.section(section),
                Item::Print { .. } => (false, false),
                _ => (true, true),
            };
            let (starts, ends) = (self.starts_line(left, outermost), self.ends_line(right, outermost));
            if after {
                self.cut_start(right.first_mut(), true);
            }
            if before {
                self.cut_end(left.last_mut(), true);
            }
            if let Item::Block(section) = item {
                if inner_start && starts {
                    self.cut_start(section.yes().first_mut(), false);
                    self.cut_end(left.last_mut(), false);
                }
                if inner_end && ends {
                    self.cut_start(right.first_mut(), false);
                    self.cut_end(section.no().last_mut(), false);
                }
            } else if inner_start && starts && ends {
                self.cut_start(right.first_mut(), false);
                self.cut_end(left.last_mut(), false);
            }
        }
    }

    /// The inside of a block. Returns whether its opening tag ends a line
    /// and its closing tag starts one.
    fn section(&self, section: &mut Section) -> (bool, bool) {
        if let Some(first) = &mut section.first {
            self.items(first, false);
        }
        self.items(&mut section.last, false);
        let opens = self.ends_line(section.yes(), false);
        let closes = self.starts_line(section.next(), false);
        if section.after_open {
            self.cut_start(section.yes().first_mut(), true);
        }
        // The `~` of the `else` of an inverted block, and the first one of
        // `{{~else if x~}}`, do nothing.
        if section.first.is_some() && !section.inverted {
            if section.before_else {
                self.cut_end(section.yes().last_mut(), true);
            }
            if section.after_else {
                self.cut_start(section.next().first_mut(), true);
            }
        }
        if section.before_close {
            self.cut_end(section.next().last_mut(), true);
        }
        if section.first.is_some() && self.starts_line(section.yes(), false) && self.ends_line(section.next(), false) {
            self.cut_end(section.yes().last_mut(), false);
            self.cut_start(section.next().first_mut(), false);
        }
        (opens, closes)
    }
}

/// Lay the items out for rendering.
pub(super) fn flatten(items: Vec<Item>, nodes: &mut Vec<Node>) {
    for item in items {
        match item {
            Item::Text { start, end, .. } if start < end => {
                nodes.push(Node::Text { start: start as u32, end: end as u32 });
            }
            Item::Text { .. } | Item::Comment { .. } => {}
            Item::Print { call, raw, .. } => nodes.push(Node::Print { call, raw }),
            Item::Partial { .. } => nodes.push(Node::Partial),
            Item::Block(section) => {
                let at = nodes.len();
                nodes.push(Node::Partial);
                let (first, last) = match section.first {
                    Some(first) => (first, section.last),
                    None => (section.last, Vec::new()),
                };
                flatten(first, nodes);
                let middle = nodes.len() as u32;
                flatten(last, nodes);
                let end = nodes.len() as u32;
                if let Some(node) = nodes.get_mut(at) {
                    let Section { call, inverted, names, .. } = *section;
                    *node = Node::Block(Block { call, middle, end, inverted, names });
                }
            }
        }
    }
}
