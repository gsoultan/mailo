//! Go's text/template lexer (text/template/parse/lex.go), item for item:
//! the parser's error messages and line numbers depend on exactly where
//! each item starts and ends.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    Error,
    Bool,
    Char,
    CharConstant,
    Comment,
    Complex,
    Assign,
    Declare,
    Eof,
    Field,
    Identifier,
    LeftDelim,
    LeftParen,
    Number,
    Pipe,
    RawString,
    RightDelim,
    RightParen,
    Space,
    String,
    Text,
    Variable,
    // Keywords, after this point.
    Keyword,
    Block,
    Break,
    Continue,
    Dot,
    Define,
    Else,
    End,
    If,
    Nil,
    Range,
    Template,
    With,
}

#[derive(Debug, Clone)]
pub(crate) struct Item<'s> {
    pub kind: Kind,
    pub pos: usize,
    /// The text, or for an error its message.
    pub val: ItemVal<'s>,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub(crate) enum ItemVal<'s> {
    Src(&'s str),
    Msg(String),
}

impl<'s> Item<'s> {
    pub fn val(&self) -> &str {
        match &self.val {
            ItemVal::Src(s) => s,
            ItemVal::Msg(m) => m,
        }
    }
}

impl core::fmt::Display for Item<'_> {
    /// `item.String()`.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let v = self.val();
        match self.kind {
            Kind::Eof => f.write_str("EOF"),
            Kind::Error => f.write_str(v),
            k if k > Kind::Keyword => write!(f, "<{v}>"),
            _ if v.len() > 10 => {
                // %.10q: the first ten runes, quoted.
                let cut: String = v.chars().take(10).collect();
                write!(f, "{}...", super::fmt::quote(&cut))
            }
            _ => f.write_str(&super::fmt::quote(v)),
        }
    }
}

fn keyword(word: &str) -> Option<Kind> {
    Some(match word {
        "." => Kind::Dot,
        "block" => Kind::Block,
        "break" => Kind::Break,
        "continue" => Kind::Continue,
        "define" => Kind::Define,
        "else" => Kind::Else,
        "end" => Kind::End,
        "if" => Kind::If,
        "range" => Kind::Range,
        "nil" => Kind::Nil,
        "template" => Kind::Template,
        "with" => Kind::With,
        _ => return None,
    })
}

const LEFT: &str = "{{";
const RIGHT: &str = "}}";
const LEFT_COMMENT: &str = "/*";
const RIGHT_COMMENT: &str = "*/";
const TRIM_MARKER_LEN: usize = 2;

#[derive(Clone, Copy)]
enum State {
    Text,
    LeftDelim,
    Comment,
    RightDelim,
    InsideAction,
    Space,
    Identifier,
    Field,
    Variable,
    Char,
    Number,
    Quote,
    RawQuote,
}

pub(crate) struct Lexer<'s> {
    input: &'s str,
    pos: usize,
    start: usize,
    at_eof: bool,
    paren_depth: i64,
    line: usize,
    start_line: usize,
    item: Option<Item<'s>>,
    inside_action: bool,
    dead: bool,
}

pub(crate) fn is_space(r: char) -> bool {
    matches!(r, ' ' | '\t' | '\r' | '\n')
}

pub(crate) fn is_alnum(r: char) -> bool {
    r == '_' || r.is_alphabetic() || r.is_numeric() && is_go_digit(r)
}

/// `unicode.IsDigit`: decimal digits (Nd). Rust's `is_numeric` also takes
/// letter and other numbers; keep the decimal ones.
fn is_go_digit(r: char) -> bool {
    r.is_ascii_digit() || (!r.is_ascii() && r.to_digit(10).is_none() && r.is_numeric() && decimal_digit(r))
}

/// Non-ASCII Nd: the Unicode decimal digit blocks come in runs of ten
/// starting at a code point ending in 0 (hex) or 6; detect by checking the
/// run around it is numeric.
fn decimal_digit(r: char) -> bool {
    let c = r as u32;
    let zero = c - (c % 16);
    let zero = if (zero..zero + 10).contains(&c) { zero } else { zero + 6 };
    if !(zero..zero + 10).contains(&c) {
        return false;
    }
    (zero..zero + 10).all(|d| char::from_u32(d).is_some_and(char::is_numeric))
}

fn has_left_trim(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b.first() == Some(&b'-') && b.get(1).is_some_and(|&c| is_space(c as char))
}

fn has_right_trim(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b.first().is_some_and(|&c| is_space(c as char)) && b.get(1) == Some(&b'-')
}

fn tail(s: &str, at: usize) -> &str {
    s.get(at..).unwrap_or("")
}

impl<'s> Lexer<'s> {
    pub fn new(input: &'s str) -> Lexer<'s> {
        Lexer {
            input,
            pos: 0,
            start: 0,
            at_eof: false,
            paren_depth: 0,
            line: 1,
            start_line: 1,
            item: None,
            inside_action: false,
            dead: false,
        }
    }

    fn rest(&self) -> &'s str {
        tail(self.input, self.pos)
    }

    fn next(&mut self) -> Option<char> {
        let Some(r) = self.rest().chars().next() else {
            self.at_eof = true;
            return None;
        };
        self.pos += r.len_utf8();
        if r == '\n' {
            self.line += 1;
        }
        Some(r)
    }

    fn peek(&mut self) -> Option<char> {
        self.rest().chars().next()
    }

    fn backup(&mut self) {
        if !self.at_eof && self.pos > 0 {
            if let Some(r) = self.input.get(..self.pos).and_then(|s| s.chars().next_back()) {
                self.pos -= r.len_utf8();
                if r == '\n' {
                    self.line -= 1;
                }
            }
        }
    }

    fn this_item(&mut self, kind: Kind) -> Item<'s> {
        let i = Item {
            kind,
            pos: self.start,
            val: ItemVal::Src(self.input.get(self.start..self.pos).unwrap_or("")),
            line: self.start_line,
        };
        self.start = self.pos;
        self.start_line = self.line;
        i
    }

    fn emit(&mut self, kind: Kind) -> Option<State> {
        let i = self.this_item(kind);
        self.item = Some(i);
        None
    }

    fn emit_item(&mut self, i: Item<'s>) -> Option<State> {
        self.item = Some(i);
        None
    }

    fn ignore(&mut self) {
        self.line += count_nl(self.input.get(self.start..self.pos).unwrap_or(""));
        self.start = self.pos;
        self.start_line = self.line;
    }

    fn accept(&mut self, valid: &str) -> bool {
        if self.next().is_some_and(|r| valid.contains(r)) {
            return true;
        }
        self.backup();
        false
    }

    fn accept_run(&mut self, valid: &str) {
        while self.next().is_some_and(|r| valid.contains(r)) {}
        self.backup();
    }

    fn errorf(&mut self, msg: String) -> Option<State> {
        self.item = Some(Item { kind: Kind::Error, pos: self.start, val: ItemVal::Msg(msg), line: self.start_line });
        self.start = 0;
        self.pos = 0;
        self.input = "";
        self.dead = true;
        None
    }

    pub fn next_item(&mut self) -> Item<'s> {
        self.item = Some(Item { kind: Kind::Eof, pos: self.pos, val: ItemVal::Src("EOF"), line: self.start_line });
        let mut state = if self.inside_action { State::InsideAction } else { State::Text };
        while let Some(s) = self.step(state) {
            state = s;
        }
        self.item.take().unwrap_or(Item { kind: Kind::Eof, pos: self.pos, val: ItemVal::Src("EOF"), line: self.line })
    }

    fn step(&mut self, s: State) -> Option<State> {
        match s {
            State::Text => self.lex_text(),
            State::LeftDelim => self.lex_left_delim(),
            State::Comment => self.lex_comment(),
            State::RightDelim => self.lex_right_delim(),
            State::InsideAction => self.lex_inside_action(),
            State::Space => self.lex_space(),
            State::Identifier => self.lex_identifier(),
            State::Field => self.lex_field_or_variable(Kind::Field),
            State::Variable => {
                if self.at_terminator() {
                    return self.emit(Kind::Variable);
                }
                self.lex_field_or_variable(Kind::Variable)
            }
            State::Char => self.lex_char(),
            State::Number => self.lex_number(),
            State::Quote => self.lex_quote(),
            State::RawQuote => self.lex_raw_quote(),
        }
    }

    fn lex_text(&mut self) -> Option<State> {
        if self.dead {
            return self.emit(Kind::Eof);
        }
        if let Some(x) = self.rest().find(LEFT) {
            if x > 0 {
                self.pos += x;
                let delim_end = self.pos + LEFT.len();
                let mut trim = 0;
                if has_left_trim(tail(self.input, delim_end)) {
                    let s = self.input.get(self.start..self.pos).unwrap_or("");
                    trim = s.len() - s.trim_end_matches(is_space).len();
                }
                self.pos -= trim;
                self.line += count_nl(self.input.get(self.start..self.pos).unwrap_or(""));
                let i = self.this_item(Kind::Text);
                self.pos += trim;
                self.ignore();
                if !i.val().is_empty() {
                    return self.emit_item(i);
                }
            }
            return Some(State::LeftDelim);
        }
        self.pos = self.input.len();
        if self.pos > self.start {
            self.line += count_nl(self.input.get(self.start..self.pos).unwrap_or(""));
            return self.emit(Kind::Text);
        }
        self.emit(Kind::Eof)
    }

    fn at_right_delim(&self) -> (bool, bool) {
        let rest = self.rest();
        if has_right_trim(rest) && tail(rest, TRIM_MARKER_LEN).starts_with(RIGHT) {
            return (true, true);
        }
        (rest.starts_with(RIGHT), false)
    }

    fn lex_left_delim(&mut self) -> Option<State> {
        self.pos += LEFT.len();
        let trim = has_left_trim(self.rest());
        let after = if trim { TRIM_MARKER_LEN } else { 0 };
        if tail(self.input, self.pos + after).starts_with(LEFT_COMMENT) {
            self.pos += after;
            self.ignore();
            return Some(State::Comment);
        }
        let i = self.this_item(Kind::LeftDelim);
        self.inside_action = true;
        self.pos += after;
        self.ignore();
        self.paren_depth = 0;
        self.emit_item(i)
    }

    fn lex_comment(&mut self) -> Option<State> {
        self.pos += LEFT_COMMENT.len();
        let Some(x) = self.rest().find(RIGHT_COMMENT) else {
            return self.errorf("unclosed comment".into());
        };
        self.pos += x + RIGHT_COMMENT.len();
        let (delim, trim) = self.at_right_delim();
        if !delim {
            return self.errorf("comment ends before closing delimiter".into());
        }
        self.line += count_nl(self.input.get(self.start..self.pos).unwrap_or(""));
        let _comment = self.this_item(Kind::Comment);
        if trim {
            self.pos += TRIM_MARKER_LEN;
        }
        self.pos += RIGHT.len();
        if trim {
            let r = self.rest();
            self.pos += r.len() - r.trim_start_matches(is_space).len();
        }
        self.ignore();
        Some(State::Text)
    }

    fn lex_right_delim(&mut self) -> Option<State> {
        let (_, trim) = self.at_right_delim();
        if trim {
            self.pos += TRIM_MARKER_LEN;
            self.ignore();
        }
        self.pos += RIGHT.len();
        let i = self.this_item(Kind::RightDelim);
        if trim {
            let r = self.rest();
            self.pos += r.len() - r.trim_start_matches(is_space).len();
            self.ignore();
        }
        self.inside_action = false;
        self.emit_item(i)
    }

    fn lex_inside_action(&mut self) -> Option<State> {
        let (delim, _) = self.at_right_delim();
        if delim {
            if self.paren_depth == 0 {
                return Some(State::RightDelim);
            }
            return self.errorf("unclosed left paren".into());
        }
        let Some(r) = self.next() else {
            return self.errorf("unclosed action".into());
        };
        match r {
            _ if is_space(r) => {
                self.backup();
                Some(State::Space)
            }
            '=' => self.emit(Kind::Assign),
            ':' => {
                if self.next() != Some('=') {
                    return self.errorf("expected :=".into());
                }
                self.emit(Kind::Declare)
            }
            '|' => self.emit(Kind::Pipe),
            '"' => Some(State::Quote),
            '`' => Some(State::RawQuote),
            '$' => Some(State::Variable),
            '\'' => Some(State::Char),
            '.' if self.rest().as_bytes().first().is_some_and(|c| !c.is_ascii_digit()) => Some(State::Field),
            '.' | '+' | '-' | '0'..='9' => {
                self.backup();
                Some(State::Number)
            }
            _ if is_alnum(r) => {
                self.backup();
                Some(State::Identifier)
            }
            '(' => {
                self.paren_depth += 1;
                self.emit(Kind::LeftParen)
            }
            ')' => {
                self.paren_depth -= 1;
                if self.paren_depth < 0 {
                    return self.errorf("unexpected right paren".into());
                }
                self.emit(Kind::RightParen)
            }
            _ if r.is_ascii() && !r.is_ascii_control() => self.emit(Kind::Char),
            _ => self.errorf(format!("unrecognized character in action: {}", super::fmt::sharp_u(r))),
        }
    }

    fn lex_space(&mut self) -> Option<State> {
        let mut n = 0;
        while self.peek().is_some_and(is_space) {
            self.next();
            n += 1;
        }
        let back = tail(self.input, self.pos.saturating_sub(1));
        if has_right_trim(back) && tail(back, TRIM_MARKER_LEN).starts_with(RIGHT) {
            self.backup();
            if n == 1 {
                return Some(State::RightDelim);
            }
        }
        self.emit(Kind::Space)
    }

    fn lex_identifier(&mut self) -> Option<State> {
        loop {
            let r = self.next();
            if r.is_some_and(is_alnum) {
                continue;
            }
            self.backup();
            let word = self.input.get(self.start..self.pos).unwrap_or("");
            if !self.at_terminator() {
                return self.errorf(format!("bad character {}", r.map(super::fmt::sharp_u).unwrap_or_default()));
            }
            if let Some(k) = keyword(word) {
                return self.emit(k);
            }
            if word.starts_with('.') {
                return self.emit(Kind::Field);
            }
            if word == "true" || word == "false" {
                return self.emit(Kind::Bool);
            }
            return self.emit(Kind::Identifier);
        }
    }

    fn lex_field_or_variable(&mut self, kind: Kind) -> Option<State> {
        if self.at_terminator() {
            return self.emit(if kind == Kind::Variable { Kind::Variable } else { Kind::Dot });
        }
        let mut r;
        loop {
            r = self.next();
            if !r.is_some_and(is_alnum) {
                self.backup();
                break;
            }
        }
        if !self.at_terminator() {
            return self.errorf(format!("bad character {}", r.map(super::fmt::sharp_u).unwrap_or_default()));
        }
        self.emit(kind)
    }

    fn at_terminator(&mut self) -> bool {
        match self.peek() {
            None => true,
            Some(r) if is_space(r) => true,
            Some('.' | ',' | '|' | ':' | ')' | '(') => true,
            _ => self.rest().starts_with(RIGHT),
        }
    }

    fn lex_char(&mut self) -> Option<State> {
        loop {
            match self.next() {
                Some('\\') => {
                    if matches!(self.next(), Some(r) if r != '\n') {
                        continue;
                    }
                    return self.errorf("unterminated character constant".into());
                }
                None | Some('\n') => return self.errorf("unterminated character constant".into()),
                Some('\'') => break,
                _ => {}
            }
        }
        self.emit(Kind::CharConstant)
    }

    fn lex_number(&mut self) -> Option<State> {
        if !self.scan_number() {
            let s = self.input.get(self.start..self.pos).unwrap_or("").to_owned();
            return self.errorf(format!("bad number syntax: {}", super::fmt::quote(&s)));
        }
        if matches!(self.peek(), Some('+' | '-')) {
            if !self.scan_number() || self.input.as_bytes().get(self.pos.wrapping_sub(1)) != Some(&b'i') {
                let s = self.input.get(self.start..self.pos).unwrap_or("").to_owned();
                return self.errorf(format!("bad number syntax: {}", super::fmt::quote(&s)));
            }
            return self.emit(Kind::Complex);
        }
        self.emit(Kind::Number)
    }

    fn scan_number(&mut self) -> bool {
        self.accept("+-");
        let mut digits = "0123456789_";
        if self.accept("0") {
            if self.accept("xX") {
                digits = "0123456789abcdefABCDEF_";
            } else if self.accept("oO") {
                digits = "01234567_";
            } else if self.accept("bB") {
                digits = "01_";
            }
        }
        self.accept_run(digits);
        if self.accept(".") {
            self.accept_run(digits);
        }
        if digits.len() == 11 && self.accept("eE") {
            self.accept("+-");
            self.accept_run("0123456789_");
        }
        if digits.len() == 23 && self.accept("pP") {
            self.accept("+-");
            self.accept_run("0123456789_");
        }
        self.accept("i");
        if self.peek().is_some_and(is_alnum) {
            self.next();
            return false;
        }
        true
    }

    fn lex_quote(&mut self) -> Option<State> {
        loop {
            match self.next() {
                Some('\\') => {
                    if matches!(self.next(), Some(r) if r != '\n') {
                        continue;
                    }
                    return self.errorf("unterminated quoted string".into());
                }
                None | Some('\n') => return self.errorf("unterminated quoted string".into()),
                Some('"') => break,
                _ => {}
            }
        }
        self.emit(Kind::String)
    }

    fn lex_raw_quote(&mut self) -> Option<State> {
        loop {
            match self.next() {
                None => return self.errorf("unterminated raw quoted string".into()),
                Some('`') => break,
                _ => {}
            }
        }
        self.emit(Kind::RawString)
    }
}

pub(crate) fn count_nl(s: &str) -> usize {
    s.bytes().filter(|&b| b == b'\n').count()
}
