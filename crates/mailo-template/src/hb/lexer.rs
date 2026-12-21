//! Tokenizer, a line-for-line port of raymond's `lexer` package.

use super::is_go_space;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Error,
    Eof,
    Open,
    Close,
    OpenRawBlock,
    CloseRawBlock,
    OpenEndRawBlock,
    OpenUnescaped,
    CloseUnescaped,
    OpenBlock,
    OpenEndBlock,
    Inverse,
    OpenInverse,
    OpenInverseChain,
    OpenPartial,
    Comment,
    OpenSexpr,
    CloseSexpr,
    Equals,
    Data,
    Sep,
    OpenBlockParams,
    CloseBlockParams,
    Content,
    Id,
    Str,
    Number,
    Boolean,
}

#[derive(Debug, Clone)]
pub(crate) struct Token {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
    pub line: usize,
    /// For [`Kind::Str`], the value with escaped delimiters replaced; for
    /// [`Kind::Error`], the message.
    pub text: Option<Box<str>>,
}

/// Characters that cannot appear in an identifier.
const UNALLOWED_ID: &str = " \n\t!\"#%&'()*+,./;<=>@[\\]^`{|}~";

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Content,
    EscapedOpen,
    OpenMustache,
    CloseMustache,
    Expression,
    Comment,
    Ignorable,
    Str,
    Number,
    Identifier,
    PathLiteral,
    Done,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CloseComment {
    Dash,
    Plain,
}

struct Lexer<'s> {
    input: &'s str,
    pos: usize,
    start: usize,
    line: usize,
    width: usize,
    raw_block: bool,
    close_comment: CloseComment,
    tokens: Vec<Token>,
}

/// Scan `input` into tokens, ending with [`Kind::Eof`] or [`Kind::Error`].
pub(crate) fn scan(input: &str) -> Vec<Token> {
    let mut l = Lexer {
        input,
        pos: 0,
        start: 0,
        line: 1,
        width: 0,
        raw_block: false,
        close_comment: CloseComment::Plain,
        tokens: Vec::new(),
    };
    let mut state = State::Content;
    while state != State::Done {
        state = match state {
            State::Content => l.lex_content(),
            State::EscapedOpen => l.lex_escaped_open(),
            State::OpenMustache => l.lex_open_mustache(),
            State::CloseMustache => l.lex_close_mustache(),
            State::Expression => l.lex_expression(),
            State::Comment => l.lex_comment(),
            State::Ignorable => l.lex_ignorable(),
            State::Str => l.lex_string(),
            State::Number => l.lex_number(),
            State::Identifier => l.lex_identifier(),
            State::PathLiteral => l.lex_path_literal(),
            State::Done => State::Done,
        };
    }
    l.tokens
}

impl<'s> Lexer<'s> {
    fn rest(&self) -> &'s str {
        self.input.get(self.pos..).unwrap_or("")
    }

    fn next(&mut self) -> Option<char> {
        match self.rest().chars().next() {
            Some(c) => {
                self.width = c.len_utf8();
                self.pos += self.width;
                Some(c)
            }
            None => {
                self.width = 0;
                None
            }
        }
    }

    fn backup(&mut self) {
        self.pos -= self.width;
    }

    fn peek(&mut self) -> Option<char> {
        let c = self.next();
        self.backup();
        c
    }

    fn ignore(&mut self) {
        self.start = self.pos;
    }

    fn produce(&mut self, kind: Kind, text: Option<Box<str>>) {
        let val = self.input.get(self.start..self.pos).unwrap_or("");
        let newlines = val.bytes().filter(|&b| b == b'\n').count();
        self.tokens.push(Token { kind, start: self.start, end: self.pos, line: self.line, text });
        self.start = self.pos;
        self.line += newlines;
    }

    fn emit(&mut self, kind: Kind) {
        self.produce(kind, None);
    }

    fn emit_content(&mut self) {
        if self.pos > self.start {
            self.emit(Kind::Content);
        }
    }

    fn errorf(&mut self, msg: &str) -> State {
        self.tokens.push(Token {
            kind: Kind::Error,
            start: self.start,
            end: self.pos,
            line: self.line,
            text: Some(Box::from(msg)),
        });
        State::Done
    }

    fn accept(&mut self, valid: &str) -> bool {
        match self.next() {
            Some(c) if valid.contains(c) => true,
            _ => {
                self.backup();
                false
            }
        }
    }

    fn accept_run(&mut self, valid: &str) {
        while let Some(c) = self.next() {
            if !valid.contains(c) {
                break;
            }
        }
        self.backup();
    }

    fn is(&self, s: &str) -> bool {
        self.rest().starts_with(s)
    }

    fn lex_content(&mut self) -> State {
        let mut next = None;
        if self.raw_block {
            match self.rest().find("{{{{/") {
                Some(i) => {
                    self.raw_block = false;
                    self.pos += i;
                    next = Some(State::OpenMustache);
                }
                None => return self.errorf("Unclosed raw block"),
            }
        } else if self.is("\\\\{{") {
            self.next();
            self.emit_content();
            self.next();
            self.ignore();
            next = Some(State::Content);
        } else if self.is("\\{{") {
            next = Some(State::EscapedOpen);
        } else if open_comment(self.rest(), true).is_some() {
            self.close_comment = CloseComment::Dash;
            next = Some(State::Comment);
        } else if open_comment(self.rest(), false).is_some() {
            self.close_comment = CloseComment::Plain;
            next = Some(State::Comment);
        } else if self.is("{{") {
            next = Some(State::OpenMustache);
        }
        if let Some(n) = next {
            self.emit_content();
            return n;
        }
        if self.next().is_none() {
            self.emit_content();
            self.emit(Kind::Eof);
            return State::Done;
        }
        State::Content
    }

    fn lex_escaped_open(&mut self) -> State {
        self.next();
        self.ignore();
        while self.peek() == Some('{') {
            self.next();
        }
        State::Content
    }

    fn lex_open_mustache(&mut self) -> State {
        let r = self.rest();
        let mut next = State::Expression;
        let (len, kind) = if r.starts_with("{{{{/") {
            (5, Kind::OpenEndRawBlock)
        } else if r.starts_with("{{{{") {
            self.raw_block = true;
            (4, Kind::OpenRawBlock)
        } else if let Some(n) = tilde_then(r, '{') {
            (n, Kind::OpenUnescaped)
        } else if let Some(n) = tilde_then(r, '#') {
            (n, Kind::OpenBlock)
        } else if let Some(n) = tilde_then(r, '/') {
            (n, Kind::OpenEndBlock)
        } else if let Some(n) = tilde_then(r, '>') {
            (n, Kind::OpenPartial)
        } else if let Some(n) = inverse(r) {
            next = State::Content;
            (n, Kind::Inverse)
        } else if let Some(n) = tilde_then(r, '^') {
            (n, Kind::OpenInverse)
        } else if let Some(n) = open_inverse_chain(r) {
            (n, Kind::OpenInverseChain)
        } else {
            // `{{~?&?`
            let mut n = 2;
            if r.as_bytes().get(n) == Some(&b'~') {
                n += 1;
            }
            if r.as_bytes().get(n) == Some(&b'&') {
                n += 1;
            }
            (n, Kind::Open)
        };
        self.pos += len;
        self.emit(kind);
        next
    }

    fn lex_close_mustache(&mut self) -> State {
        let r = self.rest();
        let (len, kind) = if r.starts_with("}}}}") {
            (4, Kind::CloseRawBlock)
        } else if r.starts_with("}}}") {
            (3, Kind::CloseUnescaped)
        } else if r.starts_with("}~}}") {
            (4, Kind::CloseUnescaped)
        } else if r.starts_with("}}") {
            (2, Kind::Close)
        } else {
            // "~}}"
            (3, Kind::Close)
        };
        self.pos += len;
        self.emit(kind);
        State::Content
    }

    fn lex_expression(&mut self) -> State {
        if self.is("}}") || self.is("~}}") || self.is("}~}}") {
            return State::CloseMustache;
        }
        let r = self.rest();
        if let Some(n) = open_block_params(r) {
            self.pos += n;
            self.emit(Kind::OpenBlockParams);
            return State::Expression;
        }
        if r.starts_with("..") {
            self.pos += 2;
            self.emit(Kind::Id);
            return State::Expression;
        }
        if r.starts_with('.') && r.chars().nth(1).is_some_and(|c| is_go_space(c) || "=~}/)|".contains(c)) {
            self.pos += 1;
            self.emit(Kind::Id);
            return State::Expression;
        }
        for (word, len) in [("true", 4), ("false", 5)] {
            if r.starts_with(word)
                && r.get(len..).and_then(|s| s.chars().next()).is_some_and(|c| is_go_space(c) || "~})".contains(c))
            {
                self.pos += len;
                self.emit(Kind::Boolean);
                return State::Expression;
            }
        }
        match self.next() {
            None => self.errorf("Unclosed expression"),
            Some(c) if is_ignorable(c) => State::Ignorable,
            Some('(') => {
                self.emit(Kind::OpenSexpr);
                State::Expression
            }
            Some(')') => {
                self.emit(Kind::CloseSexpr);
                State::Expression
            }
            Some('=') => {
                self.emit(Kind::Equals);
                State::Expression
            }
            Some('@') => {
                self.emit(Kind::Data);
                State::Expression
            }
            Some('"' | '\'') => {
                self.backup();
                State::Str
            }
            Some('/' | '.') => {
                self.emit(Kind::Sep);
                State::Expression
            }
            Some('|') => {
                self.emit(Kind::CloseBlockParams);
                State::Expression
            }
            Some('+' | '-' | '0'..='9') => {
                self.backup();
                State::Number
            }
            Some('[') => State::PathLiteral,
            Some(c) if !UNALLOWED_ID.contains(c) => {
                self.backup();
                State::Identifier
            }
            Some(_) => self.errorf("Unexpected character in expression"),
        }
    }

    fn lex_comment(&mut self) -> State {
        if let Some(n) = close_comment(self.rest(), self.close_comment) {
            self.pos += n;
            self.emit(Kind::Comment);
            return State::Content;
        }
        if self.next().is_none() {
            return self.errorf("Unclosed comment");
        }
        State::Comment
    }

    fn lex_ignorable(&mut self) -> State {
        while self.peek().is_some_and(is_ignorable) {
            self.next();
        }
        self.ignore();
        State::Expression
    }

    fn lex_string(&mut self) -> State {
        let delim = self.next().unwrap_or('"');
        let mut prev = '\0';
        self.ignore();
        loop {
            match self.next() {
                None | Some('\n') => return self.errorf("Unterminated string"),
                Some(c) if c == delim && prev != '\\' => break,
                Some(c) => prev = c,
            }
        }
        self.backup();
        let raw = self.input.get(self.start..self.pos).unwrap_or("");
        let mut d = [0u8; 4];
        let delim_str: &str = delim.encode_utf8(&mut d);
        let text = raw.replace(&format!("\\{delim_str}"), delim_str);
        self.produce(Kind::Str, Some(text.into_boxed_str()));
        self.next();
        self.ignore();
        State::Expression
    }

    fn lex_number(&mut self) -> State {
        if !self.scan_number() {
            return self.errorf("bad number syntax");
        }
        if matches!(self.peek(), Some('+' | '-'))
            && (!self.scan_number() || self.input.as_bytes().get(self.pos.wrapping_sub(1)) != Some(&b'i'))
        {
            return self.errorf("bad number syntax");
        }
        self.emit(Kind::Number);
        State::Expression
    }

    fn scan_number(&mut self) -> bool {
        self.accept("+-");
        let mut digits = "0123456789";
        if self.accept("0") && self.accept("xX") {
            digits = "0123456789abcdefABCDEF";
        }
        self.accept_run(digits);
        if self.accept(".") {
            self.accept_run(digits);
        }
        if self.accept("eE") {
            self.accept("+-");
            self.accept_run("0123456789");
        }
        self.accept("i");
        if self.peek().is_some_and(|c| c == '_' || c.is_alphabetic() || c.is_numeric()) {
            self.next();
            return false;
        }
        true
    }

    fn lex_identifier(&mut self) -> State {
        let n = self.rest().find(|c| UNALLOWED_ID.contains(c)).unwrap_or(self.rest().len());
        if n == 0 {
            return self.errorf("Identifier expected");
        }
        self.pos += n;
        self.emit(Kind::Id);
        State::Expression
    }

    fn lex_path_literal(&mut self) -> State {
        loop {
            match self.next() {
                None | Some('\n') => return self.errorf("Unterminated path literal"),
                Some(']') => break,
                Some(_) => {}
            }
        }
        self.emit(Kind::Id);
        State::Expression
    }
}

fn is_ignorable(c: char) -> bool {
    c == ' ' || c == '\t' || c == '\n'
}

/// Length of `{{~?c` at the start of `r`.
fn tilde_then(r: &str, c: char) -> Option<usize> {
    let b = r.as_bytes();
    if !r.starts_with("{{") {
        return None;
    }
    let mut n = 2;
    if b.get(n) == Some(&b'~') {
        n += 1;
    }
    (b.get(n).copied() == Some(c as u8)).then_some(n + 1)
}

fn skip_space(r: &str, mut i: usize) -> usize {
    while r.as_bytes().get(i).is_some_and(|&c| is_go_space(c as char)) {
        i += 1;
    }
    i
}

/// `{{~?^\s*~?}}` or `{{~?\s*else\s*~?}}`.
fn inverse(r: &str) -> Option<usize> {
    if !r.starts_with("{{") {
        return None;
    }
    let b = r.as_bytes();
    let mut i = 2;
    if b.get(i) == Some(&b'~') {
        i += 1;
    }
    let close = |mut i: usize| -> Option<usize> {
        i = skip_space(r, i);
        if b.get(i) == Some(&b'~') {
            i += 1;
        }
        r.get(i..)?.starts_with("}}").then_some(i + 2)
    };
    if b.get(i) == Some(&b'^') {
        if let Some(n) = close(i + 1) {
            return Some(n);
        }
    }
    let j = skip_space(r, i);
    if r.get(j..)?.starts_with("else") {
        return close(j + 4);
    }
    None
}

/// `{{~?\s*else`.
fn open_inverse_chain(r: &str) -> Option<usize> {
    if !r.starts_with("{{") {
        return None;
    }
    let mut i = 2;
    if r.as_bytes().get(i) == Some(&b'~') {
        i += 1;
    }
    let j = skip_space(r, i);
    r.get(j..)?.starts_with("else").then_some(j + 4)
}

/// `as\s+|`.
fn open_block_params(r: &str) -> Option<usize> {
    if !r.starts_with("as") {
        return None;
    }
    let j = skip_space(r, 2);
    (j > 2 && r.as_bytes().get(j) == Some(&b'|')).then_some(j + 1)
}

/// `{{~?!--\s*` (dash) or `{{~?!\s*`.
pub(crate) fn open_comment(r: &str, dash: bool) -> Option<usize> {
    if !r.starts_with("{{") {
        return None;
    }
    let mut i = 2;
    if r.as_bytes().get(i) == Some(&b'~') {
        i += 1;
    }
    if r.as_bytes().get(i) != Some(&b'!') {
        return None;
    }
    i += 1;
    if dash {
        if !r.get(i..)?.starts_with("--") {
            return None;
        }
        i += 2;
    }
    Some(skip_space(r, i))
}

/// `\s*--~?}}` (dash) or `\s*~?}}`.
fn close_comment(r: &str, kind: CloseComment) -> Option<usize> {
    let mut i = skip_space(r, 0);
    if kind == CloseComment::Dash {
        if !r.get(i..)?.starts_with("--") {
            return None;
        }
        i += 2;
    }
    if r.as_bytes().get(i) == Some(&b'~') {
        i += 1;
    }
    r.get(i..)?.starts_with("}}").then_some(i + 2)
}
