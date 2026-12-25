//! Source to tokens, one at a time.

use super::Span;
use super::text::{escape_char, quote};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Text,
    Open,
    Close,
    /// The end of the source.
    Finish,
    /// The source is broken here; [`Lexer::error`] says how.
    Error,
    Bool,
    /// A character that means nothing here.
    Char,
    CharConstant,
    Complex,
    Number,
    Declare,
    Assign,
    Dot,
    Field,
    Word,
    LeftParen,
    RightParen,
    Pipe,
    RawString,
    String,
    Space,
    Variable,
    Block,
    Break,
    Continue,
    Define,
    Else,
    End,
    If,
    Nil,
    Range,
    Template,
    With,
}

impl Kind {
    fn of_word(word: &str) -> Kind {
        match word {
            "block" => Kind::Block,
            "break" => Kind::Break,
            "continue" => Kind::Continue,
            "define" => Kind::Define,
            "else" => Kind::Else,
            "end" => Kind::End,
            "false" | "true" => Kind::Bool,
            "if" => Kind::If,
            "nil" => Kind::Nil,
            "range" => Kind::Range,
            "template" => Kind::Template,
            "with" => Kind::With,
            _ => Kind::Word,
        }
    }

    pub fn is_keyword(self) -> bool {
        matches!(
            self,
            Kind::Dot
                | Kind::Block
                | Kind::Break
                | Kind::Continue
                | Kind::Define
                | Kind::Else
                | Kind::End
                | Kind::If
                | Kind::Nil
                | Kind::Range
                | Kind::Template
                | Kind::With
        )
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Token {
    pub kind: Kind,
    pub at: Span,
    /// The line it starts on.
    pub line: u32,
}

/// Where the lexer is; to look ahead, keep a copy and go back to it.
#[derive(Clone, Copy)]
struct Place {
    pos: usize,
    line: u32,
    inside: bool,
    parens: u32,
}

pub(super) struct Lexer<'s> {
    src: &'s str,
    place: Place,
    peeked: Option<(Token, Place)>,
    /// The line of the furthest token that was read.
    pub line: u32,
    pub error: String,
}

/// Blanks around `{{-` and `-}}`.
fn blank(byte: Option<&u8>) -> bool {
    matches!(byte, Some(b' ' | b'\t' | b'\r' | b'\n'))
}

fn word_char(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

impl<'s> Lexer<'s> {
    pub fn new(src: &'s str) -> Lexer<'s> {
        Lexer {
            src,
            place: Place { pos: 0, line: 1, inside: false, parens: 0 },
            peeked: None,
            line: 1,
            error: String::new(),
        }
    }

    pub fn next(&mut self) -> Token {
        if let Some((token, after)) = self.peeked.take() {
            self.place = after;
            return token;
        }
        let token = if self.place.inside { self.inside() } else { self.outside() };
        self.line = self.line.max(token.line);
        token
    }

    pub fn peek(&mut self) -> Token {
        if let Some((token, _)) = self.peeked {
            return token;
        }
        let before = self.place;
        let token = self.next();
        self.peeked = Some((token, self.place));
        self.place = before;
        token
    }

    /// The next token that is not a space.
    pub fn next_solid(&mut self) -> Token {
        self.skip_space();
        self.next()
    }

    pub fn peek_solid(&mut self) -> Token {
        self.skip_space();
        self.peek()
    }

    fn skip_space(&mut self) {
        while self.peek().kind == Kind::Space {
            self.next();
        }
    }

    /// Where the next token starts, when none has been peeked at.
    pub fn at(&self) -> u32 {
        self.place.pos as u32
    }

    /// Go back to where `token`, which is on this side of any `{{`, starts.
    pub fn back_to(&mut self, token: Token) {
        self.peeked = None;
        self.place = Place { pos: token.at.start as usize, line: token.line, ..self.place };
    }

    fn rest(&self) -> &'s str {
        self.src.get(self.place.pos..).unwrap_or_default()
    }

    fn byte(&self, ahead: usize) -> Option<&'s u8> {
        self.src.as_bytes().get(self.place.pos + ahead)
    }

    /// Move on by `length` bytes.
    fn skip(&mut self, length: usize) {
        let passed = self.rest().as_bytes().get(..length).unwrap_or_default();
        self.place.line += passed.iter().filter(|b| **b == b'\n').count() as u32;
        self.place.pos += length;
    }

    fn token(&mut self, kind: Kind, length: usize) -> Token {
        let (start, line) = (self.place.pos, self.place.line);
        self.skip(length);
        Token { kind, at: Span::new(start, start + length), line }
    }

    fn fail(&mut self, message: String, length: usize) -> Token {
        self.skip(length);
        self.error = message;
        // Nothing can be read after this.
        self.place = Place { pos: self.src.len(), line: self.place.line, inside: false, parens: 0 };
        Token { kind: Kind::Error, at: Span::new(self.place.pos, self.place.pos), line: self.place.line }
    }

    fn skip_blanks(&mut self) {
        let length = self.rest().bytes().take_while(|b| blank(Some(b))).count();
        self.skip(length);
    }

    fn outside(&mut self) -> Token {
        loop {
            let rest = self.rest();
            if rest.is_empty() {
                return self.token(Kind::Finish, 0);
            }
            let length = rest.find("{{").unwrap_or(rest.len());
            if length > 0 {
                let trimmed = match rest.get(length..) {
                    Some(open) if open.starts_with("{{-") && blank(open.as_bytes().get(3)) => {
                        rest.get(..length).unwrap_or_default().trim_end_matches([' ', '\t', '\r', '\n']).len()
                    }
                    _ => length,
                };
                let text = self.token(Kind::Text, trimmed);
                self.skip(length - trimmed);
                if trimmed > 0 {
                    return text;
                }
                continue;
            }
            let open = if self.byte(2) == Some(&b'-') && blank(self.byte(3)) { 4 } else { 2 };
            if !rest.get(open..).unwrap_or_default().starts_with("/*") {
                self.place.inside = true;
                self.place.parens = 0;
                return self.token(Kind::Open, open);
            }
            let Some(comment) = rest.get(open + 2..).and_then(|rest| rest.find("*/")) else {
                return self.fail("unclosed comment".to_owned(), 0);
            };
            let line = self.place.line;
            self.skip(open + 2 + comment + 2);
            match self.closes() {
                Some(length) => {
                    self.skip(length);
                    if length > 2 {
                        self.skip_blanks();
                    }
                }
                None => {
                    self.place.line = line;
                    return self.fail("comment ends before closing delimiter".to_owned(), 0);
                }
            }
        }
    }

    /// The length of the `}}` or ` -}}` that comes next, if one does.
    fn closes(&self) -> Option<usize> {
        let rest = self.rest();
        if rest.starts_with("}}") {
            return Some(2);
        }
        (blank(rest.as_bytes().first()) && rest.get(1..).is_some_and(|rest| rest.starts_with("-}}"))).then_some(4)
    }

    fn inside(&mut self) -> Token {
        if let Some(length) = self.closes() {
            if self.place.parens > 0 {
                return self.fail("unclosed left paren".to_owned(), 0);
            }
            self.skip(length - 2);
            let token = self.token(Kind::Close, 2);
            if length > 2 {
                self.skip_blanks();
            }
            self.place.inside = false;
            return token;
        }
        let rest = self.rest();
        let Some(first) = rest.chars().next() else {
            return self.fail("unclosed action".to_owned(), 0);
        };
        match first {
            ' ' | '\t' | '\r' | '\n' => {
                let mut length = rest.bytes().take_while(|b| blank(Some(b))).count();
                if rest.get(length..).is_some_and(|rest| rest.starts_with("-}}")) {
                    // The last of them belongs to the ` -}}`.
                    length -= 1;
                }
                self.token(Kind::Space, length)
            }
            '=' => self.token(Kind::Assign, 1),
            ':' if self.byte(1) == Some(&b'=') => self.token(Kind::Declare, 2),
            ':' => self.fail("expected :=".to_owned(), 1),
            '|' => self.token(Kind::Pipe, 1),
            '"' => self.quoted('"', Kind::String, "unterminated quoted string"),
            '\'' => self.quoted('\'', Kind::CharConstant, "unterminated character constant"),
            '`' => match rest.get(1..).and_then(|rest| rest.find('`')) {
                Some(length) => self.token(Kind::RawString, length + 2),
                None => self.fail("unterminated raw quoted string".to_owned(), 0),
            },
            '.' if self.byte(1).is_some_and(|b| !b.is_ascii_digit()) => self.name(Kind::Field, Kind::Dot),
            '$' => self.name(Kind::Variable, Kind::Variable),
            '.' | '+' | '-' | '0'..='9' => self.number(),
            '(' => {
                self.place.parens += 1;
                self.token(Kind::LeftParen, 1)
            }
            ')' => match self.place.parens.checked_sub(1) {
                Some(parens) => {
                    self.place.parens = parens;
                    self.token(Kind::RightParen, 1)
                }
                None => self.fail("unexpected right paren".to_owned(), 1),
            },
            c if word_char(c) => {
                let length = word_length(rest);
                let kind = Kind::of_word(rest.get(..length).unwrap_or_default());
                self.name_of(kind, length)
            }
            ' '..='~' => self.token(Kind::Char, 1),
            c => self.fail(format!("unrecognized character in action: {}", escape_char(c)), c.len_utf8()),
        }
    }

    /// `.name` or `$name`, or `bare` when there is no name.
    fn name(&mut self, kind: Kind, bare: Kind) -> Token {
        let length = 1 + word_length(self.rest().get(1..).unwrap_or_default());
        self.name_of(if length == 1 { bare } else { kind }, length)
    }

    fn name_of(&mut self, kind: Kind, length: usize) -> Token {
        let after = self.rest().get(length..).unwrap_or_default();
        match after.chars().next() {
            None | Some(' ' | '\t' | '\r' | '\n' | '.' | ',' | '|' | ':' | ')' | '(') => self.token(kind, length),
            Some(_) if after.starts_with("}}") => self.token(kind, length),
            Some(c) => self.fail(format!("bad character {}", escape_char(c)), length),
        }
    }

    fn quoted(&mut self, quote: char, kind: Kind, unterminated: &str) -> Token {
        let rest = self.rest();
        let mut escaped = false;
        for (at, c) in rest.char_indices().skip(1) {
            match c {
                '\n' => return self.fail(unterminated.to_owned(), at),
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                c if c == quote => return self.token(kind, at + 1),
                _ => {}
            }
        }
        self.fail(unterminated.to_owned(), rest.len())
    }

    fn number(&mut self) -> Token {
        let rest = self.rest();
        let (length, good) = number_length(rest);
        let bad = |length: usize| format!("bad number syntax: {}", quote(rest.get(..length).unwrap_or_default()));
        if !good {
            return self.fail(bad(length), length);
        }
        let after = rest.get(length..).unwrap_or_default();
        if !after.starts_with(['+', '-']) {
            return self.token(Kind::Number, length);
        }
        let (more, good) = number_length(after);
        let length = length + more;
        if !good || !rest.get(..length).unwrap_or_default().ends_with('i') {
            return self.fail(bad(length), length);
        }
        self.token(Kind::Complex, length)
    }
}

fn word_length(text: &str) -> usize {
    text.find(|c| !word_char(c)).unwrap_or(text.len())
}

/// How long the number at the start of `text` is. When a letter follows it is
/// not a number, and the letter is counted too.
fn number_length(text: &str) -> (usize, bool) {
    fn run(text: &str, digit: fn(&u8) -> bool) -> &str {
        let length = text.bytes().take_while(|b| digit(b) || *b == b'_').count();
        text.get(length..).unwrap_or_default()
    }
    fn exponent(text: &str, letters: [char; 2]) -> &str {
        match text.strip_prefix(letters) {
            Some(rest) => run(rest.strip_prefix(['+', '-']).unwrap_or(rest), u8::is_ascii_digit),
            None => text,
        }
    }
    let mut rest = text.strip_prefix(['+', '-']).unwrap_or(text);
    let mut digit: fn(&u8) -> bool = u8::is_ascii_digit;
    let mut letters = Some(['e', 'E']);
    if let Some(prefixed) = rest.strip_prefix('0') {
        for (prefix, digits, exponent) in [
            (['x', 'X'], u8::is_ascii_hexdigit as fn(&u8) -> bool, Some(['p', 'P'])),
            (['o', 'O'], |b: &u8| (b'0'..=b'7').contains(b), None),
            (['b', 'B'], |b: &u8| matches!(b, b'0' | b'1'), None),
        ] {
            if let Some(digits_follow) = prefixed.strip_prefix(prefix) {
                (rest, digit, letters) = (digits_follow, digits, exponent);
            }
        }
    }
    rest = run(rest, digit);
    if let Some(fraction) = rest.strip_prefix('.') {
        rest = run(fraction, digit);
    }
    if let Some(letters) = letters {
        rest = exponent(rest, letters);
    }
    rest = rest.strip_prefix('i').unwrap_or(rest);
    match rest.chars().next() {
        Some(c) if word_char(c) => (text.len() - rest.len() + c.len_utf8(), false),
        _ => (text.len() - rest.len(), true),
    }
}
