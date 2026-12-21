//! Handlebars, as raymond (github.com/aymerick/raymond v2.0.2) reads and
//! renders it: lexer, parser and whitespace rules ported from its sources,
//! and an evaluator with its built-in helpers and quirks.

mod ast;
mod eval;
mod lexer;
mod parser;
mod whitespace;

pub(crate) use eval::{Scratch, render};
pub(crate) use parser::parse;

pub(crate) use ast::Program;

/// Go's `\s` in a regexp: `[\t\n\f\r ]`.
pub(crate) fn is_go_space(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\x0c' | '\r' | ' ')
}

pub(crate) fn is_go_space_byte(c: u8) -> bool {
    matches!(c, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}
