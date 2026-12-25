//! Parts of a template as messages show them.

use super::text::quote_bytes;
use super::{Call, Operand, Program, Span, Term};
use core::fmt::Write as _;

/// Messages can repeat the source, but only so much of it.
pub(super) fn operand(program: &Program, operand: &Operand) -> String {
    let mut out = String::new();
    write_operand(program, operand, &mut out);
    out
}

/// `escapers` are the names of those that come after what is in the source.
pub(super) fn pipe(program: &Program, pipe: u32) -> String {
    let mut out = String::new();
    write_pipe(program, pipe, &mut out);
    out
}

pub(super) fn command(program: &Program, command: Span) -> String {
    let mut out = String::new();
    write_command(program, command, &mut out);
    out
}

pub(super) fn call(program: &Program, call: &Call) -> String {
    let mut out = format!("{{{{template {}", quote_bytes(program.bytes(call.name)));
    if let Some(pipe) = call.pipe {
        out.push(' ');
        write_pipe(program, pipe, &mut out);
    }
    out.push_str("}}");
    out
}

fn write_pipe(program: &Program, pipe: u32, out: &mut String) {
    let Some(pipe) = program.pipes.get(pipe as usize) else { return };
    let variables = pipe.variables.of(&program.variables);
    for (index, variable) in variables.iter().enumerate() {
        out.push_str(if index > 0 { ", " } else { "" });
        out.push_str(program.name(variable.name));
    }
    if !variables.is_empty() {
        out.push_str(if pipe.assigns { " = " } else { " := " });
    }
    for (index, command) in pipe.commands.of(&program.commands).iter().enumerate() {
        out.push_str(if index > 0 { " | " } else { "" });
        write_command(program, *command, out);
    }
}

fn write_command(program: &Program, command: Span, out: &mut String) {
    for (index, operand) in command.of(&program.operands).iter().enumerate() {
        out.push_str(if index > 0 { " " } else { "" });
        write_operand(program, operand, out);
    }
}

fn write_operand(program: &Program, operand: &Operand, out: &mut String) {
    let fields = match operand.term {
        Term::Dot => return out.push('.'),
        Term::Nil => return out.push_str("nil"),
        Term::Bool(value) => {
            let _ = write!(out, "{value}");
            return;
        }
        Term::Number { source, .. } | Term::Str { source, .. } => return out.push_str(program.name(source)),
        Term::Field { fields } => fields,
        Term::Variable { variable, fields } => {
            out.push_str(program.name(variable.name));
            fields
        }
        Term::Function { name, fields, .. } => {
            out.push_str(program.name(name));
            fields
        }
        Term::Pipe { pipe, fields } => {
            out.push('(');
            write_pipe(program, pipe, out);
            out.push(')');
            fields
        }
    };
    for field in fields.of(&program.fields) {
        out.push('.');
        out.push_str(program.name(*field));
    }
}
