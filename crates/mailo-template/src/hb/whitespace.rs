//! Whitespace control and standalone-line removal, a port of raymond's
//! `parser/whitespace.go`.

use super::ast::{Content, Program, Stmt, Strip};
use super::is_go_space_byte as ws;

pub(crate) fn process(program: &mut Program, src: &str) {
    let mut v = Visitor { root_seen: false, src: src.as_bytes() };
    v.program(program);
}

struct Visitor<'s> {
    root_seen: bool,
    src: &'s [u8],
}

fn value<'a>(src: &'a [u8], c: &Content) -> &'a [u8] {
    src.get(c.start..c.end).unwrap_or_default()
}

fn content_at(body: &mut [Stmt], i: usize) -> Option<&mut Content> {
    match body.get_mut(i) {
        Some(Stmt::Content(c)) => Some(c),
        _ => None,
    }
}

/// `omitRight(body, i, multiple)`: trim the start of `body[i+1]`.
fn omit_right(src: &[u8], body: &mut [Stmt], i: isize, multiple: bool) {
    let Ok(j) = usize::try_from(i + 1) else { return };
    let Some(node) = content_at(body, j) else { return };
    if !multiple && node.right_stripped {
        return;
    }
    let v = value(src, node);
    let cut = if multiple {
        v.iter().position(|&c| !ws(c)).unwrap_or(v.len())
    } else {
        // ^[ \t]*\r?\n?
        let mut k = v.iter().position(|&c| c != b' ' && c != b'\t').unwrap_or(v.len());
        if v.get(k) == Some(&b'\r') && v.get(k + 1) == Some(&b'\n') {
            k += 2;
        } else if v.get(k) == Some(&b'\r') {
            // `\r?\n?` matches a lone \r too.
            k += 1;
        } else if v.get(k) == Some(&b'\n') {
            k += 1;
        }
        k
    };
    node.start += cut;
    node.right_stripped = cut > 0;
}

/// `omitLeft(body, i, multiple)`: trim the end of `body[i-1]`.
fn omit_left(src: &[u8], body: &mut [Stmt], i: usize, multiple: bool) -> bool {
    let Some(j) = i.checked_sub(1) else { return false };
    let Some(node) = content_at(body, j) else { return false };
    if !multiple && node.left_stripped {
        return false;
    }
    let v = value(src, node);
    let keep = if multiple {
        v.iter().rposition(|&c| !ws(c)).map_or(0, |k| k + 1)
    } else {
        v.iter().rposition(|&c| c != b' ' && c != b'\t').map_or(0, |k| k + 1)
    };
    let cut = v.len() - keep;
    node.end -= cut;
    node.left_stripped = cut > 0;
    node.left_stripped
}

/// Whether the whitespace at the end of `v` holds a newline; with `start`,
/// also true when `v` is all whitespace.
fn prev_ws(v: &[u8], start: bool) -> bool {
    let keep = v.iter().rposition(|&c| !ws(c)).map_or(0, |k| k + 1);
    let tail = v.get(keep..).unwrap_or_default();
    tail.contains(&b'\n') || (start && keep == 0)
}

/// Whether the whitespace at the start of `v` holds a newline; with `end`,
/// also true when `v` is all whitespace.
fn next_ws(v: &[u8], end: bool) -> bool {
    let lead = v.iter().position(|&c| !ws(c)).unwrap_or(v.len());
    v.get(..lead).unwrap_or_default().contains(&b'\n') || (end && lead == v.len())
}

fn is_prev_ws_program(src: &[u8], body: &[Stmt], i: usize, is_root: bool) -> bool {
    if i < 1 {
        return is_root;
    }
    match body.get(i - 1) {
        Some(Stmt::Content(c)) => {
            let v = value(src, c);
            if v.is_empty() && c.right_stripped {
                return true;
            }
            prev_ws(v, !(i > 1 || !is_root))
        }
        _ => false,
    }
}

fn is_next_ws_program(src: &[u8], body: &[Stmt], i: isize, is_root: bool) -> bool {
    let Ok(j) = usize::try_from(i + 1) else { return is_root };
    if j >= body.len() {
        return is_root;
    }
    match body.get(j) {
        Some(Stmt::Content(c)) => {
            let v = value(src, c);
            if v.is_empty() && c.left_stripped {
                return true;
            }
            let end = !((i + 2) as usize > body.len() || !is_root);
            next_ws(v, end)
        }
        _ => false,
    }
}

fn is_prev_ws(src: &[u8], body: &[Stmt]) -> bool {
    is_prev_ws_program(src, body, body.len(), false)
}

fn is_next_ws(src: &[u8], body: &[Stmt]) -> bool {
    is_next_ws_program(src, body, -1, false)
}

/// The first program of a chained `else if`, or the inverse itself.
/// raymond's `lastInverse` loop stops at the same program (the chained
/// block's own program is never chained), so this serves for both.
fn with_first_inverse<T>(inv: &mut Program, f: impl FnOnce(&mut Program) -> T) -> T {
    if inv.chained {
        if let Some(Stmt::Block(b)) = inv.body.first_mut() {
            if let Some(p) = b.program.as_mut() {
                return f(p);
            }
        }
    }
    f(inv)
}

impl Visitor<'_> {
    fn program(&mut self, program: &mut Program) {
        let is_root = !self.root_seen;
        self.root_seen = true;
        let src = self.src;
        let body = &mut program.body;
        for i in 0..body.len() {
            let strip = match body.get_mut(i) {
                Some(Stmt::Block(b)) => Some(self.block(b)),
                Some(Stmt::Mustache(m)) => Some(m.strip),
                Some(Stmt::Partial(p)) => Some(inline(p.strip)),
                Some(Stmt::Comment(s)) => Some(inline(*s)),
                _ => None,
            };
            let Some(strip) = strip else { continue };
            let prev = is_prev_ws_program(src, body, i, is_root);
            let next = is_next_ws_program(src, body, i as isize, is_root);
            let open_standalone = strip.open_standalone && prev;
            let close_standalone = strip.close_standalone && next;
            let inline_standalone = strip.inline_standalone && prev && next;
            if strip.close {
                omit_right(src, body, i as isize, true);
            }
            if strip.open && i > 0 {
                omit_left(src, body, i, true);
            }
            if inline_standalone {
                omit_right(src, body, i as isize, false);
                if omit_left(src, body, i, false) && i > 0 {
                    let indent = match body.get(i - 1) {
                        Some(Stmt::Content(c)) => {
                            let orig = src.get(c.orig_start..c.orig_end).unwrap_or_default();
                            let keep = orig.iter().rposition(|&b| b != b' ' && b != b'\t').map_or(0, |k| k + 1);
                            Some((c.orig_start + keep, c.orig_end))
                        }
                        _ => None,
                    };
                    if let (Some(ind), Some(Stmt::Partial(p))) = (indent, body.get_mut(i)) {
                        p.indent = ind;
                    }
                }
            }
            if open_standalone || close_standalone {
                if let Some(Stmt::Block(b)) = body.get_mut(i) {
                    if open_standalone {
                        if let Some(prog) = b.program.as_mut().or(b.inverse.as_mut()) {
                            omit_right(src, &mut prog.body, -1, false);
                        }
                    }
                }
                if open_standalone {
                    omit_left(src, body, i, false);
                }
                if close_standalone {
                    omit_right(src, body, i as isize, false);
                    if let Some(Stmt::Block(b)) = body.get_mut(i) {
                        let prog = match (b.inverse.as_mut(), b.program.as_mut()) {
                            (Some(p), _) => Some(p),
                            (None, p) => p,
                        };
                        if let Some(prog) = prog {
                            let len = prog.body.len();
                            omit_left(src, &mut prog.body, len, false);
                        }
                    }
                }
            }
        }
    }

    fn block(&mut self, block: &mut super::ast::Block) -> Strip {
        if let Some(p) = block.program.as_mut() {
            self.program(p);
        }
        if let Some(p) = block.inverse.as_mut() {
            self.program(p);
        }
        let src = self.src;
        let open_strip = block.open_strip;
        let close_strip = block.close_strip;
        let inverse_strip = block.inverse_strip;
        // `program` is the main body; when there is none, the inverse plays
        // its part and there is no inverse.
        let (program, inverse) = match (&mut block.program, &mut block.inverse) {
            (Some(p), inv) => (p, inv.as_mut()),
            (None, Some(inv)) => (inv, None),
            (None, None) => return Strip::default(),
        };
        let close_prog_prev_ws = match &inverse {
            Some(inv) => {
                let fi: &Program = if inv.chained {
                    match inv.body.first() {
                        Some(Stmt::Block(b)) => b.program.as_ref().unwrap_or(inv),
                        _ => inv,
                    }
                } else {
                    inv
                };
                is_prev_ws(src, &fi.body)
            }
            None => is_prev_ws(src, &program.body),
        };
        let strip = Strip {
            open: open_strip.is_some_and(|s| s.open),
            close: close_strip.is_some_and(|s| s.close),
            open_standalone: is_next_ws(src, &program.body),
            close_standalone: close_prog_prev_ws,
            inline_standalone: false,
        };
        if open_strip.is_some_and(|s| s.close) {
            omit_right(src, &mut program.body, -1, true);
        }
        match inverse {
            Some(inv) => {
                if let Some(is) = inverse_strip {
                    if is.open {
                        let len = program.body.len();
                        omit_left(src, &mut program.body, len, true);
                    }
                    if is.close {
                        with_first_inverse(inv, |p| omit_right(src, &mut p.body, -1, true));
                    }
                }
                if close_strip.is_some_and(|s| s.open) {
                    with_first_inverse(inv, |last| {
                        let len = last.body.len();
                        omit_left(src, &mut last.body, len, true);
                    });
                }
                if is_prev_ws(src, &program.body) && with_first_inverse(inv, |p| is_next_ws(src, &p.body)) {
                    let len = program.body.len();
                    omit_left(src, &mut program.body, len, false);
                    with_first_inverse(inv, |p| omit_right(src, &mut p.body, -1, false));
                }
            }
            None => {
                if close_strip.is_some_and(|s| s.open) {
                    let len = program.body.len();
                    omit_left(src, &mut program.body, len, true);
                }
            }
        }
        strip
    }
}

fn inline(s: Strip) -> Strip {
    Strip { open: s.open, close: s.close, inline_standalone: true, ..Strip::default() }
}
