//! Rendering, following raymond's `eval.go`, `helper.go`, `string.go` and
//! `data_frame.go`.
//!
//! Output is written straight into the caller's buffer. A helper's result
//! is the bytes it appended there; when that result is a parameter rather
//! than output, it moves to a side buffer (`stash`). Lists built while
//! resolving a path against an array context live in `arena`. Both are
//! cut back at the end of each statement, and every stack is kept in
//! [`Scratch`] between renders, so a warm render allocates nothing.

use super::ast::{Block, Expr, Helper, Param, Path, Program, Stmt};
use crate::Error;
use crate::value::{
    Data, Out, Slice, escape_into, key_eq, write_data, write_float_f, write_float_f_fmt, write_float_g, write_go_s,
    write_int,
};
use core::fmt::Write as _;

/// Nesting allowed while rendering. The parser allows 32 levels of blocks
/// and subexpressions, which take at most two levels each here; deeper
/// rendering only comes from a helper re-entering its own block, which
/// raymond follows until Go's stack overflows. Kept low so that rendering
/// fits a small thread stack.
const MAX_DEPTH: usize = 80;

/// Statements one render may evaluate: a bound on work, for templates whose
/// helpers re-render their block an exponential number of times.
const MAX_STEPS: u64 = 1 << 24;

/// A value during evaluation: what raymond holds in an `interface{}`.
#[derive(Debug, Clone, Copy)]
enum Val<'a> {
    /// Go's nil.
    Nil,
    /// Template data. A string here is "safe" in plain-text mode.
    D(&'a Data),
    /// A string literal or a map key: never safe.
    Lit(&'a str),
    /// A Go `int`: an integer literal, `@index`, an array key.
    Int(i64),
    /// A float literal.
    Float(f64),
    /// A boolean literal, `@first`, `@last`.
    Bool(bool),
    /// A helper's result: the output buffer from this offset to its end.
    Out(usize),
    /// A helper's result moved aside: `stash[start..end]`.
    Stash(u32, u32),
    /// The values a path took over an array context: `arena[start..end]`.
    List(u32, u32),
    /// raymond's synthetic `map[name]value` for a block parameter; the
    /// value is `arena[index]`.
    Bp(&'a str, u32),
}

#[derive(Debug, Clone, Copy)]
struct Frame<'a> {
    iter: bool,
    index: i64,
    key: Val<'a>,
    first: bool,
    last: bool,
}

#[derive(Debug, Clone, Copy)]
struct Bps<'a> {
    names: &'a [Box<str>],
    first: Val<'a>,
    second: Option<Val<'a>>,
}

/// Reusable working memory for rendering.
#[derive(Debug, Default)]
pub(crate) struct Scratch {
    tmp: Vec<u8>,
    stash: Vec<u8>,
    arena: Vec<Val<'static>>,
    ctx: Vec<Val<'static>>,
    frames: Vec<Frame<'static>>,
    bps: Vec<Bps<'static>>,
    blocks: Vec<&'static Block>,
}

/// Empty a vector and reuse its allocation for another lifetime. The
/// in-place `collect` keeps the buffer, since the element layout is the
/// same.
fn recycle<T, U>(mut v: Vec<T>) -> Vec<U> {
    v.clear();
    v.into_iter().filter_map(|_| None).collect()
}

struct Eval<'a, 'o> {
    src: &'a str,
    html: bool,
    out: &'o mut Vec<u8>,
    tmp: Vec<u8>,
    stash: Vec<u8>,
    arena: Vec<Val<'a>>,
    ctx: Vec<Val<'a>>,
    frames: Vec<Frame<'a>>,
    bps: Vec<Bps<'a>>,
    blocks: Vec<&'a Block>,
    depth: usize,
    steps: u64,
}

/// Why rendering stopped. A static message keeps results small, so they
/// travel in registers along the hot path.
#[derive(Debug, Clone, Copy)]
struct Fail(&'static str);

type R<T> = Result<T, Fail>;

/// Render `program` (parsed from `src`) with `data` into `out`. In
/// plain-text mode (`html` false) data strings are not escaped, as panmail
/// marks them `SafeString`; everything else is escaped as raymond does.
pub(crate) fn render(
    program: &Program,
    src: &str,
    data: &Data,
    html: bool,
    out: &mut Vec<u8>,
    scratch: &mut Scratch,
) -> Result<(), Error> {
    let mut ev = Eval {
        src,
        html,
        out,
        tmp: core::mem::take(&mut scratch.tmp),
        stash: core::mem::take(&mut scratch.stash),
        arena: recycle(core::mem::take(&mut scratch.arena)),
        ctx: recycle(core::mem::take(&mut scratch.ctx)),
        frames: recycle(core::mem::take(&mut scratch.frames)),
        bps: recycle(core::mem::take(&mut scratch.bps)),
        blocks: recycle(core::mem::take(&mut scratch.blocks)),
        depth: 0,
        steps: 0,
    };
    ev.tmp.clear();
    ev.stash.clear();
    ev.ctx.push(if matches!(data, Data::Null) { Val::Nil } else { Val::D(data) });
    ev.frames.push(Frame { iter: false, index: 0, key: Val::Nil, first: false, last: false });
    let start = ev.out.len();
    let result = ev.program(program);
    if result.is_err() {
        ev.out.truncate(start);
    }
    scratch.tmp = ev.tmp;
    scratch.stash = ev.stash;
    scratch.arena = recycle(ev.arena);
    scratch.ctx = recycle(ev.ctx);
    scratch.frames = recycle(ev.frames);
    scratch.bps = recycle(ev.bps);
    scratch.blocks = recycle(ev.blocks);
    shrink(&mut scratch.tmp);
    shrink(&mut scratch.stash);
    result.map_err(|Fail(msg)| Error::Render(msg.into()))
}

/// Do not keep more than 1 MiB of side buffer between renders.
fn shrink(v: &mut Vec<u8>) {
    if v.capacity() > 1 << 20 {
        *v = Vec::new();
    }
}

fn err<T>(msg: &'static str) -> R<T> {
    Err(Fail(msg))
}

/// Go's `strconv.Atoi`.
fn atoi(s: &str) -> Option<i64> {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..)?),
        Some(b'+') => (false, s.get(1..)?),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut n: i64 = 0;
    for c in digits.bytes() {
        n = n.checked_mul(10)?.checked_add(i64::from(c - b'0'))?;
    }
    // i64::MIN has no positive counterpart; it overflows above too.
    Some(if neg { -n } else { n })
}

/// "[foo bar]" is "foo bar".
#[inline]
fn unbracket(part: &str) -> &str {
    if part.len() >= 2 && part.starts_with('[') && part.ends_with(']') {
        part.get(1..part.len() - 1).unwrap_or(part)
    } else {
        part
    }
}

impl<'a> Eval<'a, '_> {
    fn enter(&mut self) -> R<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return err("template recursion too deep");
        }
        Ok(())
    }

    // ---- values ---------------------------------------------------------

    /// Go nil: `nil`, or a data `null`.
    #[inline]
    fn is_nil(v: Val<'a>) -> bool {
        matches!(v, Val::Nil | Val::D(Data::Null))
    }

    #[inline]
    fn norm(v: Val<'a>) -> Val<'a> {
        if Self::is_nil(v) { Val::Nil } else { v }
    }

    #[inline]
    fn list(&self, v: Val<'a>) -> Option<&[Val<'a>]> {
        match v {
            Val::List(s, e) => self.arena.get(s as usize..e as usize),
            _ => None,
        }
    }

    #[inline]
    fn len_of(&self, v: Val<'a>) -> Option<usize> {
        match v {
            Val::D(Data::Array(a)) => Some(a.len()),
            Val::List(s, e) => Some((e - s) as usize),
            _ => None,
        }
    }

    #[inline]
    fn item(&self, v: Val<'a>, i: usize) -> Val<'a> {
        match v {
            Val::D(Data::Array(a)) => a.get(i).map_or(Val::Nil, Val::D),
            Val::List(..) => self.list(v).and_then(|l| l.get(i).copied()).unwrap_or(Val::Nil),
            _ => Val::Nil,
        }
    }

    /// raymond's `IsTrue`.
    #[inline]
    fn truthy(&self, v: Val<'a>) -> bool {
        match v {
            Val::Nil => false,
            Val::D(d) => match d {
                Data::Null => false,
                Data::Bool(b) => *b,
                Data::Int(i) => *i != 0,
                Data::Num(f) => *f != 0.0,
                Data::Str(s) => !s.is_empty(),
                Data::Array(a) => !a.is_empty(),
                Data::Object(m) => !m.is_empty(),
            },
            Val::Lit(s) => !s.is_empty(),
            Val::Int(i) => i != 0,
            Val::Float(f) => f != 0.0,
            Val::Bool(b) => b,
            Val::Out(start) => self.out.len() > start,
            Val::Stash(s, e) | Val::List(s, e) => e > s,
            Val::Bp(..) => true,
        }
    }

    /// raymond's `Str`, appended to `dst`.
    fn write_str(&self, v: Val<'a>, dst: &mut Vec<u8>) {
        match v {
            Val::Nil => {}
            Val::D(d) => write_data(d, dst),
            Val::Lit(s) => dst.extend_from_slice(s.as_bytes()),
            Val::Int(i) => {
                let _ = write_int(i, &mut Out(dst));
            }
            Val::Float(f) => write_float_f(f, dst),
            Val::Bool(b) => dst.extend_from_slice(if b { b"true" } else { b"false" }),
            Val::Out(start) => dst.extend_from_slice(self.out.get(start..).unwrap_or_default()),
            Val::Stash(s, e) => dst.extend_from_slice(self.stash.get(s as usize..e as usize).unwrap_or_default()),
            Val::List(..) => {
                for &x in self.list(v).unwrap_or_default() {
                    self.write_str(x, dst);
                }
            }
            Val::Bp(..) => self.write_go_s(v, dst),
        }
    }

    /// Go's `%s` of a value inside a map or slice.
    fn write_go_s(&self, v: Val<'a>, dst: &mut Vec<u8>) {
        match v {
            Val::Nil => dst.extend_from_slice(b"<nil>"),
            Val::D(d) => write_go_s(d, dst),
            Val::Int(i) => {
                let _ = write!(Out(dst), "%!s(int={i})");
            }
            Val::Float(f) => {
                dst.extend_from_slice(b"%!s(float64=");
                write_float_g(f, dst);
                dst.push(b')');
            }
            Val::Bool(b) => dst.extend_from_slice(if b { b"%!s(bool=true)" } else { b"%!s(bool=false)" }),
            Val::Lit(_) | Val::Out(_) | Val::Stash(..) => self.write_str(v, dst),
            Val::List(..) => {
                dst.push(b'[');
                for (i, &x) in self.list(v).unwrap_or_default().iter().enumerate() {
                    if i > 0 {
                        dst.push(b' ');
                    }
                    self.write_go_s(x, dst);
                }
                dst.push(b']');
            }
            Val::Bp(name, at) => {
                dst.extend_from_slice(b"map[");
                dst.extend_from_slice(name.as_bytes());
                dst.push(b':');
                self.write_go_s(self.arena.get(at as usize).copied().unwrap_or(Val::Nil), dst);
                dst.push(b']');
            }
        }
    }

    /// Append `Str(v)` to the output, escaped unless `raw`.
    fn emit(&mut self, v: Val<'a>, raw: bool) {
        let safe = raw || (!self.html && matches!(v, Val::D(Data::Str(_))));
        match v {
            Val::Out(start) => {
                if !safe {
                    let mut tmp = core::mem::take(&mut self.tmp);
                    tmp.clear();
                    tmp.extend_from_slice(self.out.get(start..).unwrap_or_default());
                    self.out.truncate(start);
                    escape_into(&tmp, self.out);
                    self.tmp = tmp;
                }
            }
            Val::D(Data::Str(s)) if !safe => escape_into(s.as_bytes(), self.out),
            Val::Lit(s) if !safe => escape_into(s.as_bytes(), self.out),
            Val::Stash(s, e) if !safe => {
                escape_into(self.stash.get(s as usize..e as usize).unwrap_or_default(), self.out)
            }
            Val::D(Data::Array(_) | Data::Object(_)) | Val::List(..) | Val::Bp(..) if !safe => {
                let mut tmp = core::mem::take(&mut self.tmp);
                tmp.clear();
                self.write_str(v, &mut tmp);
                escape_into(&tmp, self.out);
                self.tmp = tmp;
            }
            _ => {
                let mut out = core::mem::take(self.out);
                self.write_str(v, &mut out);
                *self.out = out;
            }
        }
    }

    /// Move a helper's output out of the way, when it is a parameter.
    fn park(&mut self, v: Val<'a>) -> Val<'a> {
        match v {
            Val::Out(start) => {
                let s = self.stash.len();
                self.stash.extend_from_slice(self.out.get(start..).unwrap_or_default());
                self.out.truncate(start);
                Val::Stash(s as u32, self.stash.len() as u32)
            }
            v => v,
        }
    }

    // ---- statements -----------------------------------------------------

    /// `VisitProgram`.
    fn program(&mut self, program: &'a Program) -> R<()> {
        self.enter()?;
        for stmt in &program.body {
            self.steps += 1;
            if self.steps > MAX_STEPS {
                return err("template does too much work");
            }
            let marks = (self.stash.len(), self.arena.len());
            match stmt {
                Stmt::Content(c) => {
                    let text = self.src.get(c.start..c.end).unwrap_or_default();
                    self.out.extend_from_slice(text.as_bytes());
                }
                Stmt::Comment(_) => {}
                Stmt::Mustache(m) => {
                    let v = self.expr(&m.expr)?;
                    self.emit(v, m.unescaped);
                }
                Stmt::Block(b) => self.block(b)?,
                Stmt::Partial(p) => {
                    if let Param::Sub(e) = &p.name {
                        let v = self.expr(e)?;
                        self.park(v);
                    }
                    return err("partials are not supported");
                }
            }
            self.stash.truncate(marks.0);
            self.arena.truncate(marks.1);
        }
        self.depth -= 1;
        Ok(())
    }

    /// `VisitBlock`.
    fn block(&mut self, block: &'a Block) -> R<()> {
        self.blocks.push(block);
        let v = self.expr(&block.expr)?;
        if self.is_helper(&block.expr) {
            // The helper rendered whatever it rendered in place.
        } else if self.truthy(v) {
            if let Some(program) = &block.program {
                if let Some(n) = self.len_of(v) {
                    for i in 0..n {
                        let item = self.item(v, i);
                        let frame = self.iter_frame(n, i, Val::Nil);
                        self.eval_program(program, Some(item), Some(frame), Some(Val::Int(i as i64)))?;
                    }
                } else {
                    self.eval_program(program, Some(v), None, None)?;
                }
            }
        } else if let Some(inverse) = &block.inverse {
            self.program(inverse)?;
        }
        self.blocks.pop();
        Ok(())
    }

    fn iter_frame(&self, len: usize, i: usize, key: Val<'a>) -> Frame<'a> {
        Frame { iter: true, index: i as i64, key, first: i == 0, last: i + 1 == len }
    }

    /// `evalProgram`.
    fn eval_program(
        &mut self,
        program: &'a Program,
        ctx: Option<Val<'a>>,
        data: Option<Frame<'a>>,
        key: Option<Val<'a>>,
    ) -> R<()> {
        let ctx = ctx.map(Self::norm).unwrap_or(Val::Nil);
        let has_bps = !program.block_params.is_empty();
        if has_bps {
            let second = if program.block_params.len() > 1 { key } else { None };
            self.bps.push(Bps { names: &program.block_params, first: ctx, second });
        }
        let pushed = !matches!(ctx, Val::Nil);
        if pushed {
            self.ctx.push(ctx);
        }
        if let Some(frame) = data {
            self.frames.push(frame);
        }
        let result = self.program(program);
        if data.is_some() {
            self.frames.pop();
        }
        if pushed {
            self.ctx.pop();
        }
        if has_bps {
            self.bps.pop();
        }
        result
    }

    // ---- expressions ----------------------------------------------------

    fn is_helper(&self, expr: &Expr) -> bool {
        expr.helper.is_some()
    }

    /// `VisitExpression`.
    fn expr(&mut self, expr: &'a Expr) -> R<Val<'a>> {
        self.enter()?;
        let v = self.expr_inner(expr);
        self.depth -= 1;
        v
    }

    fn expr_inner(&mut self, expr: &'a Expr) -> R<Val<'a>> {
        if let Some(helper) = expr.helper {
            return self.helper(helper, expr);
        }
        match &expr.path {
            Param::Path(p) => self.path_expr(p),
            lit => self.literal_field(lit),
        }
    }

    /// `{{"foo"}}`, `{{1}}`: the literal names a field of the current
    /// context.
    #[cold]
    fn literal_field(&self, lit: &Param) -> R<Val<'a>> {
        let mut buf = [0u8; 512];
        let Some(name) = literal(lit, &mut buf) else {
            return Ok(Val::Nil);
        };
        Ok(self.field(self.ancestor(0), name)?.map_or(Val::Nil, Self::norm))
    }

    /// A parameter or hash value.
    fn param(&mut self, p: &'a Param) -> R<Val<'a>> {
        Ok(match p {
            Param::Path(path) => self.path_expr(path)?,
            Param::Str(s) => Val::Lit(s),
            Param::Num { value, is_int: true } => Val::Int(*value as i64),
            Param::Num { value, .. } => Val::Float(*value),
            Param::Bool(b) => Val::Bool(*b),
            Param::Sub(e) => {
                let v = self.expr(e)?;
                self.park(v)
            }
        })
    }

    #[inline]
    fn ancestor(&self, depth: usize) -> Val<'a> {
        self.ctx.len().checked_sub(1 + depth).and_then(|i| self.ctx.get(i).copied()).unwrap_or(Val::Nil)
    }

    /// `evalField`: `None` when the field does not exist.
    #[inline]
    fn field(&self, ctx: Val<'a>, name: &str) -> R<Option<Val<'a>>> {
        Ok(match ctx {
            Val::D(d @ Data::Object(_)) => d.get(name).map(Val::D),
            Val::Bp(n, at) => {
                if n == name {
                    Some(self.arena.get(at as usize).copied().unwrap_or(Val::Nil))
                } else {
                    None
                }
            }
            Val::D(Data::Array(_)) | Val::List(..) => match atoi(name) {
                Some(i) if i < 0 => return err("index out of range"),
                Some(i) => {
                    let n = self.len_of(ctx).unwrap_or(0);
                    if (i as u64) < n as u64 { Some(self.item(ctx, i as usize)) } else { None }
                }
                None => None,
            },
            _ => None,
        })
    }

    /// `evalPath`: the value (`None` if a part is missing) and whether the
    /// first part resolved.
    #[inline]
    fn eval_path(&self, mut ctx: Val<'a>, parts: &[Box<str>]) -> R<(Option<Val<'a>>, bool)> {
        let mut resolved = false;
        for part in parts {
            match self.field(ctx, unbracket(part))? {
                Some(v) => ctx = v,
                None => return Ok((None, resolved)),
            }
            resolved = true;
        }
        Ok((Some(ctx), resolved))
    }

    /// `evalCtxPath`.
    #[inline]
    fn ctx_path(&mut self, ctx: Val<'a>, parts: &[Box<str>]) -> R<(Val<'a>, bool)> {
        if let Some(n) = self.len_of(ctx) {
            let start = self.arena.len();
            for i in 0..n {
                let item = self.item(ctx, i);
                let (v, _) = self.eval_path(item, parts)?;
                if let Some(v) = v {
                    self.arena.push(Self::norm(v));
                }
            }
            return Ok((Val::List(start as u32, self.arena.len() as u32), false));
        }
        let (v, resolved) = self.eval_path(ctx, parts)?;
        Ok((v.map_or(Val::Nil, Self::norm), resolved))
    }

    /// `evalPathExpression`.
    fn path_expr(&mut self, node: &'a Path) -> R<Val<'a>> {
        if let Some(v) = self.fast_path(node) {
            return Ok(v);
        }
        if let Some((name, value)) = self.block_param(node) {
            let at = self.arena.len() as u32;
            self.arena.push(value);
            self.ctx.push(Val::Bp(name, at));
            let v = self.ctx_path_expr(node);
            self.ctx.pop();
            return v;
        }
        let mut result = Val::Nil;
        let mut tried = false;
        if node.is_data_root() {
            result = self.ctx_path_expr(node)?;
            tried = true;
        }
        if matches!(result, Val::Nil) && node.data {
            result = self.data_path(node)?;
        }
        if matches!(result, Val::Nil) && !tried {
            result = self.ctx_path_expr(node)?;
        }
        Ok(result)
    }

    /// The common case, a plain path whose first part the current object
    /// context has, without the general machinery. `None` sends the path
    /// the long way; the answer is the same either way.
    #[inline]
    fn fast_path(&self, node: &Path) -> Option<Val<'a>> {
        let mut parts = node.parts.iter();
        let ctx = if node.is_data_root() {
            parts.next();
            self.ctx.first().copied()?
        } else if node.data {
            return None;
        } else {
            self.ancestor(node.depth)
        };
        let Val::D(root @ Data::Object(_)) = ctx else {
            return None;
        };
        let Some(first) = parts.next() else {
            return if node.is_data_root() || node.parts.is_empty() { Some(Val::D(root)) } else { None };
        };
        if !self.bps.is_empty() && self.bps.iter().any(|b| b.names.iter().any(|n| key_eq(n, first))) {
            return None;
        }
        let mut d = root.get(unbracket(first))?;
        for part in parts {
            d = match d {
                Data::Object(_) => match d.get(unbracket(part)) {
                    Some(v) => v,
                    None => return Some(Val::Nil),
                },
                Data::Array(_) => return None,
                _ => return Some(Val::Nil),
            };
        }
        Some(Self::norm(Val::D(d)))
    }

    /// `findBlockParam`: a block parameter's value, unless it is nil.
    fn block_param(&self, node: &Path) -> Option<(&'a str, Val<'a>)> {
        let name = node.parts.first()?;
        for bps in self.bps.iter().rev() {
            if let (Some(n), Some(v)) = (bps.names.get(1), bps.second) {
                if **n == **name {
                    return if Self::is_nil(v) { None } else { Some((n, v)) };
                }
            }
            if let Some(n) = bps.names.first() {
                if **n == **name {
                    return if Self::is_nil(bps.first) { None } else { Some((n, bps.first)) };
                }
            }
        }
        None
    }

    /// `evalDataPathExpression`.
    fn data_path(&mut self, node: &'a Path) -> R<Val<'a>> {
        let Some(at) = self.frames.len().checked_sub(1 + node.depth) else {
            return Ok(Val::Nil);
        };
        let Some(frame) = self.frames.get(at).copied() else {
            return Ok(Val::Nil);
        };
        let Some((first, rest)) = node.parts.split_first() else {
            return Ok(Val::Nil);
        };
        if !frame.iter {
            return Ok(Val::Nil);
        }
        let v = match unbracket(first) {
            "index" => Val::Int(frame.index),
            "key" => frame.key,
            "first" => Val::Bool(frame.first),
            "last" => Val::Bool(frame.last),
            _ => return Ok(Val::Nil),
        };
        let (v, _) = self.eval_path(v, rest)?;
        Ok(v.map_or(Val::Nil, Self::norm))
    }

    /// `evalCtxPathExpression`.
    fn ctx_path_expr(&mut self, node: &'a Path) -> R<Val<'a>> {
        if node.is_data_root() {
            let root = self.ctx.first().copied().unwrap_or(Val::Nil);
            return Ok(self.ctx_path(root, node.parts.get(1..).unwrap_or_default())?.0);
        }
        // evalDepthPath
        let mut depth = node.depth;
        let mut ctx = self.ancestor(depth);
        while !matches!(ctx, Val::Nil) && depth <= self.ctx.len() {
            let (result, resolved) = self.ctx_path(ctx, &node.parts)?;
            if resolved || !matches!(result, Val::Nil) {
                return Ok(result);
            }
            depth += 1;
            ctx = self.ancestor(depth);
        }
        Ok(Val::Nil)
    }

    // ---- helpers --------------------------------------------------------

    fn helper(&mut self, helper: Helper, expr: &'a Expr) -> R<Val<'a>> {
        // helperOptions: every parameter and hash value is evaluated first.
        let mut params = [Val::Nil; 2];
        let mut count = 0usize;
        for p in &expr.params {
            let v = self.param(p)?;
            if let Some(slot) = params.get_mut(count) {
                *slot = v;
            }
            count += 1;
        }
        let mut include_zero = false;
        for (key, p) in expr.hash.iter().flatten() {
            let v = self.param(p)?;
            if &**key == "includeZero" && !Self::is_nil(v) {
                include_zero = matches!(v, Val::Bool(true) | Val::D(Data::Bool(true)));
            }
        }
        let want = helper.arity();
        if count != want {
            return err(helper.arity_error());
        }
        let [a, b] = params;
        let start = self.out.len();
        match helper {
            Helper::If | Helper::Unless => {
                let yes = (include_zero && matches!(a, Val::Int(0))) || self.truthy(a);
                if yes == (helper == Helper::If) { self.fn_block(None, None, None)? } else { self.inverse()? }
            }
            Helper::With => {
                if self.truthy(a) {
                    self.fn_block(Some(a), None, None)?;
                } else {
                    self.inverse()?;
                }
            }
            Helper::Each => {
                if !self.truthy(a) {
                    self.inverse()?;
                } else if let Some(n) = self.len_of(a) {
                    for i in 0..n {
                        let item = self.item(a, i);
                        let frame = self.iter_frame(n, i, Val::Nil);
                        self.fn_block(Some(item), Some(frame), Some(Val::Int(i as i64)))?;
                    }
                } else if let Val::D(Data::Object(m)) = a {
                    // Go ranges over a map in random order; this is the
                    // order the data was written in.
                    let n = m.len();
                    for (i, (k, v)) in m.iter().enumerate() {
                        let frame = self.iter_frame(n, i, Val::Lit(k));
                        self.fn_block(Some(Val::D(v)), Some(frame), Some(Val::Lit(k)))?;
                    }
                }
            }
            Helper::Log => {}
            Helper::Lookup => {
                let mut tmp = core::mem::take(&mut self.tmp);
                tmp.clear();
                self.write_str(b, &mut tmp);
                let found = match core::str::from_utf8(&tmp) {
                    Ok(field) if !Self::is_nil(a) && !field.is_empty() => self.field(a, field),
                    _ => Ok(None),
                };
                self.tmp = tmp;
                if let Some(v) = found? {
                    let mut out = core::mem::take(self.out);
                    self.write_str(Self::norm(v), &mut out);
                    *self.out = out;
                }
            }
            Helper::Equal => {
                let mut tmp = core::mem::take(&mut self.tmp);
                tmp.clear();
                self.write_str(a, &mut tmp);
                let split = tmp.len();
                self.write_str(b, &mut tmp);
                let same = tmp.get(..split) == tmp.get(split..);
                self.tmp = tmp;
                if same {
                    self.fn_block(None, None, None)?;
                }
            }
        }
        Ok(Val::Out(start))
    }

    /// `options.evalBlock`: render the current block's program.
    fn fn_block(&mut self, ctx: Option<Val<'a>>, data: Option<Frame<'a>>, key: Option<Val<'a>>) -> R<()> {
        match self.blocks.last().copied() {
            Some(Block { program: Some(program), .. }) => self.eval_program(program, ctx, data, key),
            _ => Ok(()),
        }
    }

    /// `options.Inverse`.
    fn inverse(&mut self) -> R<()> {
        match self.blocks.last().copied() {
            Some(Block { inverse: Some(inverse), .. }) => self.program(inverse),
            _ => Ok(()),
        }
    }
}

/// raymond's `LiteralStr` for an expression's head, formatted into `buf`.
fn literal<'b>(p: &'b Param, buf: &'b mut [u8; 512]) -> Option<&'b str> {
    match p {
        Param::Str(s) => Some(s),
        Param::Bool(true) => Some("true"),
        Param::Bool(false) => Some("false"),
        Param::Num { value, is_int } => {
            let mut w = Slice { buf: &mut buf[..], len: 0 };
            if *is_int {
                write!(w, "{value:.0}").ok()?;
            } else {
                write_float_f_fmt(*value, &mut w).ok()?;
            }
            let n = w.len;
            core::str::from_utf8(buf.get(..n)?).ok()
        }
        Param::Path(_) | Param::Sub(_) => None,
    }
}
