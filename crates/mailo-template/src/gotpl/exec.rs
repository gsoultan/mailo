//! Go's text/template executor (text/template/exec.go and funcs.go) over
//! template data: the same lookups, truth, iteration order, function
//! calls, printing and error messages.

use super::fmt::{self as gofmt, A};
use super::parse::{Arg, Branch, Cmd, List, Node, Number, Pipe};
use super::value::{Heap, K, V, iface, is_true, str_of};
use super::{Fun, Template};
use crate::Data;
use crate::date::{self, TimeArg};

/// Go's limit is 100,000 nested template calls; a native stack holds far
/// fewer, so the limit here is lower and the message the same.
const MAX_DEPTH: usize = 200;
/// Lists being walked at once, across template calls.
const MAX_NEST: usize = 500;
/// Work limit: actions, commands and iterations in one render.
const MAX_STEPS: u64 = 1 << 24;

pub(crate) enum Flow {
    Err(String),
    Break,
    Continue,
}

type R<T> = Result<T, Flow>;

/// Where an error points: the node being evaluated.
#[derive(Clone, Copy)]
enum At<'a> {
    None,
    Node(&'a Node),
    Pipe(&'a Pipe),
    Cmd(&'a Cmd),
    Arg(&'a Arg),
}

impl At<'_> {
    fn pos(&self) -> usize {
        match self {
            At::None => 0,
            At::Node(n) => node_pos(n),
            At::Pipe(p) => p.pos,
            At::Cmd(c) => c.pos,
            At::Arg(a) => a.pos(),
        }
    }

    fn text(&self) -> String {
        match self {
            At::None => String::new(),
            At::Node(n) => n.to_string(),
            At::Pipe(p) => p.to_string(),
            At::Cmd(c) => c.to_string(),
            At::Arg(a) => a.to_string(),
        }
    }
}

fn node_pos(n: &Node) -> usize {
    match n {
        Node::Text { pos, .. }
        | Node::Action { pos, .. }
        | Node::Template { pos, .. }
        | Node::Break { pos }
        | Node::Continue { pos }
        | Node::End { pos }
        | Node::Else { pos } => *pos,
        Node::If(b) | Node::Range(b) | Node::With(b) => b.pos,
        Node::Comment => 0,
    }
}

/// Reusable memory for executing.
#[derive(Default, Debug)]
pub(crate) struct Scratch {
    arena: Heap,
    tmp: Vec<u8>,
    tmp2: Vec<u8>,
    vars: Vec<(usize, usize, V<'static>)>,
    stack: Vec<V<'static>>,
}

fn recycle<T, U>(mut v: Vec<T>) -> Vec<U> {
    v.clear();
    v.into_iter().filter_map(|_| None).collect()
}

pub(crate) struct State<'a, 'o> {
    t: &'a Template,
    /// The source the template was parsed from, for error positions.
    src: &'a str,
    out: &'o mut Vec<u8>,
    arena: Heap,
    tmp: Vec<u8>,
    tmp2: Vec<u8>,
    /// Variables: (name, value).
    vars: Vec<(&'a str, V<'a>)>,
    /// Where the current template's variables start in `vars`.
    base: usize,
    /// Function arguments being gathered.
    stack: Vec<V<'a>>,
    at: At<'a>,
    depth: usize,
    /// Lists being walked at once.
    nest: usize,
    steps: u64,
    /// Arena below this holds strings a variable may still refer to.
    floor: usize,
    /// And times.
    tfloor: usize,
    /// The callee's text for `call`'s message.
    call_name: Option<String>,
}

/// `Execute`: render `t` with `data` into `out`.
pub(crate) fn execute(t: &Template, data: &Data, out: &mut Vec<u8>, scratch: &mut Scratch) -> Result<(), String> {
    if let Some(e) = &t.esc_err {
        return Err(e.clone());
    }
    let mut arena = core::mem::take(&mut scratch.arena);
    arena.bytes.clear();
    arena.times.clear();
    let mut s = State {
        t,
        src: &t.src,
        out,
        arena,
        tmp: core::mem::take(&mut scratch.tmp),
        tmp2: core::mem::take(&mut scratch.tmp2),
        vars: Vec::new(),
        base: 0,
        stack: recycle(core::mem::take(&mut scratch.stack)),
        at: At::None,
        depth: 0,
        nest: 0,
        steps: 0,
        floor: 0,
        tfloor: 0,
        call_name: None,
    };
    let mut vars: Vec<(&str, V<'_>)> = recycle(core::mem::take(&mut scratch.vars));
    vars.push(("$", V::D(data)));
    s.vars = vars;
    let r = match t.trees.first() {
        Some((_, root)) => s.walk_list(&V::D(data), root),
        None => Err(Flow::Err(format!("template: tpl: {} is an incomplete or empty template", gofmt::quote("tpl")))),
    };
    scratch.vars = recycle(core::mem::take(&mut s.vars));
    scratch.arena = core::mem::take(&mut s.arena);
    scratch.tmp = core::mem::take(&mut s.tmp);
    scratch.tmp2 = core::mem::take(&mut s.tmp2);
    scratch.stack = recycle(core::mem::take(&mut s.stack));
    match r {
        Ok(()) => Ok(()),
        Err(Flow::Err(e)) => Err(e),
        Err(Flow::Break | Flow::Continue) => Ok(()),
    }
}

/// The parameter types the functions take.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pt {
    /// `reflect.Value`.
    Value,
    /// `interface {}`.
    Any,
    Str,
}

impl Pt {
    fn name(self) -> &'static str {
        match self {
            Pt::Value => "reflect.Value",
            Pt::Any => "interface {}",
            Pt::Str => "string",
        }
    }
}

/// A function's parameters: the fixed ones, then the variadic type.
fn sig(f: Fun) -> (&'static [Pt], Option<Pt>) {
    use Pt::*;
    match f {
        Fun::And | Fun::Or | Fun::Index | Fun::Slice | Fun::Eq | Fun::Call => (&[Value], Some(Value)),
        Fun::Not | Fun::Len => (&[Value], None),
        Fun::Ne | Fun::Lt | Fun::Le | Fun::Gt | Fun::Ge => (&[Value, Value], None),
        Fun::Html | Fun::Js | Fun::UrlQuery | Fun::Print | Fun::Println => (&[], Some(Any)),
        Fun::Printf => (&[Str], Some(Any)),
        Fun::FormatDate => (&[Any, Str], Some(Str)),
        Fun::InZone => (&[Any, Str], None),
        Fun::Esc(_) => (&[], Some(Any)),
    }
}

/// A method of `zonedTime`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    Format,
    String,
    Year,
    Month,
    Day,
    Hour,
    Minute,
    Second,
    Nanosecond,
    YearDay,
    Weekday,
    Unix,
    UnixMilli,
    IsZero,
}

fn method(name: &str) -> Option<Method> {
    Some(match name {
        "Format" => Method::Format,
        "String" => Method::String,
        "Year" => Method::Year,
        "Month" => Method::Month,
        "Day" => Method::Day,
        "Hour" => Method::Hour,
        "Minute" => Method::Minute,
        "Second" => Method::Second,
        "Nanosecond" => Method::Nanosecond,
        "YearDay" => Method::YearDay,
        "Weekday" => Method::Weekday,
        "Unix" => Method::Unix,
        "UnixMilli" => Method::UnixMilli,
        "IsZero" => Method::IsZero,
        _ => return None,
    })
}

enum Callee {
    Fun(Fun),
    Method(Method, u32),
}

impl<'a> State<'a, '_> {
    fn errorf<T>(&self, msg: impl core::fmt::Display) -> R<T> {
        Err(Flow::Err(self.error_text(msg)))
    }

    fn error_text(&self, msg: impl core::fmt::Display) -> String {
        if let At::None = self.at {
            return format!("template: tpl: {msg}");
        }
        let pos = self.at.pos().min(self.src.len());
        let text = self.src.get(..pos).unwrap_or("");
        let col = match text.rfind('\n') {
            None => pos,
            Some(i) => pos - (i + 1),
        };
        let line = 1 + super::lex::count_nl(text);
        format!("template: tpl:{line}:{col}: executing \"tpl\" at <{}>: {msg}", self.at.text())
    }

    fn step(&mut self) -> R<()> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err(Flow::Err("template: tpl: render exceeded its work limit".into()));
        }
        Ok(())
    }

    fn walk_list(&mut self, dot: &V<'a>, list: &'a List) -> R<()> {
        // Template calls times nesting inside each template: bounded as one
        // count so the native stack cannot run out.
        if self.nest >= MAX_NEST {
            return self.errorf("exceeded maximum template depth (100000)");
        }
        self.nest += 1;
        let mut r = Ok(());
        for n in &list.nodes {
            r = self.walk(dot, n);
            if r.is_err() {
                break;
            }
        }
        self.nest -= 1;
        r
    }

    fn walk(&mut self, dot: &V<'a>, node: &'a Node) -> R<()> {
        self.at = At::Node(node);
        self.step()?;
        match node {
            Node::Action { pipe, .. } => {
                let (mark, tmark) = (self.arena.len(), self.arena.times.len());
                let val = self.eval_pipeline(dot, pipe)?;
                if pipe.decl.is_empty() {
                    self.at = At::Node(node);
                    self.print_value(node, &val)?;
                    if self.floor <= mark {
                        self.arena.truncate(mark);
                    }
                    if self.tfloor <= tmark {
                        self.arena.times.truncate(tmark);
                    }
                } else {
                    self.set_floor();
                }
                Ok(())
            }
            Node::Break { .. } => Err(Flow::Break),
            Node::Continue { .. } => Err(Flow::Continue),
            Node::Comment | Node::End { .. } | Node::Else { .. } => Ok(()),
            Node::If(b) => self.walk_if_or_with(false, dot, b),
            Node::With(b) => self.walk_if_or_with(true, dot, b),
            Node::Range(b) => self.walk_range(dot, node, b),
            Node::Template { name, pipe, .. } => self.walk_template(dot, node, name, pipe.as_ref()),
            Node::Text { text, .. } => {
                self.out.extend_from_slice(text.as_bytes());
                Ok(())
            }
        }
    }

    fn walk_if_or_with(&mut self, with: bool, dot: &V<'a>, b: &'a Branch) -> R<()> {
        let mark = self.vars.len();
        let r = self.if_or_with(with, dot, b);
        self.vars.truncate(mark);
        r
    }

    fn if_or_with(&mut self, with: bool, dot: &V<'a>, b: &'a Branch) -> R<()> {
        let val = self.eval_pipeline(dot, &b.pipe)?;
        let truth = is_true(&val.clone().indirect_interface()).unwrap_or(true);
        if truth {
            if with { self.walk_list(&val, &b.list) } else { self.walk_list(dot, &b.list) }
        } else if let Some(e) = &b.else_list {
            self.walk_list(dot, e)
        } else {
            Ok(())
        }
    }

    fn walk_range(&mut self, dot: &V<'a>, node: &'a Node, r: &'a Branch) -> R<()> {
        self.at = At::Node(node);
        let mark = self.vars.len();
        let res = self.range(dot, node, r);
        self.vars.truncate(mark);
        match res {
            Err(Flow::Break) => Ok(()),
            other => other,
        }
    }

    fn one_iteration(&mut self, r: &'a Branch, index: V<'a>, elem: V<'a>, mark: usize) -> R<()> {
        let decl = &r.pipe.decl;
        if !decl.is_empty() {
            if r.pipe.is_assign {
                let first = decl.first().and_then(|d| d.ident.first()).map(String::as_str).unwrap_or("");
                if decl.len() > 1 {
                    self.set_var(first, index.clone())?;
                } else {
                    self.set_var(first, elem.clone())?;
                }
            } else {
                self.set_top_var(1, elem.clone());
            }
        }
        if decl.len() > 1 {
            if r.pipe.is_assign {
                let second = decl.get(1).and_then(|d| d.ident.first()).map(String::as_str).unwrap_or("");
                self.set_var(second, elem.clone())?;
            } else {
                self.set_top_var(2, index);
            }
        }
        self.step()?;
        let res = self.walk_list(&elem, &r.list);
        self.vars.truncate(mark);
        match res {
            Err(Flow::Continue) => Ok(()),
            other => other,
        }
    }

    fn range(&mut self, dot: &V<'a>, node: &'a Node, r: &'a Branch) -> R<()> {
        let (val, _) = self.eval_pipeline(dot, &r.pipe)?.indirect();
        let mark = self.vars.len();
        let ran = match &val {
            V::Int(n) => {
                if r.pipe.decl.len() > 1 {
                    let s = self.sprint_v(&val);
                    return self.errorf(format_args!("can't use {s} to iterate over more than one variable"));
                }
                for i in 0..(*n).max(0) {
                    self.one_iteration(r, V::Invalid, V::Int(i), mark)?;
                }
                *n > 0
            }
            v if items(v).is_some() => {
                let a = items(v).unwrap_or_default();
                for (i, x) in a.iter().enumerate() {
                    self.one_iteration(r, V::Int(i as i64), iface(x), mark)?;
                }
                !a.is_empty()
            }
            V::D(Data::Object(m)) => {
                // Sorted by key, as fmtsort orders string keys.
                let mut last: Option<&'a str> = None;
                for _ in 0..m.len() {
                    let next =
                        m.iter().filter(|(k, _)| last.is_none_or(|l| k.as_str() > l)).min_by(|a, b| a.0.cmp(&b.0));
                    let Some((k, v)) = next else { break };
                    last = Some(k.as_str());
                    self.one_iteration(r, V::Str(k), iface(v), mark)?;
                }
                !m.is_empty()
            }
            V::Invalid => false,
            _ => {
                let _ = node;
                let s = self.sprint_v(&val);
                return self.errorf(format_args!("range can't iterate over {s}"));
            }
        };
        if !ran {
            if let Some(e) = &r.else_list {
                return self.walk_list(dot, e);
            }
        }
        Ok(())
    }

    fn walk_template(&mut self, dot: &V<'a>, node: &'a Node, name: &'a str, pipe: Option<&'a Pipe>) -> R<()> {
        self.at = At::Node(node);
        let Some((_, root)) = self.t.trees.iter().find(|(n, _)| n == name) else {
            return self.errorf(format_args!("template {} not defined", gofmt::quote(name)));
        };
        if self.depth >= MAX_DEPTH {
            return self.errorf("exceeded maximum template depth (100000)");
        }
        let new_dot = match pipe {
            Some(p) => self.eval_pipeline(dot, p)?,
            None => V::Invalid,
        };
        let (saved, vmark) = (self.base, self.vars.len());
        self.vars.push(("$", new_dot.clone()));
        self.base = vmark;
        self.depth += 1;
        let r = self.walk_list(&new_dot, root);
        self.depth -= 1;
        self.vars.truncate(vmark);
        self.base = saved;
        r
    }

    fn set_floor(&mut self) {
        self.floor = self.arena.len();
        self.tfloor = self.arena.times.len();
    }

    fn set_var(&mut self, name: &str, value: V<'a>) -> R<()> {
        self.set_floor();
        for (n, v) in self.vars.get_mut(self.base..).unwrap_or_default().iter_mut().rev() {
            if *n == name {
                *v = value;
                return Ok(());
            }
        }
        self.errorf(format_args!("undefined variable: {name}"))
    }

    fn set_top_var(&mut self, n: usize, value: V<'a>) {
        self.set_floor();
        let len = self.vars.len();
        if let Some((_, v)) = len.checked_sub(n).and_then(|i| self.vars.get_mut(i)) {
            *v = value;
        }
    }

    fn var_value(&self, name: &str) -> R<V<'a>> {
        for (n, v) in self.vars.get(self.base..).unwrap_or_default().iter().rev() {
            if *n == name {
                return Ok(v.clone());
            }
        }
        self.errorf(format_args!("undefined variable: {name}"))
    }

    fn eval_pipeline(&mut self, dot: &V<'a>, pipe: &'a Pipe) -> R<V<'a>> {
        self.at = At::Pipe(pipe);
        let mut value = V::Missing;
        for cmd in &pipe.cmds {
            self.step()?;
            value = self.eval_command(dot, cmd, value)?;
            if let V::Iface(_) = value {
                value = value.indirect_interface();
            }
        }
        for v in &pipe.decl {
            let name = v.ident.first().map(String::as_str).unwrap_or("");
            if pipe.is_assign {
                self.set_var(name, value.clone())?;
            } else {
                self.set_floor();
                self.vars.push((name, value.clone()));
            }
        }
        Ok(value)
    }

    fn not_a_function(&self, args: &[Arg], fin: &V<'a>) -> R<()> {
        if args.len() > 1 || !matches!(fin, V::Missing) {
            let first = args.first().map(ToString::to_string).unwrap_or_default();
            return self.errorf(format_args!("can't give argument to non-function {first}"));
        }
        Ok(())
    }

    fn eval_command(&mut self, dot: &V<'a>, cmd: &'a Cmd, fin: V<'a>) -> R<V<'a>> {
        let Some(first) = cmd.args.first() else {
            return self.errorf("empty command");
        };
        match first {
            Arg::Field { ident, .. } => {
                self.at = At::Arg(first);
                return self.eval_field_chain(dot, dot.clone(), first, ident, Some(&cmd.args), fin);
            }
            Arg::Chain { .. } => return self.eval_chain(dot, first, Some(&cmd.args), fin),
            Arg::Ident { name, .. } => return self.eval_function(dot, first, name, At::Cmd(cmd), Some(&cmd.args), fin),
            Arg::Pipe(p) => {
                self.not_a_function(&cmd.args, &fin)?;
                return self.eval_pipeline(dot, p);
            }
            Arg::Var(_) => return self.eval_variable(dot, first, Some(&cmd.args), fin),
            _ => {}
        }
        self.at = At::Arg(first);
        self.not_a_function(&cmd.args, &fin)?;
        match first {
            Arg::Bool { val, .. } => Ok(V::Bool(*val)),
            Arg::Dot { .. } => Ok(dot.clone()),
            Arg::Nil { .. } => self.errorf("nil is not a command"),
            Arg::Number { num, .. } => self.ideal_constant(first, num),
            Arg::String { text, .. } => Ok(V::Str(text)),
            _ => self.errorf(format_args!("can't evaluate command {}", gofmt::quote(&first.to_string()))),
        }
    }

    fn ideal_constant(&mut self, node: &'a Arg, n: &Number) -> R<V<'a>> {
        self.at = At::Arg(node);
        let t = &n.text;
        let is_hex = t.len() > 2
            && t.starts_with('0')
            && matches!(t.as_bytes().get(1), Some(b'x' | b'X'))
            && !t.contains(['p', 'P']);
        let is_rune = t.starts_with('\'');
        if n.is_complex {
            return Ok(V::Complex(n.complex.0, n.complex.1));
        }
        if n.is_float && !is_hex && !is_rune && t.contains(['.', 'e', 'E', 'p', 'P']) {
            return Ok(V::Float(n.float));
        }
        if n.is_int {
            return Ok(V::Int(n.int));
        }
        if n.is_uint {
            return self.errorf(format_args!("{t} overflows int"));
        }
        Ok(V::Invalid)
    }

    fn eval_chain(&mut self, dot: &V<'a>, chain: &'a Arg, args: Option<&'a [Arg]>, fin: V<'a>) -> R<V<'a>> {
        self.at = At::Arg(chain);
        let Arg::Chain { node, fields, .. } = chain else { return Ok(V::Invalid) };
        if fields.is_empty() {
            return self.errorf("internal error: no fields in evalChainNode");
        }
        if let Arg::Nil { .. } = **node {
            return self.errorf(format_args!("indirection through explicit nil in {chain}"));
        }
        let pipe = self.eval_arg(dot, None, node)?;
        self.eval_field_chain(dot, pipe, chain, fields, args, fin)
    }

    fn eval_variable(&mut self, dot: &V<'a>, var: &'a Arg, args: Option<&'a [Arg]>, fin: V<'a>) -> R<V<'a>> {
        self.at = At::Arg(var);
        let Arg::Var(v) = var else { return Ok(V::Invalid) };
        let first = v.ident.first().map(String::as_str).unwrap_or("");
        let value = self.var_value(first)?;
        if v.ident.len() == 1 {
            self.not_a_function(args.unwrap_or_default(), &fin)?;
            return Ok(value);
        }
        self.eval_field_chain(dot, value, var, v.ident.get(1..).unwrap_or_default(), args, fin)
    }

    fn eval_field_chain(
        &mut self,
        dot: &V<'a>,
        mut receiver: V<'a>,
        node: &'a Arg,
        ident: &'a [String],
        args: Option<&'a [Arg]>,
        fin: V<'a>,
    ) -> R<V<'a>> {
        let n = ident.len();
        for name in ident.iter().take(n.saturating_sub(1)) {
            receiver = self.eval_field(dot, name, node, None, V::Missing, receiver)?;
        }
        match ident.last() {
            Some(last) => self.eval_field(dot, last, node, args, fin, receiver),
            None => Ok(receiver),
        }
    }

    fn eval_function(
        &mut self,
        dot: &V<'a>,
        node: &'a Arg,
        name: &'a str,
        call_node: At<'a>,
        args: Option<&'a [Arg]>,
        fin: V<'a>,
    ) -> R<V<'a>> {
        self.at = At::Arg(node);
        let Some(f) = Fun::from_name(name, self.t.html) else {
            return self.errorf(format_args!("{} is not a defined function", gofmt::quote(name)));
        };
        self.eval_call(dot, Callee::Fun(f), call_node, name, args, fin)
    }

    fn eval_field(
        &mut self,
        dot: &V<'a>,
        name: &'a str,
        node: &'a Arg,
        args: Option<&'a [Arg]>,
        fin: V<'a>,
        receiver: V<'a>,
    ) -> R<V<'a>> {
        if !receiver.is_valid() {
            return Ok(V::Invalid);
        }
        let typ = receiver.type_name();
        let (receiver, is_nil) = receiver.indirect();
        if receiver.kind() == K::Interface && is_nil {
            return self.errorf(format_args!("nil pointer evaluating {typ}.{name}"));
        }
        if let V::Time(t) = receiver {
            if let Some(m) = method(name) {
                return self.eval_call(dot, Callee::Method(m, t), At::Arg(node), name, args, fin);
            }
        }
        let has_args = args.is_some_and(|a| a.len() > 1) || !matches!(fin, V::Missing);
        if let V::D(Data::Object(m)) = receiver {
            if has_args {
                return self.errorf(format_args!("{name} is not a method but has arguments"));
            }
            return Ok(match m.iter().find(|(k, _)| crate::value::key_eq(k, name)) {
                Some((_, v)) => iface(v),
                None => V::Invalid,
            });
        }
        self.errorf(format_args!("can't evaluate field {name} in type {typ}"))
    }

    fn eval_call(
        &mut self,
        dot: &V<'a>,
        f: Callee,
        node: At<'a>,
        name: &str,
        args: Option<&'a [Arg]>,
        fin: V<'a>,
    ) -> R<V<'a>> {
        let args: &'a [Arg] = args.map(|a| a.get(1..).unwrap_or_default()).unwrap_or_default();
        let (fixed, variadic): (&[Pt], Option<Pt>) = match &f {
            Callee::Fun(f) => sig(*f),
            Callee::Method(Method::Format, _) => (&[Pt::Str], None),
            Callee::Method(..) => (&[], None),
        };
        let has_final = !matches!(fin, V::Missing);
        let num_in = args.len() + usize::from(has_final);
        let num_fixed = if variadic.is_some() { fixed.len() } else { args.len() };
        if variadic.is_some() {
            if num_in < fixed.len() {
                return self.errorf(format_args!(
                    "wrong number of args for {name}: want at least {} got {}",
                    fixed.len(),
                    args.len()
                ));
            }
        } else if num_in != fixed.len() {
            return self.errorf(format_args!("wrong number of args for {name}: want {} got {num_in}", fixed.len()));
        }

        if let Callee::Fun(fun @ (Fun::And | Fun::Or)) = f {
            let mut v = V::Invalid;
            for a in args {
                v = self.eval_arg(dot, Some(Pt::Value), a)?;
                if truth(&v) == (fun == Fun::Or) {
                    return Ok(v);
                }
            }
            if has_final {
                v = self.validate_type(fin, Some(Pt::Value))?;
            }
            return Ok(v);
        }

        let base = self.stack.len();
        let mut i = 0;
        while i < num_fixed && i < args.len() {
            let t = fixed.get(i).copied();
            if let Some(a) = args.get(i) {
                let v = self.eval_arg(dot, t, a)?;
                self.stack.push(v);
            }
            i += 1;
        }
        if let Some(vt) = variadic {
            while i < args.len() {
                if let Some(a) = args.get(i) {
                    let v = self.eval_arg(dot, Some(vt), a)?;
                    self.stack.push(v);
                }
                i += 1;
            }
        }
        if has_final {
            let t = if variadic.is_some() && num_in > fixed.len() {
                variadic
            } else {
                fixed.get(num_in - 1).copied().or(variadic)
            };
            let v = self.validate_type(fin, t)?;
            self.stack.push(v);
        }
        let stack = core::mem::take(&mut self.stack);
        let argv = stack.get(base..).unwrap_or_default();
        if let Callee::Fun(Fun::Call) = f {
            self.call_name = Some(match args.first() {
                Some(a) => a.to_string(),
                None => self.sprint_v(argv.last().unwrap_or(&V::Invalid)),
            });
        }
        let r = match f {
            Callee::Fun(fun) => self.call_fun(fun, name, argv),
            Callee::Method(m, t) => self.call_method(m, t, argv),
        };
        self.stack = stack;
        self.stack.truncate(base);
        match r {
            Ok(v) => Ok(v),
            Err(e) => {
                self.at = node;
                self.errorf(format_args!("error calling {name}: {e}"))
            }
        }
    }

    fn validate_type(&self, value: V<'a>, typ: Option<Pt>) -> R<V<'a>> {
        if !value.is_valid() {
            return match typ {
                None | Some(Pt::Any | Pt::Value) => Ok(V::Invalid),
                Some(t) => self.errorf(format_args!("invalid value; expected {}", t.name())),
            };
        }
        match typ {
            None | Some(Pt::Any | Pt::Value) => Ok(value),
            Some(Pt::Str) => {
                let v = value.clone().indirect_interface();
                if v.kind() == K::String {
                    return Ok(v);
                }
                let got = if let V::Iface(None) = value { "interface {}" } else { v.type_name() };
                self.errorf(format_args!("wrong type for value; expected string; got {got}"))
            }
        }
    }

    fn eval_arg(&mut self, dot: &V<'a>, typ: Option<Pt>, n: &'a Arg) -> R<V<'a>> {
        self.at = At::Arg(n);
        match n {
            Arg::Dot { .. } => return self.validate_type(dot.clone(), typ),
            Arg::Nil { .. } => {
                return match typ {
                    None | Some(Pt::Any | Pt::Value) => Ok(V::Invalid),
                    Some(t) => self.errorf(format_args!("cannot assign nil to {}", t.name())),
                };
            }
            Arg::Field { ident, .. } => {
                let one = core::slice::from_ref(n);
                let v = self.eval_field_chain(dot, dot.clone(), n, ident, Some(one), V::Missing)?;
                return self.validate_type(v, typ);
            }
            Arg::Var(_) => {
                let v = self.eval_variable(dot, n, None, V::Missing)?;
                return self.validate_type(v, typ);
            }
            Arg::Pipe(p) => {
                let v = self.eval_pipeline(dot, p)?;
                return self.validate_type(v, typ);
            }
            Arg::Ident { name, .. } => {
                let v = self.eval_function(dot, n, name, At::Arg(n), None, V::Missing)?;
                return self.validate_type(v, typ);
            }
            Arg::Chain { .. } => {
                let v = self.eval_chain(dot, n, None, V::Missing)?;
                return self.validate_type(v, typ);
            }
            _ => {}
        }
        match typ {
            Some(Pt::Str) => match n {
                Arg::String { text, .. } => Ok(V::Str(text)),
                _ => self.errorf(format_args!("expected string; found {n}")),
            },
            _ => match n {
                Arg::Bool { val, .. } => Ok(V::Bool(*val)),
                Arg::Number { num, .. } => self.ideal_constant(n, num),
                Arg::String { text, .. } => Ok(V::Str(text)),
                _ => self.errorf(format_args!("can't handle assignment of {n} to empty interface argument")),
            },
        }
    }

    /// `fmt.Sprint(v)` of one value, for messages.
    fn sprint_v(&mut self, v: &V<'a>) -> String {
        let mut b = Vec::new();
        let a = gofmt::arg(v, &self.arena);
        gofmt::sprint(&[a], &mut b);
        String::from_utf8_lossy(&b).into_owned()
    }

    fn print_value(&mut self, node: &'a Node, v: &V<'a>) -> R<()> {
        self.at = At::Node(node);
        if !v.is_valid() {
            self.out.extend_from_slice(b"<no value>");
            return Ok(());
        }
        let a = gofmt::arg(v, &self.arena);
        gofmt::sprint(&[a], self.out);
        Ok(())
    }

    fn take_tmp(&mut self) -> V<'a> {
        let start = self.arena.len();
        self.arena.extend_from_slice(&self.tmp);
        self.tmp.clear();
        V::Buf(start as u32, self.arena.len() as u32)
    }

    fn call_fun(&mut self, f: Fun, name: &str, argv: &[V<'a>]) -> Result<V<'a>, String> {
        self.tmp.clear();
        match f {
            Fun::And | Fun::Or => Ok(V::Invalid),
            Fun::Not => Ok(V::Bool(!truth(argv.first().unwrap_or(&V::Invalid)))),
            Fun::Len => {
                let (v, is_nil) = argv.first().cloned().unwrap_or(V::Invalid).indirect();
                if is_nil {
                    return Err("len of nil pointer".into());
                }
                match v.len(&self.arena) {
                    Some(n) => Ok(V::Int(n as i64)),
                    None if !v.is_valid() => Err("reflect: call of reflect.Value.Type on zero Value".into()),
                    None => Err(format!("len of type {}", v.type_name())),
                }
            }
            Fun::Index => self.index(argv),
            Fun::Slice => self.slice(argv),
            Fun::Html | Fun::Js | Fun::UrlQuery => {
                let mut s = core::mem::take(&mut self.tmp2);
                s.clear();
                self.eval_args(argv, &mut s);
                match f {
                    Fun::Html => html_escape(&s, &mut self.tmp),
                    Fun::Js => js_escape(&s, &mut self.tmp),
                    _ => query_escape(&s, &mut self.tmp),
                }
                self.tmp2 = s;
                Ok(self.take_tmp())
            }
            Fun::Print | Fun::Println | Fun::Printf => {
                let b = &mut self.tmp;
                with_args(argv, &self.arena, |args| match f {
                    Fun::Print => gofmt::sprint(args, b),
                    Fun::Println => gofmt::sprintln(args, b),
                    _ => {
                        let fmt = match args.first() {
                            Some(A::Str(s)) => *s,
                            _ => "",
                        };
                        gofmt::sprintf(fmt, args.get(1..).unwrap_or_default(), b);
                    }
                });
                Ok(self.take_tmp())
            }
            Fun::Eq => {
                let a1 = argv.first().cloned().unwrap_or(V::Invalid);
                let rest = argv.get(1..).unwrap_or_default();
                eq(&a1, rest, &self.arena).map(V::Bool)
            }
            Fun::Ne => {
                let (a, b) = two(argv);
                eq(&a, core::slice::from_ref(&b), &self.arena).map(|t| V::Bool(!t))
            }
            Fun::Lt | Fun::Le | Fun::Gt | Fun::Ge => {
                let (a, b) = two(argv);
                let lt_ = lt(&a, &b, &self.arena)?;
                Ok(V::Bool(match f {
                    Fun::Lt => lt_,
                    Fun::Ge => !lt_,
                    Fun::Le => lt_ || eq(&a, core::slice::from_ref(&b), &self.arena)?,
                    _ => !(lt_ || eq(&a, core::slice::from_ref(&b), &self.arena)?),
                }))
            }
            Fun::Call => {
                let fv = argv.first().cloned().unwrap_or(V::Invalid).indirect_interface();
                if !fv.is_valid() {
                    return Err("call of nil".into());
                }
                let _ = name;
                Err(format!("non-function {} of type {}", self.call_name.take().unwrap_or_default(), fv.type_name()))
            }
            Fun::FormatDate => {
                let value = time_arg(argv.first().unwrap_or(&V::Invalid), &self.arena);
                let layout = argv.get(1).and_then(|v| str_of(v, &self.arena)).unwrap_or("");
                let zone = argv.get(2).and_then(|v| str_of(v, &self.arena));
                let mut b = core::mem::take(&mut self.tmp);
                let r = date::format_date_arg(value, layout, zone, &mut b);
                self.tmp = b;
                match r {
                    Ok(()) => Ok(self.take_tmp()),
                    Err(e) => Err(render_msg(e)),
                }
            }
            Fun::InZone => {
                let value = time_arg(argv.first().unwrap_or(&V::Invalid), &self.arena);
                let zone = argv.get(1).and_then(|v| str_of(v, &self.arena)).unwrap_or("");
                match date::in_zone_arg(value, zone) {
                    Ok(t) => {
                        self.arena.times.push(t);
                        Ok(V::Time((self.arena.times.len() - 1) as u32))
                    }
                    Err(e) => Err(render_msg(e)),
                }
            }
            Fun::Esc(id) => {
                let (b, b2) = (&mut self.tmp, &mut self.tmp2);
                with_args(argv, &self.arena, |args| super::html::escaper(id, args, b, b2));
                Ok(self.take_tmp())
            }
        }
    }

    fn call_method(&mut self, m: Method, t: u32, argv: &[V<'a>]) -> Result<V<'a>, String> {
        let Some(t) = self.arena.times.get(t as usize).cloned() else {
            return Err("invalid time".into());
        };
        let t = &t;
        let f = t.fields();
        let g = |i: usize| f.get(i).copied().unwrap_or(0);
        Ok(match m {
            Method::Format => {
                let layout = argv.first().and_then(|v| str_of(v, &self.arena)).unwrap_or("");
                let mut b = core::mem::take(&mut self.tmp);
                b.clear();
                t.format(layout, &mut b);
                self.tmp = b;
                self.take_tmp()
            }
            Method::String => {
                self.tmp.clear();
                t.write_string(&mut self.tmp);
                self.take_tmp()
            }
            Method::Year => V::Int(g(0)),
            Method::Month => V::Str(MONTHS.get((g(1) - 1).clamp(0, 11) as usize).copied().unwrap_or("")),
            Method::Day => V::Int(g(2)),
            Method::Hour => V::Int(g(3)),
            Method::Minute => V::Int(g(4)),
            Method::Second => V::Int(g(5)),
            Method::Nanosecond => V::Int(i64::from(t.nanosecond())),
            Method::YearDay => V::Int(g(6)),
            Method::Weekday => V::Str(DAYS.get(g(7).clamp(0, 6) as usize).copied().unwrap_or("")),
            Method::Unix => V::Int(t.unix()),
            Method::UnixMilli => V::Int(t.unix() * 1000 + i64::from(t.nanosecond() / 1_000_000)),
            Method::IsZero => V::Bool(false),
        })
    }

    /// `evalArgs`: one string argument as it is, else `fmt.Sprint` with
    /// nils printed as "<no value>".
    fn eval_args(&self, argv: &[V<'a>], out: &mut Vec<u8>) {
        if let [one] = argv {
            if let Some(s) = str_of(one, &self.arena).filter(|_| one.kind() == K::String) {
                out.extend_from_slice(s.as_bytes());
                return;
            }
        }
        with_args(argv, &self.arena, |args| {
            for a in args.iter_mut() {
                if let A::Nil = a {
                    *a = A::Str("<no value>");
                }
            }
            gofmt::sprint(args, out);
        });
    }

    fn index(&mut self, argv: &[V<'a>]) -> Result<V<'a>, String> {
        let mut item = argv.first().cloned().unwrap_or(V::Invalid).indirect_interface();
        if !item.is_valid() {
            return Err("index of untyped nil".into());
        }
        for idx in argv.get(1..).unwrap_or_default() {
            let idx = idx.clone().indirect_interface();
            let (it, is_nil) = item.indirect();
            if is_nil {
                return Err("index of nil pointer".into());
            }
            item = match &it {
                v if items(v).is_some() => {
                    let a = items(v).unwrap_or_default();
                    let x = index_arg(&idx, a.len())?;
                    match a.get(x) {
                        Some(d) => iface(d),
                        None => return Err("reflect: slice index out of range".to_string()),
                    }
                }
                V::D(Data::Str(_)) | V::Str(_) | V::Buf(..) => {
                    let s = str_of(&it, &self.arena).unwrap_or("");
                    let x = index_arg(&idx, s.len())?;
                    match s.as_bytes().get(x) {
                        Some(b) => V::Int(i64::from(*b)),
                        None => return Err("reflect: string index out of range".into()),
                    }
                }
                V::D(Data::Object(m)) => {
                    let key = match &idx {
                        v if v.kind() == K::String => str_of(v, &self.arena).unwrap_or(""),
                        V::Invalid => return Err("value is nil; should be of type string".into()),
                        v => return Err(format!("value has type {}; should be string", v.type_name())),
                    };
                    match m.iter().find(|(k, _)| k == key) {
                        Some((_, v)) => iface(v),
                        None => V::Iface(None),
                    }
                }
                v => return Err(format!("can't index item of type {}", v.type_name())),
            };
        }
        Ok(item)
    }

    fn slice(&mut self, argv: &[V<'a>]) -> Result<V<'a>, String> {
        let item = argv.first().cloned().unwrap_or(V::Invalid).indirect_interface();
        if !item.is_valid() {
            return Err("slice of untyped nil".into());
        }
        let idx = argv.get(1..).unwrap_or_default();
        if idx.len() > 3 {
            return Err(format!("too many slice indexes: {}", idx.len()));
        }
        let len = match &item {
            v if items(v).is_some() => items(v).map(<[Data]>::len).unwrap_or(0),
            v if v.kind() == K::String => {
                if idx.len() == 3 {
                    return Err("cannot 3-index slice a string".into());
                }
                str_of(v, &self.arena).map(str::len).unwrap_or(0)
            }
            v => return Err(format!("can't slice item of type {}", v.type_name())),
        };
        let mut ix = [0usize, len, len];
        for (i, x) in idx.iter().enumerate() {
            let x = index_arg(&x.clone().indirect_interface(), len)?;
            if let Some(slot) = ix.get_mut(i) {
                *slot = x;
            }
        }
        let [a, b, c] = ix;
        if a > b {
            return Err(format!("invalid slice index: {a} > {b}"));
        }
        if idx.len() == 3 && b > c {
            return Err(format!("invalid slice index: {b} > {c}"));
        }
        match &item {
            v if items(v).is_some() => Ok(V::Items(items(v).and_then(|arr| arr.get(a..b)).unwrap_or_default())),
            v => {
                let s = str_of(v, &self.arena).unwrap_or("");
                match s.get(a..b) {
                    Some(sub) => {
                        self.tmp.clear();
                        self.tmp.extend_from_slice(sub.as_bytes());
                        Ok(self.take_tmp())
                    }
                    None => {
                        // A cut inside a character: Go slices bytes.
                        self.tmp.clear();
                        self.tmp.extend_from_slice(s.as_bytes().get(a..b).unwrap_or_default());
                        Ok(self.take_tmp())
                    }
                }
            }
        }
    }
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

fn render_msg(e: crate::Error) -> String {
    match e {
        crate::Error::Render(m) | crate::Error::Parse(m) | crate::Error::Json(m) => m,
    }
}

/// The arguments as `any`s, on the stack when there are few.
fn with_args<T>(argv: &[V<'_>], heap: &Heap, f: impl FnOnce(&mut [A<'_>]) -> T) -> T {
    const N: usize = 8;
    if argv.len() <= N {
        let mut buf = [A::Nil; N];
        for (d, v) in buf.iter_mut().zip(argv) {
            *d = gofmt::arg(v, heap);
        }
        f(buf.get_mut(..argv.len()).unwrap_or_default())
    } else {
        let mut v: Vec<A<'_>> = argv.iter().map(|v| gofmt::arg(v, heap)).collect();
        f(&mut v)
    }
}

fn two<'a>(argv: &[V<'a>]) -> (V<'a>, V<'a>) {
    (argv.first().cloned().unwrap_or(V::Invalid), argv.get(1).cloned().unwrap_or(V::Invalid))
}

fn time_arg<'x>(v: &'x V<'_>, arena: &'x Heap) -> TimeArg<'x> {
    match gofmt::arg(v, arena) {
        A::Nil => TimeArg::Nil,
        A::Str(s) => TimeArg::Str(s),
        A::Float(f) => TimeArg::Num(f),
        A::Int(i) => TimeArg::Num(i as f64),
        _ => TimeArg::Other(v.clone().indirect_interface().type_name()),
    }
}

fn items<'a>(v: &V<'a>) -> Option<&'a [Data]> {
    match v {
        V::D(Data::Array(a)) => Some(a),
        V::Items(a) => Some(a),
        _ => None,
    }
}

fn truth(v: &V<'_>) -> bool {
    is_true(&v.clone().indirect_interface()).unwrap_or(false)
}

fn index_arg(v: &V<'_>, cap: usize) -> Result<usize, String> {
    let x = match v {
        V::Int(i) => *i,
        V::Invalid => return Err("cannot index slice/array with nil".into()),
        v => return Err(format!("cannot index slice/array with type {}", v.type_name())),
    };
    if x < 0 || x as u64 > cap as u64 {
        return Err(format!("index out of range: {x}"));
    }
    Ok(x as usize)
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Bk {
    Invalid,
    Bool,
    Complex,
    Int,
    Float,
    String,
}

fn basic_kind(v: &V<'_>) -> Bk {
    match v.kind() {
        K::Bool => Bk::Bool,
        K::Int => Bk::Int,
        K::Float => Bk::Float,
        K::Complex => Bk::Complex,
        K::String => Bk::String,
        _ => Bk::Invalid,
    }
}

fn eq(a1: &V<'_>, rest: &[V<'_>], arena: &Heap) -> Result<bool, String> {
    let a1 = a1.clone().indirect_interface();
    if rest.is_empty() {
        return Err("missing argument for comparison".into());
    }
    let k1 = basic_kind(&a1);
    for a in rest {
        let a = a.clone().indirect_interface();
        let k2 = basic_kind(&a);
        let truth = if k1 != k2 {
            if a1.is_valid() && a.is_valid() {
                return Err("incompatible types for comparison".into());
            }
            false
        } else {
            match k1 {
                Bk::Bool => matches!((&a1, &a), (x, y) if bool_of(x) == bool_of(y)),
                Bk::Complex => matches!((&a1, &a), (V::Complex(r1, i1), V::Complex(r2, i2)) if r1 == r2 && i1 == i2),
                Bk::Float => a1.as_f64() == a.as_f64(),
                Bk::Int => int_of(&a1) == int_of(&a),
                Bk::String => str_of(&a1, arena) == str_of(&a, arena),
                Bk::Invalid => {
                    let nil1 = is_nil(&a1);
                    let nil2 = is_nil(&a);
                    if nil1 || nil2 {
                        nil1 == nil2
                    } else {
                        // Maps and slices are not comparable.
                        let s = gofmt_s(&a, arena);
                        return Err(format!("non-comparable type {s}: {}", a.type_name()));
                    }
                }
            }
        };
        if truth {
            return Ok(true);
        }
    }
    Ok(false)
}

fn gofmt_s(v: &V<'_>, arena: &Heap) -> String {
    let mut b = Vec::new();
    gofmt::sprint(&[gofmt::arg(v, arena)], &mut b);
    String::from_utf8_lossy(&b).into_owned()
}

fn is_nil(v: &V<'_>) -> bool {
    !v.is_valid() || matches!(v, V::Iface(None))
}

fn bool_of(v: &V<'_>) -> Option<bool> {
    match v {
        V::Bool(b) | V::D(Data::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn int_of(v: &V<'_>) -> Option<i64> {
    match v {
        V::Int(i) => Some(*i),
        _ => None,
    }
}

fn lt(a1: &V<'_>, a2: &V<'_>, arena: &Heap) -> Result<bool, String> {
    let a1 = a1.clone().indirect_interface();
    let k1 = basic_kind(&a1);
    if k1 == Bk::Invalid {
        return Err("invalid type for comparison".into());
    }
    let a2 = a2.clone().indirect_interface();
    let k2 = basic_kind(&a2);
    if k2 == Bk::Invalid {
        return Err("invalid type for comparison".into());
    }
    if k1 != k2 {
        return Err("incompatible types for comparison".into());
    }
    Ok(match k1 {
        Bk::Bool | Bk::Complex => return Err("invalid type for comparison".into()),
        Bk::Float => a1.as_f64() < a2.as_f64(),
        Bk::Int => int_of(&a1) < int_of(&a2),
        Bk::String => str_of(&a1, arena) < str_of(&a2, arena),
        Bk::Invalid => false,
    })
}

/// text/template's `HTMLEscape`.
pub(crate) fn html_escape(s: &[u8], out: &mut Vec<u8>) {
    for &c in s {
        match c {
            0 => out.extend_from_slice("\u{FFFD}".as_bytes()),
            b'"' => out.extend_from_slice(b"&#34;"),
            b'\'' => out.extend_from_slice(b"&#39;"),
            b'&' => out.extend_from_slice(b"&amp;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'>' => out.extend_from_slice(b"&gt;"),
            c => out.push(c),
        }
    }
}

/// text/template's `JSEscape`.
pub(crate) fn js_escape(s: &[u8], out: &mut Vec<u8>) {
    let text = String::from_utf8_lossy(s);
    for c in text.chars() {
        match c {
            '\\' => out.extend_from_slice(b"\\\\"),
            '\'' => out.extend_from_slice(b"\\'"),
            '"' => out.extend_from_slice(b"\\\""),
            '<' => out.extend_from_slice(b"\\u003C"),
            '>' => out.extend_from_slice(b"\\u003E"),
            '&' => out.extend_from_slice(b"\\u0026"),
            '=' => out.extend_from_slice(b"\\u003D"),
            c if (c as u32) < 0x20 => {
                let _ = std::io::Write::write_fmt(out, format_args!("\\u00{:02X}", c as u32));
            }
            c if c.is_ascii() => out.push(c as u8),
            c if gofmt::is_print(c) => {
                let mut t = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut t).as_bytes());
            }
            c => {
                let _ = std::io::Write::write_fmt(out, format_args!("\\u{:04X}", c as u32));
            }
        }
    }
}

/// `url.QueryEscape`.
pub(crate) fn query_escape(s: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8] = b"0123456789ABCDEF";
    for &c in s {
        match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(c),
            b' ' => out.push(b'+'),
            c => {
                out.push(b'%');
                out.push(*HEX.get(usize::from(c >> 4)).unwrap_or(&b'0'));
                out.push(*HEX.get(usize::from(c & 15)).unwrap_or(&b'0'));
            }
        }
    }
}
