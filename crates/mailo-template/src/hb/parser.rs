//! Parser, a port of raymond's `parser` package (recursive descent over the
//! token list, then whitespace control).

use super::ast::{
    Block, Content, Expr, Hash, Helper, Mustache, Param, Partial, Path, Program, Stmt, Strip, helper_name_str,
};
use super::lexer::{Kind, Token, scan};
use crate::Error;

/// Deepest nesting of blocks and sub-expressions accepted.
pub(crate) const MAX_DEPTH: usize = 32;

struct Parser<'s> {
    src: &'s str,
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

type R<T> = Result<T, Error>;

pub(crate) fn parse(src: &str) -> R<Program> {
    let mut p = Parser { src, tokens: scan(src), pos: 0, depth: 0 };
    let program = p.program()?;
    let tok = p.shift()?;
    if tok.kind != Kind::Eof {
        return Err(p.err(&tok, "syntax error"));
    }
    let mut program = program;
    super::whitespace::process(&mut program, src);
    Ok(program)
}

impl<'s> Parser<'s> {
    fn err(&self, tok: &Token, msg: &str) -> Error {
        Error::Parse(format!("parse error on line {}: {msg}", tok.line))
    }

    fn val(&self, tok: &Token) -> &'s str {
        self.src.get(tok.start..tok.end).unwrap_or("")
    }

    fn next(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next_at(&self, i: usize) -> Option<&Token> {
        self.tokens.get(self.pos + i)
    }

    fn kind(&self) -> Option<Kind> {
        self.next().map(|t| t.kind)
    }

    fn shift(&mut self) -> R<Token> {
        let tok =
            self.tokens.get(self.pos).cloned().ok_or_else(|| Error::Parse("unexpected end of template".into()))?;
        self.pos += 1;
        if tok.kind == Kind::Error {
            let msg = tok.text.as_deref().unwrap_or("lexer error").to_owned();
            return Err(self.err(&tok, &msg));
        }
        Ok(tok)
    }

    fn expect(&mut self, kind: Kind) -> R<Token> {
        let tok = self.shift()?;
        if tok.kind != kind {
            return Err(self.err(&tok, &format!("expecting {kind:?}, got {:?}", tok.kind)));
        }
        Ok(tok)
    }

    fn enter(&mut self) -> R<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Error::Parse("template nests too deeply".into()));
        }
        Ok(())
    }

    fn is_statement(&self) -> bool {
        matches!(
            self.kind(),
            Some(
                Kind::Open
                    | Kind::OpenUnescaped
                    | Kind::OpenBlock
                    | Kind::OpenInverse
                    | Kind::OpenRawBlock
                    | Kind::OpenPartial
                    | Kind::Content
                    | Kind::Comment
            )
        )
    }

    fn program(&mut self) -> R<Program> {
        let mut result = Program::default();
        while self.is_statement() {
            result.body.push(self.statement()?);
        }
        Ok(result)
    }

    fn statement(&mut self) -> R<Stmt> {
        match self.kind() {
            Some(Kind::Open | Kind::OpenUnescaped) => self.mustache().map(Stmt::Mustache),
            Some(Kind::OpenBlock) => self.block().map(|b| Stmt::Block(Box::new(b))),
            Some(Kind::OpenInverse) => self.inverse_block().map(|b| Stmt::Block(Box::new(b))),
            Some(Kind::OpenRawBlock) => self.raw_block().map(|b| Stmt::Block(Box::new(b))),
            Some(Kind::OpenPartial) => self.partial().map(Stmt::Partial),
            Some(Kind::Content) => self.content().map(Stmt::Content),
            _ => {
                let tok = self.shift()?;
                Ok(Stmt::Comment(Strip::for_str(self.val(&tok))))
            }
        }
    }

    fn content(&mut self) -> R<Content> {
        let tok = self.expect(Kind::Content)?;
        Ok(Content {
            start: tok.start,
            end: tok.end,
            orig_start: tok.start,
            orig_end: tok.end,
            left_stripped: false,
            right_stripped: false,
        })
    }

    fn params_hash(&mut self) -> R<(Vec<Param>, Option<Hash>)> {
        let mut params = Vec::new();
        while self.is_param() {
            params.push(self.param()?);
        }
        let hash = if self.is_hash_segment() {
            let mut pairs = Vec::new();
            while self.is_hash_segment() {
                let key = self.shift()?;
                self.shift()?;
                let val = self.param()?;
                pairs.push((Box::from(self.val(&key)), val));
            }
            Some(pairs)
        } else {
            None
        };
        Ok((params, hash))
    }

    fn expression(&mut self) -> R<Expr> {
        let path = self.helper_name()?;
        let (params, hash) = self.params_hash()?;
        let mut expr = Expr { helper: None, path, params, hash };
        expr.helper = expr.helper_name().and_then(Helper::from_name);
        Ok(expr)
    }

    fn raw_block(&mut self) -> R<Block> {
        self.shift()?;
        let expr = self.expression()?;
        let open_name = helper_name_str(&expr.path).unwrap_or_default();
        self.expect(Kind::CloseRawBlock)?;
        let content = self.content()?;
        let program = Program { body: vec![Stmt::Content(content)], ..Program::default() };
        self.expect(Kind::OpenEndRawBlock)?;
        let end = self.helper_name()?;
        let close_name = helper_name_str(&end).ok_or_else(|| Error::Parse("erroneous closing expression".into()))?;
        if open_name != close_name {
            return Err(Error::Parse(format!("{open_name} doesn't match {close_name}")));
        }
        self.expect(Kind::CloseRawBlock)?;
        Ok(Block {
            expr,
            program: Some(program),
            inverse: None,
            open_strip: None,
            inverse_strip: None,
            close_strip: None,
        })
    }

    fn block(&mut self) -> R<Block> {
        self.enter()?;
        let (mut result, params) = self.open_block()?;
        let mut program = self.program()?;
        program.block_params = params;
        result.program = Some(program);
        if self.is_inverse_chain() {
            result.inverse = Some(self.inverse_chain()?);
        }
        self.close_block(&mut result)?;
        set_inverse_strip(&mut result);
        self.depth -= 1;
        Ok(result)
    }

    fn inverse_block(&mut self) -> R<Block> {
        self.enter()?;
        let (mut result, params) = self.open_block()?;
        let mut program = self.program()?;
        program.block_params = params;
        result.inverse = Some(program);
        if self.kind() == Some(Kind::Inverse) {
            result.program = Some(self.inverse_and_program()?);
        }
        self.close_block(&mut result)?;
        set_inverse_strip(&mut result);
        self.depth -= 1;
        Ok(result)
    }

    fn inverse_chain(&mut self) -> R<Program> {
        if self.kind() == Some(Kind::Inverse) {
            return self.inverse_and_program();
        }
        self.enter()?;
        let (mut block, params) = self.open_block()?;
        let mut program = self.program()?;
        program.block_params = params;
        block.program = Some(program);
        if self.is_inverse_chain() {
            block.inverse = Some(self.inverse_chain()?);
        }
        set_inverse_strip(&mut block);
        self.depth -= 1;
        Ok(Program { body: vec![Stmt::Block(Box::new(block))], chained: true, ..Program::default() })
    }

    fn is_inverse_chain(&self) -> bool {
        matches!(self.kind(), Some(Kind::OpenInverseChain | Kind::Inverse))
    }

    fn inverse_and_program(&mut self) -> R<Program> {
        let tok = self.shift()?;
        let mut result = self.program()?;
        result.strip = Some(Strip::for_str(self.val(&tok)));
        Ok(result)
    }

    fn open_block(&mut self) -> R<(Block, Vec<Box<str>>)> {
        let tok = self.shift()?;
        let expr = self.expression()?;
        let mut params = Vec::new();
        if self.kind() == Some(Kind::OpenBlockParams) {
            self.shift()?;
            while self.kind() == Some(Kind::Id) {
                let t = self.shift()?;
                params.push(Box::from(self.val(&t)));
            }
            if params.is_empty() {
                let t = self.shift()?;
                return Err(self.err(&t, "expecting an identifier"));
            }
            self.expect(Kind::CloseBlockParams)?;
        }
        let close = self.expect(Kind::Close)?;
        let block = Block {
            expr,
            program: None,
            inverse: None,
            open_strip: Some(Strip::new(self.val(&tok), self.val(&close))),
            inverse_strip: None,
            close_strip: None,
        };
        Ok((block, params))
    }

    fn close_block(&mut self, block: &mut Block) -> R<()> {
        let tok = self.expect(Kind::OpenEndBlock)?;
        let end = self.helper_name()?;
        let close_name = helper_name_str(&end).ok_or_else(|| Error::Parse("erroneous closing expression".into()))?;
        let open_name = helper_name_str(&block.expr.path).unwrap_or_default();
        if open_name != close_name {
            return Err(Error::Parse(format!("{open_name} doesn't match {close_name}")));
        }
        let close = self.expect(Kind::Close)?;
        block.close_strip = Some(Strip::new(self.val(&tok), self.val(&close)));
        Ok(())
    }

    fn mustache(&mut self) -> R<Mustache> {
        let tok = self.shift()?;
        let close_kind = if tok.kind == Kind::OpenUnescaped { Kind::CloseUnescaped } else { Kind::Close };
        let v = self.val(&tok);
        let amp = v.starts_with("{{&") || v.starts_with("{{~&");
        let unescaped = tok.kind == Kind::OpenUnescaped || amp;
        let expr = self.expression()?;
        let close = self.expect(close_kind)?;
        Ok(Mustache { expr, unescaped, strip: Strip::new(v, self.val(&close)) })
    }

    fn partial(&mut self) -> R<Partial> {
        let tok = self.shift()?;
        let name = self.helper_name_or_sexpr()?;
        let (params, hash) = self.params_hash()?;
        let close = self.expect(Kind::Close)?;
        Ok(Partial { name, params, hash, strip: Strip::new(self.val(&tok), self.val(&close)), indent: (0, 0) })
    }

    fn helper_name_or_sexpr(&mut self) -> R<Param> {
        if self.kind() == Some(Kind::OpenSexpr) {
            self.enter()?;
            self.shift()?;
            let expr = self.expression()?;
            self.expect(Kind::CloseSexpr)?;
            self.depth -= 1;
            return Ok(Param::Sub(Box::new(expr)));
        }
        self.helper_name()
    }

    fn param(&mut self) -> R<Param> {
        self.helper_name_or_sexpr()
    }

    fn is_param(&self) -> bool {
        matches!(self.kind(), Some(Kind::OpenSexpr | Kind::Boolean | Kind::Number | Kind::Str | Kind::Data | Kind::Id))
            && !self.is_hash_segment()
    }

    fn is_hash_segment(&self) -> bool {
        self.next().is_some_and(|t| t.kind == Kind::Id) && self.next_at(1).is_some_and(|t| t.kind == Kind::Equals)
    }

    fn helper_name(&mut self) -> R<Param> {
        let Some(tok) = self.next().cloned() else {
            return Err(Error::Parse("unexpected end of template".into()));
        };
        match tok.kind {
            Kind::Boolean => {
                self.shift()?;
                Ok(Param::Bool(self.val(&tok) == "true"))
            }
            Kind::Number => {
                self.shift()?;
                let v = self.val(&tok);
                if let Ok(i) = v.parse::<i64>() {
                    Ok(Param::Num { value: i as f64, is_int: true })
                } else if let Ok(f) = parse_go_float(v) {
                    Ok(Param::Num { value: f, is_int: false })
                } else {
                    Err(self.err(&tok, "failed to parse number"))
                }
            }
            Kind::Str => {
                self.shift()?;
                Ok(Param::Str(tok.text.clone().unwrap_or_default()))
            }
            Kind::Data => {
                self.shift()?;
                self.path(true).map(Param::Path)
            }
            _ => self.path(false).map(Param::Path),
        }
    }

    fn path(&mut self, data: bool) -> R<Path> {
        let tok = self.expect(Kind::Id)?;
        let mut result = Path { data, ..Path::default() };
        result.part(self.val(&tok));
        while self.kind() == Some(Kind::Sep) {
            let sep = self.shift()?;
            result.original.push_str(self.val(&sep));
            let tok = self.expect(Kind::Id)?;
            let v = self.val(&tok);
            result.part(v);
            if !result.parts.is_empty() && matches!(v, ".." | "." | "this") {
                return Err(self.err(&tok, "invalid path"));
            }
        }
        Ok(result)
    }
}

/// Go's `strconv.ParseFloat` for what the lexer lets through (decimal
/// numbers; hex and complex forms fail either way).
fn parse_go_float(v: &str) -> Result<f64, ()> {
    if v.contains(['x', 'X', 'i', '_']) {
        return Err(());
    }
    v.parse::<f64>().map_err(|_| ())
}

fn set_inverse_strip(block: &mut Block) {
    let Some(inverse) = &mut block.inverse else { return };
    if inverse.chained {
        if let Some(Stmt::Block(b)) = inverse.body.first_mut() {
            b.close_strip = block.close_strip;
        }
    }
    block.inverse_strip = inverse.strip;
}
