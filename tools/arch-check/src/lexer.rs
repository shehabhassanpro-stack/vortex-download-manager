//! Multi-line Rust lexical state machine & brace-depth `#[cfg(test)]` scope tracker.

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TokenKind {
    Ident(String),
    Punct(char),
    Comment(String),
    AttrHashBang,
    AttrHash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    pub(crate) line: usize,
    pub(crate) kind: TokenKind,
    pub(crate) in_cfg_test: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct LexedFile {
    pub(crate) tokens: Vec<Token>,
    pub(crate) cfg_test_spans: Vec<(usize, usize)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CfgScope {
    Inactive,
    Pending(usize, usize),
    Braced(usize, usize),
    Inner(usize, usize),
}

struct Lexer<'a> {
    chars: &'a [char],
    idx: usize,
    line: usize,
}

impl Token {
    fn new(line: usize, kind: TokenKind) -> Self {
        Self {
            line,
            kind,
            in_cfg_test: false,
        }
    }
}

impl Lexer<'_> {
    fn peek(&self, off: usize) -> Option<char> {
        self.chars.get(self.idx + off).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.chars.get(self.idx).copied()?;
        self.idx += 1;
        self.line += usize::from(ch == '\n');
        Some(ch)
    }

    fn lex_comment(&mut self, is_line: bool) -> Token {
        let start = self.line;
        self.idx += 2;
        if is_line {
            let mut buf = String::from("//");
            while let Some(ch) = self.peek(0) {
                if ch == '\n' {
                    break;
                }
                if ch != '\r' {
                    buf.push(ch);
                }
                self.idx += 1;
            }
            return Token::new(start, TokenKind::Comment(buf));
        }
        let mut depth = 1_usize;
        while depth > 0 {
            if self.peek(0) == Some('/') && self.peek(1) == Some('*') {
                (self.idx, depth) = (self.idx + 2, depth + 1);
            } else if self.peek(0) == Some('*') && self.peek(1) == Some('/') {
                (self.idx, depth) = (self.idx + 2, depth - 1);
            } else if self.bump().is_none() {
                break;
            }
        }
        Token::new(start, TokenKind::Comment(String::new()))
    }

    fn skip_string(&mut self, prefix_len: usize) {
        self.idx += prefix_len;
        let mut esc = false;
        while let Some(ch) = self.bump() {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                break;
            }
        }
    }

    fn try_skip_raw_string(&mut self) -> bool {
        let r_off = match (self.peek(0), self.peek(1)) {
            (Some('r'), _) => 0,
            (Some('b' | 'c'), Some('r')) => 1,
            _ => return false,
        };
        let (mut off, mut hashes) = (r_off + 1, 0_usize);
        while self.peek(off) == Some('#') {
            (hashes, off) = (hashes + 1, off + 1);
        }
        if self.peek(off) != Some('"') {
            return false;
        }
        self.idx += off + 1;
        while let Some(ch) = self.bump() {
            if ch == '"' && (0..hashes).all(|k| self.peek(k) == Some('#')) {
                self.idx += hashes;
                break;
            }
        }
        true
    }

    fn try_skip_char_lit(&mut self, q: usize) -> bool {
        match self.peek(q + 1) {
            Some('\\') => {
                self.idx += q + 2;
                let mut esc = true;
                while let Some(ch) = self.bump() {
                    if ch == '\n' || (!esc && ch == '\'') {
                        break;
                    }
                    esc = !esc && ch == '\\';
                }
                true
            }
            Some(c) if !matches!(c, '\'' | '\n' | '\r') && self.peek(q + 2) == Some('\'') => {
                self.idx += q + 3;
                true
            }
            _ => false,
        }
    }

    fn tokenize_all(&mut self) -> Vec<Token> {
        let mut out = Vec::new();
        while let Some(ch) = self.peek(0) {
            let next = self.peek(1);
            if ch.is_whitespace() {
                self.bump();
            } else if ch == '/' && matches!(next, Some('/' | '*')) {
                out.push(self.lex_comment(next == Some('/')));
            } else if self.try_skip_raw_string() {
            } else if ch == '"' || (matches!(ch, 'b' | 'c') && next == Some('"')) {
                self.skip_string(if ch == '"' { 1 } else { 2 });
            } else if (ch == '\'' && self.try_skip_char_lit(0))
                || (ch == 'b' && next == Some('\'') && self.try_skip_char_lit(1))
            {
            } else if ch == '#' {
                let bang = next == Some('!');
                let k = if bang {
                    TokenKind::AttrHashBang
                } else {
                    TokenKind::AttrHash
                };
                out.push(Token::new(self.line, k));
                self.idx += 1 + usize::from(bang);
            } else if is_id(ch)
                || (ch == 'r' && next == Some('#') && self.peek(2).is_some_and(is_id))
            {
                let (line, start) = (self.line, self.idx);
                self.idx += if ch == 'r' && next == Some('#') { 2 } else { 1 };
                while self
                    .peek(0)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    self.idx += 1;
                }
                let w = self
                    .chars
                    .get(start..self.idx)
                    .unwrap_or_default()
                    .iter()
                    .collect();
                out.push(Token::new(line, TokenKind::Ident(w)));
            } else {
                out.push(Token::new(self.line, TokenKind::Punct(ch)));
                self.idx += 1;
            }
        }
        out
    }
}

fn is_id(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

/// Lexes a Rust source file across newlines and tags brace-scoped `#[cfg(test)]` items.
#[must_use]
pub(crate) fn lex_rust(source: &str) -> LexedFile {
    let chars: Vec<char> = source.chars().collect();
    let mut lexer = Lexer {
        chars: &chars,
        idx: 0,
        line: 1,
    };
    let mut tokens = lexer.tokenize_all();
    let cfg_test_spans = tag_cfg_test_scopes(&mut tokens);
    LexedFile {
        tokens,
        cfg_test_spans,
    }
}

/// Finds the inclusive closing `]` index for an attribute starting at `hash_idx` (`#` or `#!`).
pub(crate) fn find_attr_end(tokens: &[Token], hash_idx: usize) -> Option<usize> {
    let first = &tokens.get(hash_idx)?.kind;
    if !matches!(first, TokenKind::AttrHash | TokenKind::AttrHashBang) {
        return None;
    }
    let mut i = hash_idx + 1;
    while matches!(tokens.get(i).map(|t| &t.kind), Some(TokenKind::Comment(_))) {
        i += 1;
    }
    if tokens.get(i).map(|t| &t.kind) != Some(&TokenKind::Punct('[')) {
        return None;
    }
    let mut depth = 0_usize;
    for (off, t) in tokens.get(i..)?.iter().enumerate() {
        match t.kind {
            TokenKind::Punct('[') => depth += 1,
            TokenKind::Punct(']') if depth <= 1 => return Some(i + off),
            TokenKind::Punct(']') => depth -= 1,
            _ => {}
        }
    }
    None
}

fn is_cfg_test_attr(inner: &[Token]) -> bool {
    let c: Vec<&TokenKind> = inner
        .iter()
        .map(|t| &t.kind)
        .filter(|k| !matches!(k, TokenKind::Comment(_)))
        .collect();
    if !matches!(c.first(), Some(TokenKind::Ident(s)) if s == "cfg")
        || c.get(1) != Some(&&TokenKind::Punct('('))
        || c.last() != Some(&&TokenKind::Punct(')'))
    {
        return false;
    }
    let body = c.get(2..c.len().saturating_sub(1)).unwrap_or_default();
    if matches!(body, [TokenKind::Ident(t)] if t == "test") {
        return true;
    }
    let mut p = 0_usize;
    matches!(body.first(), Some(TokenKind::Ident(a)) if a == "all")
        && body.get(1) == Some(&&TokenKind::Punct('('))
        && body.iter().skip(2).any(|k| {
            p = match k {
                TokenKind::Punct('(') => p + 1,
                TokenKind::Punct(')') => p.saturating_sub(1),
                _ => p,
            };
            matches!(k, TokenKind::Ident(id) if id == "test") && p == 0
        })
}

fn step_scope(
    sc: &mut CfgScope,
    k: &TokenKind,
    ln: usize,
    d: &mut [usize; 3],
    spans: &mut Vec<(usize, usize)>,
) {
    match k {
        TokenKind::Punct('{') => {
            d[0] += 1;
            if let CfgScope::Pending(s, b) = *sc
                && d[0] == b + 1
            {
                *sc = CfgScope::Braced(s, b);
            }
        }
        TokenKind::Punct('}') => {
            d[0] = d[0].saturating_sub(1);
            let done = match *sc {
                CfgScope::Braced(s, t) if d[0] == t => Some(s),
                CfgScope::Inner(s, t) if d[0] < t => Some(s),
                _ => None,
            };
            if let Some(s) = done {
                spans.push((s, ln));
                *sc = CfgScope::Inactive;
            }
        }
        TokenKind::Punct('[') => d[1] += 1,
        TokenKind::Punct(']') => d[1] = d[1].saturating_sub(1),
        TokenKind::Punct('(') => d[2] += 1,
        TokenKind::Punct(')') => d[2] = d[2].saturating_sub(1),
        TokenKind::Punct(';') if d[1] == 0 && d[2] == 0 => {
            if let CfgScope::Pending(s, b) = *sc
                && d[0] == b
            {
                spans.push((s, ln));
                *sc = CfgScope::Inactive;
            }
        }
        _ => {}
    }
}

fn tag_cfg_test_scopes(tokens: &mut [Token]) -> Vec<(usize, usize)> {
    let (mut spans, mut sc, mut i, mut d) = (Vec::new(), CfgScope::Inactive, 0_usize, [0_usize; 3]);
    while i < tokens.len() {
        if sc == CfgScope::Inactive
            && let Some(end) = find_attr_end(tokens, i)
            && is_cfg_test_attr(tokens.get(i + 2..end).unwrap_or_default())
        {
            let (inner, s) = tokens
                .get(i)
                .map_or((false, 1), |t| (t.kind == TokenKind::AttrHashBang, t.line));
            for t in tokens.get_mut(i..=end).into_iter().flatten() {
                t.in_cfg_test = true;
            }
            sc = if inner {
                CfgScope::Inner(s, d[0])
            } else {
                CfgScope::Pending(s, d[0])
            };
            i = end + 1;
            continue;
        }
        let Some(t) = tokens.get_mut(i) else { break };
        t.in_cfg_test = sc != CfgScope::Inactive;
        let (k, ln) = (t.kind.clone(), t.line);
        step_scope(&mut sc, &k, ln, &mut d, &mut spans);
        i += 1;
    }
    if let CfgScope::Inner(s, _) | CfgScope::Braced(s, _) | CfgScope::Pending(s, _) = sc {
        spans.push((s, tokens.last().map_or(s, |t| t.line)));
    }
    spans
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    fn idents(source: &str) -> Vec<(String, bool)> {
        lex_rust(source)
            .tokens
            .into_iter()
            .filter_map(|t| match t.kind {
                TokenKind::Ident(s) => Some((s, t.in_cfg_test)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn lexer_catches_unsafe_after_quote_inside_nested_block_comments() {
        let src = r#"/* " */ unsafe { bad(); } /* outer /* " */ still */ unsafe { bad2(); }"#;
        let found: Vec<String> = idents(src).into_iter().map(|(s, _)| s).collect();
        assert_eq!(found.iter().filter(|s| s.as_str() == "unsafe").count(), 2);
    }

    #[test]
    fn lexer_catches_unsafe_after_raw_string_and_byte_raw_string_with_quotes() {
        let src = "const A: &str = r#\"\"\"#; unsafe { bad(); }\nconst B: &[u8] = br##\" \" # \"##; unsafe { bad2(); }";
        let found: Vec<String> = idents(src).into_iter().map(|(s, _)| s).collect();
        assert_eq!(found.iter().filter(|s| s.as_str() == "unsafe").count(), 2);
    }

    #[test]
    fn lexer_handles_escaped_quotes_inside_strings_without_false_positive() {
        let src = r#"const S: &str = "escaped \" unsafe { fake(); } \" still inside";"#;
        let found: Vec<String> = idents(src).into_iter().map(|(s, _)| s).collect();
        assert!(!found.iter().any(|s| s == "unsafe"), "found: {found:?}");
    }

    #[test]
    fn lexer_catches_unsafe_after_quote_char_literal_and_preserves_lifetimes() {
        let src = "fn f<'a>(s: &'a str) -> char { let _ = b'\"'; let _ = '\\''; let q = '\"'; unsafe { bad(); } q }";
        let found: Vec<String> = idents(src).into_iter().map(|(s, _)| s).collect();
        assert!(found.iter().any(|s| s == "unsafe"));
    }

    #[test]
    fn lexer_cfg_test_scope_is_non_sticky_for_braced_and_semicolon_items() {
        let src = r#"
#[cfg(test)]
fn t() { std::fs::read("ok"); }

fn prod_after_fn() { std::fs::read("bad"); }

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;

fn prod_after_mod() { std::net::TcpStream::connect("127.0.0.1:80"); }

#[cfg(not(test))]
fn prod_not_test() { std::process::exit(1); }
"#;
        let tokens = idents(src);
        assert_eq!(tokens.iter().filter(|(s, t)| s == "fs" && *t).count(), 1);
        assert_eq!(tokens.iter().filter(|(s, t)| s == "fs" && !*t).count(), 1);
        assert_eq!(tokens.iter().filter(|(s, t)| s == "net" && !*t).count(), 1);
        assert_eq!(
            tokens.iter().filter(|(s, t)| s == "process" && !*t).count(),
            1
        );
    }
}
