#[derive(Debug, Clone, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    pub fn kind(&self) -> &'static str {
        match self {
            J::Null => "null",
            J::Bool(_) => "bool",
            J::Num(_) => "number",
            J::Str(_) => "string",
            J::Arr(_) => "array",
            J::Obj(_) => "object",
        }
    }

    pub fn str(s: &str) -> J {
        J::Str(s.to_string())
    }

    pub fn int(n: i64) -> J {
        J::Num(n.to_string())
    }
}

pub fn quote_char(c: u8) -> String {
    match c {
        b'\'' => "'\\''".to_string(),
        b'"' => "'\"'".to_string(),
        0x07 => "'\\a'".to_string(),
        0x08 => "'\\b'".to_string(),
        0x0c => "'\\f'".to_string(),
        b'\n' => "'\\n'".to_string(),
        b'\r' => "'\\r'".to_string(),
        b'\t' => "'\\t'".to_string(),
        0x0b => "'\\v'".to_string(),
        b'\\' => "'\\\\'".to_string(),
        c if c < 0x20 || c == 0x7f => format!("'\\x{c:02x}'"),
        c if (0x80..=0xa0).contains(&c) || c == 0xad => format!("'\\u{c:04x}'"),
        c => format!("'{}'", char::from(c)),
    }
}

fn syntax(c: u8, ctx: &str) -> String {
    format!("invalid character {} {ctx}", quote_char(c))
}

const EOF: &str = "unexpected end of JSON input";

struct Scan<'a> {
    b: &'a [u8],
    i: usize,
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

impl Scan<'_> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && is_space(self.b[self.i]) {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn value(&mut self, ctx: &str) -> Result<J, String> {
        self.skip_ws();
        let c = self.peek().ok_or(EOF)?;
        match c {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => self.string().map(J::Str),
            b'-' | b'0'..=b'9' => self.number(),
            b't' => self.literal("true", J::Bool(true)),
            b'f' => self.literal("false", J::Bool(false)),
            b'n' => self.literal("null", J::Null),
            _ => Err(syntax(c, ctx)),
        }
    }

    fn literal(&mut self, word: &str, v: J) -> Result<J, String> {
        let w = word.as_bytes();
        self.i += 1;
        for &want in &w[1..] {
            let c = self.peek().ok_or(EOF)?;
            if c != want {
                return Err(syntax(
                    c,
                    &format!("in literal {word} (expecting {})", quote_char(want)),
                ));
            }
            self.i += 1;
        }
        Ok(v)
    }

    fn digits(&mut self) -> usize {
        let s = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
        self.i - s
    }

    fn number(&mut self) -> Result<J, String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
            let c = self.peek().ok_or(EOF)?;
            if !c.is_ascii_digit() {
                return Err(syntax(c, "in numeric literal"));
            }
        }
        if self.peek() == Some(b'0') {
            self.i += 1;
        } else {
            self.digits();
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            let c = self.peek().ok_or(EOF)?;
            if !c.is_ascii_digit() {
                return Err(syntax(c, "after decimal point in numeric literal"));
            }
            self.digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            let c = self.peek().ok_or(EOF)?;
            if !c.is_ascii_digit() {
                return Err(syntax(c, "in exponent of numeric literal"));
            }
            self.digits();
        }
        Ok(J::Num(
            String::from_utf8_lossy(&self.b[start..self.i]).into_owned(),
        ))
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let mut v = 0u32;
        for _ in 0..4 {
            let c = self.peek().ok_or(EOF)?;
            let d = (c as char)
                .to_digit(16)
                .ok_or_else(|| syntax(c, "in \\u hexadecimal character escape"))?;
            v = v * 16 + d;
            self.i += 1;
        }
        Ok(v)
    }

    fn string(&mut self) -> Result<String, String> {
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = self.peek().ok_or(EOF)?;
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(String::from_utf8_lossy(&out).into_owned());
                }
                b'\\' => {
                    self.i += 1;
                    let e = self.peek().ok_or(EOF)?;
                    self.i += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xd800..0xdc00).contains(&hi)
                                && self.b.get(self.i..self.i + 2) == Some(b"\\u")
                            {
                                let save = self.i;
                                self.i += 2;
                                let lo = self.hex4()?;
                                if (0xdc00..0xe000).contains(&lo) {
                                    0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
                                } else {
                                    self.i = save;
                                    0xfffd
                                }
                            } else {
                                hi
                            };
                            char::from_u32(cp).unwrap_or('\u{fffd}')
                        }
                        _ => return Err(syntax(e, "in string escape code")),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                c if c < 0x20 => return Err(syntax(c, "in string literal")),
                c => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
    }

    fn object(&mut self) -> Result<J, String> {
        self.i += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(J::Obj(items));
        }
        loop {
            self.skip_ws();
            let c = self.peek().ok_or(EOF)?;
            if c != b'"' {
                return Err(syntax(c, "looking for beginning of object key string"));
            }
            let k = self.string()?;
            self.skip_ws();
            let c = self.peek().ok_or(EOF)?;
            if c != b':' {
                return Err(syntax(c, "after object key"));
            }
            self.i += 1;
            let v = self.value("looking for beginning of value")?;
            items.push((k, v));
            self.skip_ws();
            match self.peek().ok_or(EOF)? {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Ok(J::Obj(items));
                }
                c => return Err(syntax(c, "after object key:value pair")),
            }
        }
    }

    fn array(&mut self) -> Result<J, String> {
        self.i += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(J::Arr(items));
        }
        loop {
            items.push(self.value("looking for beginning of value")?);
            self.skip_ws();
            match self.peek().ok_or(EOF)? {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Ok(J::Arr(items));
                }
                c => return Err(syntax(c, "after array element")),
            }
        }
    }
}

pub fn parse(input: &[u8]) -> Result<J, String> {
    let mut s = Scan { b: input, i: 0 };
    let v = s.value("looking for beginning of value")?;
    s.skip_ws();
    if let Some(c) = s.peek() {
        return Err(syntax(c, "after top-level value"));
    }
    Ok(v)
}

pub fn parse_prefix(input: &[u8]) -> Result<(J, usize), String> {
    let mut s = Scan { b: input, i: 0 };
    let v = s.value("looking for beginning of value")?;
    Ok((v, s.i))
}

fn escape(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write(v: &J, depth: usize, out: &mut String) {
    let pad = |n: usize, out: &mut String| {
        out.push('\n');
        for _ in 0..n {
            out.push_str("  ");
        }
    };
    match v {
        J::Null => out.push_str("null"),
        J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        J::Num(n) => out.push_str(n),
        J::Str(s) => escape(s, out),
        J::Arr(a) if a.is_empty() => out.push_str("[]"),
        J::Obj(o) if o.is_empty() => out.push_str("{}"),
        J::Arr(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                pad(depth + 1, out);
                write(x, depth + 1, out);
            }
            pad(depth, out);
            out.push(']');
        }
        J::Obj(o) => {
            out.push('{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                pad(depth + 1, out);
                escape(k, out);
                out.push_str(": ");
                write(x, depth + 1, out);
            }
            pad(depth, out);
            out.push('}');
        }
    }
}

pub fn to_indented(v: &J) -> String {
    let mut out = String::new();
    write(v, 0, &mut out);
    out.push('\n');
    out
}

pub fn to_compact(v: &J) -> String {
    let mut out = String::new();
    compact(v, &mut out);
    out
}

fn compact(v: &J, out: &mut String) {
    match v {
        J::Arr(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                compact(x, out);
            }
            out.push(']');
        }
        J::Obj(o) => {
            out.push('{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                escape(k, out);
                out.push(':');
                compact(x, out);
            }
            out.push('}');
        }
        other => write(other, 0, out),
    }
}

impl From<&serde_json::Value> for J {
    fn from(v: &serde_json::Value) -> Self {
        match v {
            serde_json::Value::Null => J::Null,
            serde_json::Value::Bool(b) => J::Bool(*b),
            serde_json::Value::Number(n) => J::Num(n.to_string()),
            serde_json::Value::String(s) => J::Str(s.clone()),
            serde_json::Value::Array(a) => J::Arr(a.iter().map(J::from).collect()),
            serde_json::Value::Object(o) => {
                J::Obj(o.iter().map(|(k, x)| (k.clone(), J::from(x))).collect())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syntax_errors_read_like_go() {
        let e = |s: &str| parse(s.as_bytes()).unwrap_err();
        assert_eq!(
            e(r#"{"a":1} x"#),
            "invalid character 'x' after top-level value"
        );
        assert_eq!(e(r#"{"a":1"#), "unexpected end of JSON input");
        assert_eq!(
            e(r#"{a:1}"#),
            "invalid character 'a' looking for beginning of object key string"
        );
        assert_eq!(e(r#"{"a" 1}"#), "invalid character '1' after object key");
        assert_eq!(
            e(r#"{"a":1 "b":2}"#),
            "invalid character '\"' after object key:value pair"
        );
        assert_eq!(e("[1 2]"), "invalid character '2' after array element");
        assert_eq!(
            e("[tru]"),
            "invalid character ']' in literal true (expecting 'e')"
        );
        assert_eq!(e("[-x]"), "invalid character 'x' in numeric literal");
        assert_eq!(
            e("[1.]"),
            "invalid character ']' after decimal point in numeric literal"
        );
        assert_eq!(e("[01]"), "invalid character '1' after array element");
        assert_eq!(
            e("{\"a\":\"\x01\"}"),
            "invalid character '\\x01' in string literal"
        );
        assert_eq!(
            e(r#"{"a":"\q"}"#),
            "invalid character 'q' in string escape code"
        );
        assert_eq!(
            e("[,]"),
            "invalid character ',' looking for beginning of value"
        );
    }

    #[test]
    fn encoding_indents_and_escapes_like_go() {
        let v = J::Obj(vec![
            ("a".into(), J::Arr(vec![J::int(1), J::str("<&>\u{8}")])),
            ("b".into(), J::Arr(vec![])),
            ("c".into(), J::Obj(vec![])),
        ]);
        assert_eq!(
            to_indented(&v),
            "{\n  \"a\": [\n    1,\n    \"\\u003c\\u0026\\u003e\\b\"\n  ],\n  \"b\": [],\n  \"c\": {}\n}\n"
        );
        assert_eq!(
            to_compact(&v),
            "{\"a\":[1,\"\\u003c\\u0026\\u003e\\b\"],\"b\":[],\"c\":{}}"
        );
    }
}
