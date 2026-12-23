use std::collections::HashSet;
use std::ops::Range;

use crate::{Error, ErrorCode};

const MAX_DEPTH: usize = 128;
const MAX_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null {
        span: Range<usize>,
    },
    Bool {
        value: bool,
        span: Range<usize>,
    },
    Integer {
        value: u64,
        span: Range<usize>,
    },
    String {
        value: String,
        span: Range<usize>,
    },
    Array {
        values: Vec<JsonValue>,
        span: Range<usize>,
    },
    Object {
        entries: Vec<(String, JsonValue)>,
        span: Range<usize>,
    },
}

impl JsonValue {
    pub fn span(&self) -> Range<usize> {
        match self {
            Self::Null { span }
            | Self::Bool { span, .. }
            | Self::Integer { span, .. }
            | Self::String { span, .. }
            | Self::Array { span, .. }
            | Self::Object { span, .. } => span.clone(),
        }
    }

    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object { entries, .. } => Some(entries),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array { values, .. } => Some(values),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String { value, .. } => Some(value),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Integer { value, .. } => Some(*value),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null { .. })
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?
            .iter()
            .find_map(|(name, value)| (name == key).then_some(value))
    }
}

pub fn parse_strict(input: &[u8]) -> Result<JsonValue, Error> {
    let text = std::str::from_utf8(input)
        .map_err(|_| Error::new(ErrorCode::BadEncoding, "input is not UTF-8"))?;
    let mut parser = Parser { text, pos: 0 };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != text.len() {
        return Err(Error::new(
            ErrorCode::BadEncoding,
            "trailing data after JSON value",
        ));
    }
    Ok(value)
}

pub fn serialize(value: &JsonValue) -> Vec<u8> {
    let mut out = Vec::new();
    write_value(value, &mut out);
    out
}

pub fn is_canonical(input: &[u8], value: &JsonValue) -> bool {
    input
        .get(value.span())
        .is_some_and(|raw| raw == serialize(value).as_slice())
}

fn bad(message: &'static str) -> Error {
    Error::new(ErrorCode::BadEncoding, message)
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self
            .text
            .as_bytes()
            .get(self.pos)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        {
            self.pos += 1;
        }
    }

    fn byte(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, Error> {
        if depth >= MAX_DEPTH {
            return Err(bad("JSON nesting is too deep"));
        }
        let start = self.pos;
        match self.byte().ok_or_else(|| bad("unexpected end of input"))? {
            b'{' => self.parse_object(depth, start),
            b'[' => self.parse_array(depth, start),
            b'"' => {
                let value = self.parse_string()?;
                Ok(JsonValue::String {
                    value,
                    span: start..self.pos,
                })
            }
            b'0'..=b'9' => self.parse_number(start),
            b't' => {
                self.literal("true")?;
                Ok(JsonValue::Bool {
                    value: true,
                    span: start..self.pos,
                })
            }
            b'f' => {
                self.literal("false")?;
                Ok(JsonValue::Bool {
                    value: false,
                    span: start..self.pos,
                })
            }
            b'n' => {
                self.literal("null")?;
                Ok(JsonValue::Null {
                    span: start..self.pos,
                })
            }
            _ => Err(bad("unsupported or invalid JSON value")),
        }
    }

    fn parse_object(&mut self, depth: usize, start: usize) -> Result<JsonValue, Error> {
        self.pos += 1;
        self.skip_ws();
        let mut entries = Vec::new();
        let mut names = HashSet::new();
        if self.byte() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object {
                entries,
                span: start..self.pos,
            });
        }
        loop {
            self.skip_ws();
            if self.byte() != Some(b'"') {
                return Err(bad("object key is not a string"));
            }
            let key = self.parse_string()?;
            if !names.insert(key.clone()) {
                return Err(bad("duplicate object key"));
            }
            self.skip_ws();
            if self.byte() != Some(b':') {
                return Err(bad("object key lacks a colon"));
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.parse_value(depth + 1)?;
            entries.push((key, value));
            self.skip_ws();
            match self.byte() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object {
                        entries,
                        span: start..self.pos,
                    });
                }
                _ => return Err(bad("object lacks comma or closing brace")),
            }
        }
    }

    fn parse_array(&mut self, depth: usize, start: usize) -> Result<JsonValue, Error> {
        self.pos += 1;
        self.skip_ws();
        let mut values = Vec::new();
        if self.byte() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array {
                values,
                span: start..self.pos,
            });
        }
        loop {
            let value = self.parse_value(depth + 1)?;
            values.push(value);
            self.skip_ws();
            match self.byte() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array {
                        values,
                        span: start..self.pos,
                    });
                }
                _ => return Err(bad("array lacks comma or closing bracket")),
            }
        }
    }

    fn parse_number(&mut self, start: usize) -> Result<JsonValue, Error> {
        if self.byte() == Some(b'0')
            && self
                .text
                .as_bytes()
                .get(self.pos + 1)
                .is_some_and(|byte| byte.is_ascii_digit())
        {
            return Err(bad("integer has a leading zero"));
        }
        let mut value = 0u64;
        while let Some(byte @ b'0'..=b'9') = self.byte() {
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(byte - b'0')))
                .ok_or_else(|| bad("integer overflows"))?;
            self.pos += 1;
        }
        if value > MAX_INTEGER {
            return Err(bad("integer exceeds the exact JSON range"));
        }
        if matches!(self.byte(), Some(b'.' | b'e' | b'E')) {
            return Err(bad("non-integer numbers are rejected"));
        }
        Ok(JsonValue::Integer {
            value,
            span: start..self.pos,
        })
    }

    fn parse_string(&mut self) -> Result<String, Error> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = self.byte().ok_or_else(|| bad("unterminated string"))?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let escaped = self.byte().ok_or_else(|| bad("unterminated escape"))?;
                    self.pos += 1;
                    match escaped {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.parse_unicode_escape()?),
                        _ => return Err(bad("invalid string escape")),
                    }
                }
                0x00..=0x1f => return Err(bad("unescaped control character in string")),
                _ => {
                    let ch = self.text[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| bad("invalid UTF-8 boundary in string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn parse_unicode_escape(&mut self) -> Result<char, Error> {
        let first = self.hex4()?;
        let scalar = if (0xd800..0xdc00).contains(&first) {
            if self.text.as_bytes()[self.pos..].get(..2) != Some(b"\\u") {
                return Err(bad("unpaired high surrogate"));
            }
            self.pos += 2;
            let second = self.hex4()?;
            if !(0xdc00..0xe000).contains(&second) {
                return Err(bad("high surrogate is not followed by a low surrogate"));
            }
            0x1_0000 + (((first - 0xd800) as u32) << 10) + (second - 0xdc00) as u32
        } else if (0xdc00..0xe000).contains(&first) {
            return Err(bad("unpaired low surrogate"));
        } else {
            first as u32
        };
        char::from_u32(scalar).ok_or_else(|| bad("invalid Unicode scalar"))
    }

    fn hex4(&mut self) -> Result<u16, Error> {
        let end = self.pos + 4;
        let digits = self
            .text
            .get(self.pos..end)
            .ok_or_else(|| bad("truncated Unicode escape"))?;
        // from_str_radix would also accept a leading plus sign.
        if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(bad("invalid hexadecimal Unicode escape"));
        }
        let value = u16::from_str_radix(digits, 16)
            .map_err(|_| bad("invalid hexadecimal Unicode escape"))?;
        self.pos = end;
        Ok(value)
    }

    fn literal(&mut self, literal: &str) -> Result<(), Error> {
        if self.text[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(bad("invalid literal"))
        }
    }
}

fn write_value(value: &JsonValue, out: &mut Vec<u8>) {
    match value {
        JsonValue::Null { .. } => out.extend_from_slice(b"null"),
        JsonValue::Bool { value, .. } => {
            out.extend_from_slice(if *value { b"true" } else { b"false" })
        }
        JsonValue::Integer { value, .. } => out.extend_from_slice(value.to_string().as_bytes()),
        JsonValue::String { value, .. } => write_string(value, out),
        JsonValue::Array { values, .. } => {
            out.push(b'[');
            for (index, child) in values.iter().enumerate() {
                if index != 0 {
                    out.push(b',');
                }
                write_value(child, out);
            }
            out.push(b']');
        }
        JsonValue::Object { entries, .. } => {
            let mut sorted: Vec<_> = entries.iter().collect();
            sorted.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
            out.push(b'{');
            for (index, (key, child)) in sorted.iter().enumerate() {
                if index != 0 {
                    out.push(b',');
                }
                write_string(key, out);
                out.push(b':');
                write_value(child, out);
            }
            out.push(b'}');
        }
    }
}

fn write_string(value: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in value.chars() {
        match ch {
            '"' => out.extend_from_slice(br#"\""#),
            '\\' => out.extend_from_slice(br#"\\"#),
            '\u{0008}' => out.extend_from_slice(br#"\b"#),
            '\u{0009}' => out.extend_from_slice(br#"\t"#),
            '\u{000a}' => out.extend_from_slice(br#"\n"#),
            '\u{000c}' => out.extend_from_slice(br#"\f"#),
            '\u{000d}' => out.extend_from_slice(br#"\r"#),
            ch if ch <= '\u{001f}' => {
                out.extend_from_slice(format!("\\u{:04x}", ch as u32).as_bytes());
            }
            ch => {
                let mut bytes = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut bytes).as_bytes());
            }
        }
    }
    out.push(b'"');
}
