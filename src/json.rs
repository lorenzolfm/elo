use std::fmt::Write;

pub(crate) const DEPTH_MAX: usize = 512;

const FLOAT_MANTISSA_DECIMALS: usize = 15;

const FLOAT_FIXED_EXPONENT_MIN: i32 = -4;

const FLOAT_FIXED_EXPONENT_MAX: i32 = 15;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Number(String);

impl Number {
    pub(crate) fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HexArray(String);

#[derive(Clone, Copy, Debug)]
pub(crate) struct ReplyFrame<'a> {
    pub(crate) prefix: &'a str,
    pub(crate) middle: &'a str,
    pub(crate) id_json: &'a str,
    pub(crate) suffix: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Encoded(String);

impl Encoded {
    pub(crate) fn value_reply(
        frame: ReplyFrame<'_>,
        value: &Value,
        bytes_max: usize,
    ) -> Result<Self, std::fmt::Error> {
        Self::streamed_reply(frame, bytes_max, |out| value.write_to(out))
    }

    pub(crate) fn streamed_reply<E: From<std::fmt::Error>>(
        frame: ReplyFrame<'_>,
        bytes_max: usize,
        write_body: impl FnOnce(&mut Writer) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut out = Writer::new(bytes_max);
        out.write_str(frame.prefix)?;
        write_body(&mut out)?;
        out.write_str(frame.middle)?;
        out.write_str(frame.id_json)?;
        out.write_str(frame.suffix)?;
        let text = out.into_string();
        assert!(!text.is_empty());
        assert!(text.len() <= bytes_max);
        Ok(Self(text))
    }

    pub(crate) fn from_value(value: &Value, bytes_max: usize) -> Result<Self, std::fmt::Error> {
        let mut out = Writer::new(bytes_max);
        value.write_to(&mut out)?;
        let text = out.into_string();
        assert!(!text.is_empty());
        assert!(text.len() <= bytes_max);
        Ok(Self(text))
    }

    pub(crate) fn hex_reply(
        frame: ReplyFrame<'_>,
        bytes: &[u8],
        bytes_max: usize,
    ) -> Result<Self, std::fmt::Error> {
        let hex_len = bytes.len().checked_mul(2).ok_or(std::fmt::Error)?;
        let total = frame
            .prefix
            .len()
            .checked_add(1)
            .and_then(|len| len.checked_add(hex_len))
            .and_then(|len| len.checked_add(1))
            .and_then(|len| len.checked_add(frame.middle.len()))
            .and_then(|len| len.checked_add(frame.id_json.len()))
            .and_then(|len| len.checked_add(frame.suffix.len()))
            .ok_or(std::fmt::Error)?;
        if total > bytes_max {
            return Err(std::fmt::Error);
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(frame.prefix.as_bytes());
        out.push(b'"');
        append_hex(&mut out, bytes);
        out.push(b'"');
        out.extend_from_slice(frame.middle.as_bytes());
        out.extend_from_slice(frame.id_json.as_bytes());
        out.extend_from_slice(frame.suffix.as_bytes());
        assert_eq!(out.len(), total);
        assert!(!out.is_empty());
        assert!(out.len() <= bytes_max);
        Ok(Self(
            String::from_utf8(out).expect("hexadecimal reply is UTF-8"),
        ))
    }

    #[cfg(test)]
    pub(crate) fn as_str(&self) -> &str {
        assert!(!self.0.is_empty());
        &self.0
    }

    pub(crate) fn len(&self) -> usize {
        assert!(!self.0.is_empty());
        self.0.len()
    }

    pub(crate) fn into_string(self) -> String {
        assert!(!self.0.is_empty());
        self.0
    }

    pub(crate) fn write_to(&self, out: &mut Writer) -> std::fmt::Result {
        assert!(!self.0.is_empty());
        out.write_str(&self.0)
    }
}

fn trim_fraction(text: &str) -> &str {
    if text.contains('.') {
        text.trim_end_matches('0').trim_end_matches('.')
    } else {
        text
    }
}

fn append_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let start = out.len();
    out.resize(start + bytes.len() * 2, 0);
    let (pairs, remainder) = out[start..].as_chunks_mut::<2>();
    assert!(remainder.is_empty());
    assert_eq!(pairs.len(), bytes.len());
    for (&byte, pair) in bytes.iter().zip(pairs) {
        pair[0] = DIGITS[usize::from(byte >> 4)];
        pair[1] = DIGITS[usize::from(byte & 0x0f)];
    }
}

fn append_hex_reversed(out: &mut Vec<u8>, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let start = out.len();
    let hex_len = bytes
        .len()
        .checked_mul(2)
        .expect("hex output length overflow");
    let end = start
        .checked_add(hex_len)
        .expect("hex output capacity overflow");
    out.resize(end, 0);
    let (pairs, remainder) = out[start..].as_chunks_mut::<2>();
    assert!(remainder.is_empty());
    assert_eq!(pairs.len(), bytes.len());
    for (&byte, pair) in bytes.iter().rev().zip(pairs) {
        pair[0] = DIGITS[usize::from(byte >> 4)];
        pair[1] = DIGITS[usize::from(byte & 0x0f)];
    }
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    append_hex(&mut out, bytes);
    String::from_utf8(out).expect("hexadecimal digits are ASCII")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Value>),
    HexArray(HexArray),
    Object(Vec<(String, Value)>),
}

impl Drop for Value {
    fn drop(&mut self) {
        let mut stack = Vec::new();
        match self {
            Value::Array(items) => stack.append(items),
            Value::Object(entries) => {
                for (_, value) in entries.drain(..) {
                    stack.push(value);
                }
            }
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::HexArray(_) => return,
        }
        while let Some(mut value) = stack.pop() {
            match &mut value {
                Value::Array(items) => stack.append(items),
                Value::Object(entries) => {
                    for (_, child) in entries.drain(..) {
                        stack.push(child);
                    }
                }
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::String(_)
                | Value::HexArray(_) => {}
            }
        }
    }
}

pub(crate) struct Writer {
    text: String,
    bytes_max: usize,
}

impl Writer {
    pub(crate) fn new(bytes_max: usize) -> Self {
        Self {
            text: String::new(),
            bytes_max,
        }
    }

    pub(crate) fn exact(bytes: usize) -> Self {
        Self {
            text: String::with_capacity(bytes),
            bytes_max: bytes,
        }
    }

    pub(crate) fn reserve(&mut self, additional: usize) -> std::fmt::Result {
        let len = self.text.len();
        if additional > self.bytes_max - len {
            return Err(std::fmt::Error);
        }
        let capacity = self.text.capacity();
        if len + additional > capacity {
            let target = (len + additional)
                .max(capacity.saturating_mul(2))
                .min(self.bytes_max);
            self.text.reserve_exact(target - len);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn as_str(&self) -> &str {
        &self.text
    }

    pub(crate) fn into_string(self) -> String {
        assert!(self.text.len() <= self.bytes_max);
        self.text
    }
}

impl std::fmt::Write for Writer {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        self.reserve(text.len())?;
        self.text.push_str(text);
        Ok(())
    }
}

enum WriteFrame<'a> {
    Array {
        items: &'a [Value],
        next: usize,
    },
    Object {
        entries: &'a [(String, Value)],
        next: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParseError {
    Utf8,
    Syntax,
    DepthExceeded,
}

impl Value {
    pub(crate) fn hex_array<'a>(items: impl ExactSizeIterator<Item = &'a [u8]>) -> Value {
        let mut out = Vec::with_capacity(2 + items.len() * 3);
        out.push(b'[');
        for (index, bytes) in items.enumerate() {
            if index > 0 {
                out.push(b',');
            }
            out.push(b'"');
            append_hex(&mut out, bytes);
            out.push(b'"');
        }
        out.push(b']');
        Value::HexArray(HexArray(
            String::from_utf8(out).expect("hex array is ASCII"),
        ))
    }

    pub(crate) fn reversed_hex_array<const N: usize>(
        count: usize,
        items: impl Iterator<Item = [u8; N]>,
    ) -> Value {
        let item_bytes = N
            .checked_mul(2)
            .and_then(|hex| hex.checked_add(2))
            .expect("hex array item length overflow");
        let capacity = count
            .checked_mul(item_bytes)
            .and_then(|bytes| bytes.checked_add(count.saturating_sub(1)))
            .and_then(|bytes| bytes.checked_add(2))
            .expect("hex array capacity overflow");
        let mut out = Vec::with_capacity(capacity);
        out.push(b'[');
        for (index, bytes) in items.enumerate() {
            assert!(index < count);
            if index > 0 {
                out.push(b',');
            }
            out.push(b'"');
            append_hex_reversed(&mut out, &bytes);
            out.push(b'"');
        }
        out.push(b']');
        assert_eq!(out.len(), capacity);
        assert_eq!(out.capacity(), capacity);
        Value::HexArray(HexArray(
            String::from_utf8(out).expect("hex array is ASCII"),
        ))
    }

    pub(crate) fn integer(value: i64) -> Value {
        Value::Number(Number(value.to_string()))
    }

    pub(crate) fn unsigned(value: u64) -> Value {
        Value::Number(Number(value.to_string()))
    }

    pub(crate) fn float(value: f64) -> Value {
        assert!(value.is_finite(), "{value}");
        let scientific = format!("{value:.FLOAT_MANTISSA_DECIMALS$e}");
        let (mantissa, exponent) = scientific
            .split_once('e')
            .expect("scientific notation has an exponent");
        let exponent: i32 = exponent.parse().expect("a float exponent fits in i32");
        let text = if exponent >= FLOAT_FIXED_EXPONENT_MIN
            && let Ok(decimals) = usize::try_from(FLOAT_FIXED_EXPONENT_MAX - exponent)
        {
            String::from(trim_fraction(&format!("{value:.decimals$}")))
        } else {
            format!("{}e{exponent:+03}", trim_fraction(mantissa))
        };
        Value::Number(Number(text))
    }

    pub(crate) fn btc_amount(satoshis: i64) -> Value {
        let negative = satoshis < 0;
        let magnitude = satoshis.unsigned_abs();
        let coin = crate::transaction::COIN.unsigned_abs();
        let whole = magnitude / coin;
        let frac = magnitude % coin;
        let text = if negative {
            format!("-{whole}.{frac:08}")
        } else {
            format!("{whole}.{frac:08}")
        };
        Value::Number(Number(text))
    }

    pub(crate) fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Number(number) => {
                let text = number.as_str();
                if text.contains(['.', 'e', 'E']) {
                    return None;
                }
                text.parse().ok()
            }
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Number(number) => {
                let text = number.as_str();
                assert!(!text.starts_with('+'));
                text.parse().ok()
            }
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(text) => Some(text.as_str()),
            _ => None,
        }
    }

    pub(crate) fn to_json(&self) -> String {
        let mut out = Writer::new(usize::MAX);
        self.write_to(&mut out).expect("unlimited JSON output");
        out.into_string()
    }

    pub(crate) fn write_to(&self, out: &mut Writer) -> std::fmt::Result {
        let mut stack: Vec<WriteFrame<'_>> = Vec::new();
        let mut current = Some(self);
        loop {
            if let Some(value) = current.take() {
                match value {
                    Value::Null => out.write_str("null")?,
                    Value::Bool(true) => out.write_str("true")?,
                    Value::Bool(false) => out.write_str("false")?,
                    Value::Number(number) => out.write_str(number.as_str())?,
                    Value::String(text) => write_escaped_string(text, out)?,
                    Value::HexArray(array) => out.write_str(&array.0)?,
                    Value::Array(items) => {
                        out.write_char('[')?;
                        stack.push(WriteFrame::Array { items, next: 0 });
                    }
                    Value::Object(entries) => {
                        out.write_char('{')?;
                        stack.push(WriteFrame::Object { entries, next: 0 });
                    }
                }
            } else {
                let Some(frame) = stack.last_mut() else {
                    break;
                };
                match frame {
                    WriteFrame::Array { items, next } => {
                        if let Some(item) = items.get(*next) {
                            if *next > 0 {
                                out.write_char(',')?;
                            }
                            *next += 1;
                            current = Some(item);
                        } else {
                            out.write_char(']')?;
                            stack.pop();
                        }
                    }
                    WriteFrame::Object { entries, next } => {
                        if let Some((key, value)) = entries.get(*next) {
                            if *next > 0 {
                                out.write_char(',')?;
                            }
                            *next += 1;
                            write_escaped_string(key, out)?;
                            out.write_char(':')?;
                            current = Some(value);
                        } else {
                            out.write_char('}')?;
                            stack.pop();
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn escaped_string_len(text: &str) -> usize {
    let mut len = 2usize;
    for &byte in text.as_bytes() {
        let byte_len = if byte >= 0x20 && byte != b'"' && byte != b'\\' && byte != 0x7f {
            1
        } else {
            match byte {
                b'"' | b'\\' | 0x08 | 0x0c | b'\n' | b'\r' | b'\t' => 2,
                _ => 6,
            }
        };
        len = len
            .checked_add(byte_len)
            .expect("escaped string length fits in usize");
    }
    assert!(len >= 2);
    len
}

pub(crate) fn write_escaped_string(text: &str, out: &mut Writer) -> std::fmt::Result {
    out.reserve(text.len() + 2)?;
    out.write_char('"')?;
    let mut start = 0;
    for (index, &byte) in text.as_bytes().iter().enumerate() {
        if byte >= 0x20 && byte != b'"' && byte != b'\\' && byte != 0x7f {
            continue;
        }
        out.write_str(&text[start..index])?;
        match byte {
            b'"' => out.write_str("\\\"")?,
            b'\\' => out.write_str("\\\\")?,
            0x08 => out.write_str("\\b")?,
            0x0c => out.write_str("\\f")?,
            b'\n' => out.write_str("\\n")?,
            b'\r' => out.write_str("\\r")?,
            b'\t' => out.write_str("\\t")?,
            _ => {
                write!(out, "\\u{byte:04x}")?;
            }
        }
        start = index + 1;
    }
    out.write_str(&text[start..])?;
    out.write_char('"')?;
    Ok(())
}

pub(crate) fn parse(input: &[u8]) -> Result<Value, ParseError> {
    let text = std::str::from_utf8(input).map_err(|_| ParseError::Utf8)?;
    let mut parser = Parser { rest: text };
    let value = parser.parse_value()?;
    parser.skip_whitespace();
    if !parser.rest.is_empty() {
        return Err(ParseError::Syntax);
    }
    Ok(value)
}

enum Frame {
    Array(Vec<Value>),
    Object {
        entries: Vec<(String, Value)>,
        key: String,
    },
}

struct Parser<'a> {
    rest: &'a str,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.rest.as_bytes().first().copied()
    }

    fn next_ascii(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        if !byte.is_ascii() {
            return None;
        }
        self.rest = &self.rest[1..];
        Some(byte)
    }

    fn skip_whitespace(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t', '\r', '\n']);
    }

    fn consume_digits(&mut self) {
        let count = self.rest.bytes().take_while(u8::is_ascii_digit).count();
        self.rest = &self.rest[count..];
    }

    fn parse_value(&mut self) -> Result<Value, ParseError> {
        let mut stack: Vec<Frame> = Vec::new();
        loop {
            self.skip_whitespace();
            let mut completed = match self.peek() {
                Some(b'[') => {
                    if stack.len() >= DEPTH_MAX {
                        return Err(ParseError::DepthExceeded);
                    }
                    self.rest = &self.rest[1..];
                    self.skip_whitespace();
                    if self.peek() == Some(b']') {
                        self.rest = &self.rest[1..];
                        Value::Array(Vec::new())
                    } else {
                        stack.push(Frame::Array(Vec::new()));
                        continue;
                    }
                }
                Some(b'{') => {
                    if stack.len() >= DEPTH_MAX {
                        return Err(ParseError::DepthExceeded);
                    }
                    self.rest = &self.rest[1..];
                    self.skip_whitespace();
                    if self.peek() == Some(b'}') {
                        self.rest = &self.rest[1..];
                        Value::Object(Vec::new())
                    } else {
                        let key = self.parse_string()?;
                        self.skip_whitespace();
                        if self.next_ascii() != Some(b':') {
                            return Err(ParseError::Syntax);
                        }
                        stack.push(Frame::Object {
                            entries: Vec::new(),
                            key,
                        });
                        continue;
                    }
                }
                Some(b'"') => Value::String(self.parse_string()?),
                Some(b't') => {
                    self.expect_literal("true")?;
                    Value::Bool(true)
                }
                Some(b'f') => {
                    self.expect_literal("false")?;
                    Value::Bool(false)
                }
                Some(b'n') => {
                    self.expect_literal("null")?;
                    Value::Null
                }
                Some(b'-' | b'0'..=b'9') => Value::Number(self.parse_number()?),
                _ => return Err(ParseError::Syntax),
            };

            loop {
                let Some(frame) = stack.pop() else {
                    return Ok(completed);
                };
                match frame {
                    Frame::Array(mut items) => {
                        items.push(completed);
                        self.skip_whitespace();
                        match self.next_ascii() {
                            Some(b',') => {
                                stack.push(Frame::Array(items));
                                break;
                            }
                            Some(b']') => {
                                completed = Value::Array(items);
                            }
                            _ => return Err(ParseError::Syntax),
                        }
                    }
                    Frame::Object { mut entries, key } => {
                        entries.push((key, completed));
                        self.skip_whitespace();
                        match self.next_ascii() {
                            Some(b',') => {
                                self.skip_whitespace();
                                let next_key = self.parse_string()?;
                                self.skip_whitespace();
                                if self.next_ascii() != Some(b':') {
                                    return Err(ParseError::Syntax);
                                }
                                stack.push(Frame::Object {
                                    entries,
                                    key: next_key,
                                });
                                break;
                            }
                            Some(b'}') => {
                                completed = Value::Object(entries);
                            }
                            _ => return Err(ParseError::Syntax),
                        }
                    }
                }
            }
        }
    }

    fn expect_literal(&mut self, literal: &str) -> Result<(), ParseError> {
        let rest = self.rest.strip_prefix(literal).ok_or(ParseError::Syntax)?;
        self.rest = rest;
        Ok(())
    }

    fn parse_string(&mut self) -> Result<String, ParseError> {
        let Some(after_open) = self.rest.strip_prefix('"') else {
            return Err(ParseError::Syntax);
        };
        self.rest = after_open;
        let mut out = String::new();
        loop {
            let Some(special) = self
                .rest
                .bytes()
                .position(|byte| byte == b'"' || byte == b'\\' || byte < 0x20)
            else {
                return Err(ParseError::Syntax);
            };
            let (plain, tail) = self.rest.split_at(special);
            out.push_str(plain);
            let byte = tail.as_bytes()[0];
            self.rest = &tail[1..];
            match byte {
                b'"' => return Ok(out),
                b'\\' => self.parse_escape(&mut out)?,
                _ => return Err(ParseError::Syntax),
            }
        }
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), ParseError> {
        match self.next_ascii() {
            Some(b'"') => out.push('"'),
            Some(b'\\') => out.push('\\'),
            Some(b'/') => out.push('/'),
            Some(b'b') => out.push('\u{0008}'),
            Some(b'f') => out.push('\u{000c}'),
            Some(b'n') => out.push('\n'),
            Some(b'r') => out.push('\r'),
            Some(b't') => out.push('\t'),
            Some(b'u') => {
                let first = self.parse_hex4()?;
                let code_point = if (0xd800..=0xdbff).contains(&first) {
                    if self.next_ascii() != Some(b'\\') || self.next_ascii() != Some(b'u') {
                        return Err(ParseError::Syntax);
                    }
                    let second = self.parse_hex4()?;
                    if !(0xdc00..=0xdfff).contains(&second) {
                        return Err(ParseError::Syntax);
                    }
                    0x10000_u32 + (u32::from(first - 0xd800) << 10) + u32::from(second - 0xdc00)
                } else if (0xdc00..=0xdfff).contains(&first) {
                    return Err(ParseError::Syntax);
                } else {
                    u32::from(first)
                };
                let ch = {
                    assert!(code_point <= 0x10_ffff);
                    char::from_u32(code_point)
                        .expect("surrogate-checked BMP or astral code point is a valid char")
                };
                out.push(ch);
            }
            _ => return Err(ParseError::Syntax),
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, ParseError> {
        let mut value = 0_u16;
        for _ in 0..4 {
            let byte = self.next_ascii().ok_or(ParseError::Syntax)?;
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(ParseError::Syntax),
            };
            value = (value << 4) + u16::from(digit);
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<Number, ParseError> {
        let start = self.rest;
        if let Some(after_minus) = self.rest.strip_prefix('-') {
            self.rest = after_minus;
        }
        match self.next_ascii() {
            Some(b'0') => {}
            Some(b'1'..=b'9') => self.consume_digits(),
            _ => return Err(ParseError::Syntax),
        }
        if let Some(after_dot) = self.rest.strip_prefix('.') {
            self.rest = after_dot;
            if !matches!(self.next_ascii(), Some(b'0'..=b'9')) {
                return Err(ParseError::Syntax);
            }
            self.consume_digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.rest = &self.rest[1..];
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.rest = &self.rest[1..];
            }
            if !matches!(self.next_ascii(), Some(b'0'..=b'9')) {
                return Err(ParseError::Syntax);
            }
            self.consume_digits();
        }
        let consumed = start.len() - self.rest.len();
        assert!(consumed > 0);
        Ok(Number(start[..consumed].to_owned()))
    }
}

#[cfg(test)]
mod tests {
    const PASS1: &str = concat!(
        "[\n",
        "    \"JSON Test Pattern pass1\",\n",
        "    {\"object with 1 member\":[\"array with 1 element\"]},\n",
        "    {},\n",
        "    [],\n",
        "    -42,\n",
        "    true,\n",
        "    false,\n",
        "    null,\n",
        "    {\n",
        "        \"integer\": 1234567890,\n",
        "        \"real\": -9876.543210,\n",
        "        \"e\": 0.123456789e-12,\n",
        "        \"E\": 1.234567890E+34,\n",
        "        \"\":  23456789012E66,\n",
        "        \"zero\": 0,\n",
        "        \"one\": 1,\n",
        "        \"space\": \" \",\n",
        "        \"quote\": \"\\\"\",\n",
        "        \"backslash\": \"\\\\\",\n",
        "        \"controls\": \"\\b\\f\\n\\r\\t\",\n",
        "        \"slash\": \"/ & \\/\",\n",
        "        \"alpha\": \"abcdefghijklmnopqrstuvwyz\",\n",
        "        \"ALPHA\": \"ABCDEFGHIJKLMNOPQRSTUVWYZ\",\n",
        "        \"digit\": \"0123456789\",\n",
        "        \"0123456789\": \"digit\",\n",
        "        \"special\": \"`1~!@#$%^&*()_+-={':[,]}|;.</>?\",\n",
        "        \"hex\": \"\\u0123\\u4567\\u89AB\\uCDEF\\uabcd\\uef4A\",\n",
        "        \"true\": true,\n",
        "        \"false\": false,\n",
        "        \"null\": null,\n",
        "        \"array\":[  ],\n",
        "        \"object\":{  },\n",
        "        \"address\": \"50 St. James Street\",\n",
        "        \"url\": \"http://www.JSON.org/\",\n",
        "        \"comment\": \"// /* <!-- --\",\n",
        "        \"# -- --> */\": \" \",\n",
        "        \" s p a c e d \" :[1,2 , 3\n\n,\n\n4 , 5        ,          6           ,7        ],\"compact\":[1,2,3,4,5,6,7],\n",
        "        \"jsontext\": \"{\\\"object with 1 member\\\":[\\\"array with 1 element\\\"]}\",\n",
        "        \"quotes\": \"&#34; \\u0022 %22 0x22 034 &#x22;\",\n",
        "        \"\\/\\\\\\\"\\uCAFE\\uBABE\\uAB98\\uFCDE\\ubcda\\uef4A\\b\\f\\n\\r\\t`1~!@#$%^&*()_+-=[]{}|;:',./<>?\"\n",
        ": \"A key can be any string\"\n",
        "    },\n",
        "    0.5 ,98.6\n,\n99.44\n,\n\n1066,\n1e1,\n0.1e1,\n1e-1,\n1e00,2e+00,2e-00\n,\"rosebud\"]"
    );

    const PASS3: &str = "{\n    \"JSON Test Pattern pass3\": {\n        \"The outermost value\": \"must be an object or array.\",\n        \"In this test\": \"It is an object.\"\n    }\n}\n";

    #[test]
    fn hex_arrays_preserve_empty_items_and_respect_the_writer_limit() {
        let items = [&[][..], &[0, 0xab, 0xff], &[]];
        let value = super::Value::hex_array(items.into_iter());
        let expected = r#"["","00abff",""]"#;
        assert_eq!(value.to_json(), expected);
        assert_eq!(
            super::parse(expected.as_bytes()).unwrap().to_json(),
            expected
        );
        let mut writer = super::Writer::new(expected.len() - 1);
        assert!(value.write_to(&mut writer).is_err());
        assert!(writer.as_str().is_empty());
        let mut writer = super::Writer::new(expected.len());
        value.write_to(&mut writer).unwrap();
        assert_eq!(writer.as_str(), expected);
        assert_eq!(super::Value::hex_array(std::iter::empty()).to_json(), "[]");
    }

    #[test]
    fn valid_vectors_parse() {
        let pass2 = format!(
            "{}\"Not too deep\"{}\n",
            "[".repeat(super::DEPTH_MAX),
            "]".repeat(super::DEPTH_MAX)
        );
        let pass4 = format!(
            "{}{}\n",
            "[".repeat(super::DEPTH_MAX),
            "]".repeat(super::DEPTH_MAX)
        );
        for (name, input) in [
            ("pass1", PASS1),
            ("pass2", pass2.as_str()),
            ("pass3", PASS3),
            ("pass4", pass4.as_str()),
        ] {
            let parsed = super::parse(input.as_bytes());
            assert!(parsed.is_ok(), "{name}: {parsed:?}");
        }
    }

    #[test]
    fn roundtrip_vectors_serialize_identically() {
        let round1 = concat!(
            "[\"\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007\\b\\t\\n\\u000b\\f\\r",
            "\\u000e\\u000f\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015\\u0016\\u0017\\u0018\\u0019",
            "\\u001a\\u001b\\u001c\\u001d\\u001e\\u001f !\\\"#$%&'()*+,-./0123456789:;<=>?@",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\\\]^_`abcdefghijklmnopqrstuvwxyz{|}~\\u007f\"]"
        );
        let round2 = "[\"a\u{00a7}\u{25a0}\u{10392}\u{1d161}\"]\n";
        let round3 = "\"abcdefghijklmnopqrstuvwxyz\"\n";
        let round4 = "7\n";
        let round5 = "true\n";
        let round6 = "false\n";
        let round7 = "null\n";
        for (name, input) in [
            ("round1", round1),
            ("round2", round2),
            ("round3", round3),
            ("round4", round4),
            ("round5", round5),
            ("round6", round6),
            ("round7", round7),
        ] {
            let parsed = super::parse(input.as_bytes()).unwrap();
            assert_eq!(parsed.to_json(), input.trim_end(), "{name}");
        }
    }

    #[test]
    fn invalid_vectors_are_rejected() {
        let fail18 = format!(
            "{}\"Too deep\"{}\n",
            "[".repeat(super::DEPTH_MAX + 1),
            "]".repeat(super::DEPTH_MAX + 1)
        );
        let fail45 = format!(
            "{}{}\n",
            "[".repeat(super::DEPTH_MAX + 1),
            "]".repeat(super::DEPTH_MAX + 1)
        );
        let object_too_deep = format!(
            "{}{}",
            "{\"a\":".repeat(super::DEPTH_MAX + 1),
            "}".repeat(super::DEPTH_MAX + 1)
        );
        let fail_bytes: &[(&str, &[u8])] = &[
            ("fail1", b"\"This is a string that never ends"),
            ("fail2", b"[\"Unclosed array\""),
            ("fail3", b"{unquoted_key: \"keys must be quoted\"}"),
            ("fail4", b"[\"extra comma\",]"),
            ("fail5", b"[\"double extra comma\",,]"),
            ("fail6", b"[   , \"<-- missing value\"]"),
            ("fail7", b"[\"Comma after the close\"],"),
            ("fail8", b"[\"Extra close\"]]"),
            ("fail9", b"{\"Extra comma\": true,}"),
            (
                "fail10",
                b"{\"Extra value after close\": true} \"misplaced quoted value\"",
            ),
            ("fail11", b"{\"Illegal expression\": 1 + 2}"),
            ("fail12", b"{\"Illegal invocation\": alert()}"),
            ("fail13", b"{\"Numbers cannot have leading zeroes\": 013}"),
            ("fail14", b"{\"Numbers cannot be hex\": 0x14}"),
            ("fail15", b"[\"Illegal backslash escape: \\x15\"]"),
            ("fail16", b"[\\naked]"),
            ("fail17", b"[\"Illegal backslash escape: \\017\"]"),
            ("fail18", fail18.as_bytes()),
            ("fail19", b"{\"Missing colon\" null}"),
            ("fail20", b"{\"Double colon\":: null}"),
            ("fail21", b"{\"Comma instead of colon\", null}"),
            ("fail22", b"[\"Colon instead of comma\": false]"),
            ("fail23", b"[\"Bad value\", truth]"),
            ("fail24", b"['single quote']"),
            ("fail25", b"[\"\ttab\tcharacter\tin\tstring\t\"]"),
            ("fail26", b"[\"tab\\   character\\   in\\  string\\  \"]"),
            ("fail27", b"[\"line\nbreak\"]"),
            ("fail28", b"[\"line\\\nbreak\"]"),
            ("fail29", b"[0e]"),
            ("fail30", b"[0e+]"),
            ("fail31", b"[0e+-1]"),
            ("fail32", b"{\"Comma instead if closing brace\": true,"),
            ("fail33", b"[\"mismatch\"}"),
            ("fail34", b"{} garbage"),
            ("fail35", b"[ true true true [] [] [] ]\n"),
            ("fail36", b"{\"a\":}\n"),
            ("fail37", b"{\"a\":1 \"b\":2}\n"),
            ("fail38", b"[\"\\ud834\"]\n"),
            ("fail39", b"[\"\\udd61\"]\n"),
            ("fail40", b"[\"\x9d\x85\xa1\"]"),
            ("fail41", b"[\"\xf0\x9d\x85\"]"),
            ("fail42", b"[\"before nul byte\"]\x00\"after nul byte\"\n"),
            (
                "fail44",
                b"\"This file ends without a newline or close-quote.",
            ),
            ("fail45", fail45.as_bytes()),
            ("empty", b""),
            ("whitespace_only", b"   \t\r\n "),
            ("lone_minus", b"-"),
            ("leading_dot", b".5"),
            ("trailing_dot", b"1."),
            (
                "high_surrogate_followed_by_non_surrogate",
                b"\"\\ud834\\u0041\"",
            ),
            ("high_surrogate_followed_by_non_u", b"\"\\ud834\\n\""),
            ("short_unicode_escape", b"\"\\u123\""),
            ("bad_hex_unicode_escape", b"\"\\u123g\""),
            ("object_missing_second_colon", b"{\"a\":1,\"b\" 2}"),
            ("object_non_string_second_key", b"{\"a\":1,2:3}"),
            ("object_depth_exceeded", object_too_deep.as_bytes()),
            ("bad_literal_true", b"tru"),
            ("bad_literal_false", b"fals"),
            ("bad_literal_null", b"nul"),
            ("non_ascii_after_value", "[\"a\"\u{00a7}]".as_bytes()),
            ("non_ascii_escape", "\"\\\u{00a7}\"".as_bytes()),
        ];
        for &(name, input) in fail_bytes {
            let parsed = super::parse(input);
            assert!(parsed.is_err(), "{name}: unexpectedly parsed {parsed:?}");
        }
    }

    #[test]
    fn surrogate_pair_and_object_serialization() {
        let parsed = super::parse(b"\"\\uD834\\uDD61\"").unwrap();
        assert_eq!(parsed, super::Value::String(String::from("\u{1d161}")));

        let object = super::Value::Object(vec![
            (String::from("a"), super::Value::integer(-5)),
            (String::from("b"), super::Value::unsigned(42)),
            (String::from("c"), super::Value::float(1.5)),
            (String::from("d"), super::Value::Bool(false)),
            (String::from("e"), super::Value::Null),
            (
                String::from("f"),
                super::Value::Array(vec![
                    super::Value::integer(1),
                    super::Value::String(String::from("x")),
                ]),
            ),
        ]);
        let serialized = object.to_json();
        assert_eq!(
            serialized,
            "{\"a\":-5,\"b\":42,\"c\":1.5,\"d\":false,\"e\":null,\"f\":[1,\"x\"]}"
        );
        assert_eq!(super::parse(serialized.as_bytes()), Ok(object));
    }

    #[test]
    fn floats_have_16_significant_digits_and_an_exponent_outside_the_fixed_range() {
        for (value, expected) in [
            (0.0, "0"),
            (1.0, "1"),
            (-1.5, "-1.5"),
            (100.0, "100"),
            (0.1 + 0.2, "0.3"),
            (2.0 / 3.0, "0.6666666666666666"),
            (4.656542373906925e-10, "4.656542373906925e-10"),
            (0.0001, "0.0001"),
            (0.000_123_456_789, "0.000123456789"),
            (0.000_01, "1e-05"),
            (126_411_437_451_912.23, "126411437451912.2"),
            (1_234_567_890_123_456.0, "1234567890123456"),
            (9_999_999_999_999_998.0, "9999999999999998"),
            (1e16, "1e+16"),
            (1.5e100, "1.5e+100"),
        ] {
            assert_eq!(super::Value::float(value).to_json(), expected);
        }
    }

    #[test]
    fn accessors_distinguish_types_and_integers_from_floats() {
        assert!(super::Value::Null.is_null());
        assert!(!super::Value::Bool(false).is_null());
        assert_eq!(super::Value::Bool(true).as_bool(), Some(true));
        assert_eq!(super::Value::Null.as_bool(), None);
        assert_eq!(super::Value::integer(-7).as_i64(), Some(-7));
        assert_eq!(super::parse(b"1.0").unwrap().as_i64(), None);
        assert_eq!(super::parse(b"1e2").unwrap().as_i64(), None);
        assert_eq!(super::parse(b"1E2").unwrap().as_i64(), None);
        assert_eq!(
            super::parse(b"99999999999999999999999").unwrap().as_i64(),
            None
        );
        assert_eq!(super::Value::String(String::from("7")).as_i64(), None);
        assert_eq!(super::Value::unsigned(0).as_u64(), Some(0));
        assert_eq!(super::Value::unsigned(u64::MAX).as_u64(), Some(u64::MAX));
        assert_eq!(
            super::parse(b"18446744073709551616").unwrap().as_u64(),
            None
        );
        assert_eq!(super::Value::integer(-1).as_u64(), None);
        assert_eq!(super::parse(b"-0").unwrap().as_u64(), None);
        assert_eq!(super::parse(b"1.0").unwrap().as_u64(), None);
        assert_eq!(super::parse(b"1e2").unwrap().as_u64(), None);
        assert_eq!(super::parse(b"1E2").unwrap().as_u64(), None);
        assert_eq!(super::Value::String(String::from("7")).as_u64(), None);
        assert_eq!(super::Value::Null.as_u64(), None);
        assert_eq!(
            super::Value::String(String::from("hi")).as_str(),
            Some("hi")
        );
        assert_eq!(super::Value::Null.as_str(), None);
    }

    #[test]
    fn deep_structures_roundtrip_and_drop_without_recursion() {
        let deep_array = format!(
            "{}1{}",
            "[".repeat(super::DEPTH_MAX),
            "]".repeat(super::DEPTH_MAX)
        );
        let parsed_array = super::parse(deep_array.as_bytes()).unwrap();
        assert_eq!(parsed_array.to_json(), deep_array);
        drop(parsed_array);

        let deep_object = format!(
            "{}1{}",
            "{\"a\":".repeat(super::DEPTH_MAX),
            "}".repeat(super::DEPTH_MAX)
        );
        let parsed_object = super::parse(deep_object.as_bytes()).unwrap();
        assert_eq!(parsed_object.to_json(), deep_object);
        drop(parsed_object);

        const DROP_DEPTH: usize = 32_768;
        const SMALL_STACK_BYTES: usize = 512 * 1024;
        std::thread::Builder::new()
            .stack_size(SMALL_STACK_BYTES)
            .spawn(|| {
                let mut nested_array = super::Value::Null;
                for _ in 0..DROP_DEPTH {
                    nested_array = super::Value::Array(vec![nested_array]);
                }
                drop(nested_array);

                let mut nested_object = super::Value::Null;
                for _ in 0..DROP_DEPTH {
                    nested_object = super::Value::Object(vec![(String::new(), nested_object)]);
                }
                drop(nested_object);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn writer_limits_reservations_and_escaped_output_in_bytes() {
        use std::fmt::Write;

        let mut writer = super::Writer::new(11);
        writer.write_str("prefix").unwrap();
        let capacity = writer.text.capacity();
        let large = super::Value::String("x".repeat(1024));
        assert!(large.write_to(&mut writer).is_err());
        assert_eq!(writer.as_str(), "prefix");
        assert_eq!(writer.text.capacity(), capacity);

        let escaped = super::Value::String(String::from("é\0"));
        let mut exact = super::Writer::new(10);
        escaped.write_to(&mut exact).unwrap();
        assert_eq!(exact.as_str(), r#""é\u0000""#);
        assert_eq!(exact.text.capacity(), 10);
        let mut short = super::Writer::new(9);
        assert!(escaped.write_to(&mut short).is_err());
        assert!(short.text.len() <= 9);
        assert!(short.text.capacity() <= 9);
    }

    #[test]
    fn write_escaped_string_handles_controls_utf8_boundaries_and_reserves_capacity() {
        assert_eq!(super::Value::String(String::new()).to_json(), "\"\"");
        assert_eq!(
            super::Value::String(String::from("\"\\")).to_json(),
            "\"\\\"\\\\\""
        );

        let mut all_controls = String::new();
        for code in 0x00_u8..=0x1f_u8 {
            all_controls.push(char::from(code));
        }
        all_controls.push('\u{007f}');
        let encoded_controls = super::Value::String(all_controls.clone()).to_json();
        assert_eq!(
            encoded_controls,
            "\"\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007\\b\\t\\n\\u000b\\f\\r\
             \\u000e\\u000f\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015\\u0016\\u0017\\u0018\\u0019\
             \\u001a\\u001b\\u001c\\u001d\\u001e\\u001f\\u007f\""
        );
        assert_eq!(
            super::parse(encoded_controls.as_bytes()),
            Ok(super::Value::String(all_controls))
        );

        let mixed = String::from("\n \u{00e9}\"\u{20bf}\\\u{1f680}\t\u{007f}\u{1d161}\u{0000}");
        let encoded_mixed = super::Value::String(mixed.clone()).to_json();
        assert_eq!(
            encoded_mixed,
            "\"\\n \u{00e9}\\\"\u{20bf}\\\\\u{1f680}\\t\\u007f\u{1d161}\\u0000\""
        );
        assert_eq!(super::escaped_string_len(&mixed), encoded_mixed.len());
        assert_eq!(
            super::parse(encoded_mixed.as_bytes()),
            Ok(super::Value::String(mixed))
        );

        let mut all_ascii = String::new();
        for code in 0x00_u8..=0x7f_u8 {
            all_ascii.push(char::from(code));
        }
        assert_eq!(
            super::escaped_string_len(&all_ascii),
            super::Value::String(all_ascii).to_json().len()
        );

        let mut reserved = super::Writer::new(usize::MAX);
        super::write_escaped_string(&"a".repeat(1024), &mut reserved).unwrap();
        let reserved = reserved.into_string();
        assert_eq!(reserved.len(), 1026);
        assert_eq!(super::escaped_string_len(&"a".repeat(1024)), 1026);
        assert!(reserved.capacity() >= 1026 && reserved.capacity() < 2048);
    }

    #[test]
    fn encoded_replies_and_reversed_hex_arrays_enforce_exact_capacity_and_limits() {
        let items: [[u8; 4]; 2] = [[0x01, 0x23, 0x45, 0x67], [0x89, 0xab, 0xcd, 0xef]];
        let reversed = super::Value::reversed_hex_array(items.len(), items.into_iter());
        assert_eq!(reversed.to_json(), r#"["67452301","efcdab89"]"#);
        assert_eq!(
            super::Value::reversed_hex_array::<4>(0, std::iter::empty()).to_json(),
            "[]"
        );

        let frame = super::ReplyFrame {
            prefix: r#"{"jsonrpc":"2.0","result":"#,
            middle: r#","id":"#,
            id_json: "7",
            suffix: "}\n",
        };
        let payload = [0x00_u8, 0x5a, 0xff];
        let expected_hex = "{\"jsonrpc\":\"2.0\",\"result\":\"005aff\",\"id\":7}\n";
        let encoded_hex = super::Encoded::hex_reply(frame, &payload, expected_hex.len()).unwrap();
        assert_eq!(encoded_hex.as_str(), expected_hex);
        assert_eq!(encoded_hex.len(), expected_hex.len());
        let hex_string = encoded_hex.into_string();
        assert_eq!(hex_string.capacity(), expected_hex.len());

        assert!(super::Encoded::hex_reply(frame, &payload, expected_hex.len() - 1).is_err());

        let expected_value =
            "{\"jsonrpc\":\"2.0\",\"result\":[\"67452301\",\"efcdab89\"],\"id\":7}\n";
        let encoded_value =
            super::Encoded::value_reply(frame, &reversed, expected_value.len()).unwrap();
        assert_eq!(encoded_value.as_str(), expected_value);
        assert!(super::Encoded::value_reply(frame, &reversed, expected_value.len() - 1).is_err());

        let mut exact_writer = super::Writer::exact(expected_value.len());
        encoded_value.write_to(&mut exact_writer).unwrap();
        let written = exact_writer.into_string();
        assert_eq!(written, expected_value);
        assert_eq!(written.capacity(), expected_value.len());
    }
}
