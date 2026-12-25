//! Event data model.
//!
//! Attribute names, value types and textual representations follow Plaso so
//! that the output of both tools can be compared field by field.

use crate::datetime::Dt;

#[derive(Clone, Debug)]
pub enum Value {
    None,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Static(&'static str),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Map(Vec<(&'static str, Value)>),
    DateTime(Dt),
    DateTimes(Vec<Dt>),
}

macro_rules! from_int {
    ($($t:ty),*) => { $(impl From<$t> for Value { fn from(v: $t) -> Self { Value::Int(v as i64) } })* };
}
from_int!(i8, u8, i16, u16, i32, u32, i64);

impl From<u64> for Value {
    fn from(v: u64) -> Self {
        if v <= i64::MAX as u64 {
            Value::Int(v as i64)
        } else {
            Value::UInt(v)
        }
    }
}
impl From<usize> for Value {
    fn from(v: usize) -> Self {
        Value::from(v as u64)
    }
}
impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Bool(v)
    }
}
impl From<f64> for Value {
    fn from(v: f64) -> Self {
        Value::Float(v)
    }
}
impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::Str(v)
    }
}
impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::Str(v.to_owned())
    }
}
impl From<&String> for Value {
    fn from(v: &String) -> Self {
        Value::Str(v.clone())
    }
}
impl From<std::borrow::Cow<'_, str>> for Value {
    fn from(v: std::borrow::Cow<'_, str>) -> Self {
        Value::Str(v.into_owned())
    }
}
impl From<Vec<String>> for Value {
    fn from(v: Vec<String>) -> Self {
        Value::List(v.into_iter().map(Value::Str).collect())
    }
}
impl From<Vec<Value>> for Value {
    fn from(v: Vec<Value>) -> Self {
        Value::List(v)
    }
}
impl From<Dt> for Value {
    fn from(v: Dt) -> Self {
        Value::DateTime(v)
    }
}
impl From<Vec<Dt>> for Value {
    fn from(v: Vec<Dt>) -> Self {
        Value::DateTimes(v)
    }
}
impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(v: Option<T>) -> Self {
        v.map_or(Value::None, Into::into)
    }
}

impl Value {
    pub fn is_none(&self) -> bool {
        matches!(self, Value::None)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            Value::Static(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(v) => Some(*v),
            Value::UInt(v) => Some(*v as i64),
            Value::Bool(v) => Some(*v as i64),
            _ => None,
        }
    }

    /// Python truth value.
    pub fn truthy(&self) -> bool {
        match self {
            Value::None => false,
            Value::Bool(v) => *v,
            Value::Int(v) => *v != 0,
            Value::UInt(v) => *v != 0,
            Value::Float(v) => *v != 0.0,
            Value::Str(v) => !v.is_empty(),
            Value::Static(v) => !v.is_empty(),
            Value::Bytes(v) => !v.is_empty(),
            Value::List(v) => !v.is_empty(),
            Value::Map(v) => !v.is_empty(),
            Value::DateTime(_) => true,
            Value::DateTimes(v) => !v.is_empty(),
        }
    }

    /// Appends the equivalent of Python `str(value)`.
    pub fn write_str(&self, out: &mut String) {
        match self {
            Value::Str(s) => out.push_str(s),
            Value::Static(s) => out.push_str(s),
            _ => self.write_repr(out),
        }
    }

    /// Appends the equivalent of Python `repr(value)`.
    pub fn write_repr(&self, out: &mut String) {
        match self {
            Value::None | Value::DateTime(_) | Value::DateTimes(_) => out.push_str("None"),
            Value::Bool(v) => out.push_str(if *v { "True" } else { "False" }),
            Value::Int(v) => out.push_str(itoa::Buffer::new().format(*v)),
            Value::UInt(v) => out.push_str(itoa::Buffer::new().format(*v)),
            Value::Float(v) => write_py_float(*v, out),
            Value::Str(s) => write_py_str_repr(s, out),
            Value::Static(s) => write_py_str_repr(s, out),
            Value::Bytes(b) => write_py_bytes_repr(b, out),
            Value::List(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    item.write_repr(out);
                }
                out.push(']');
            }
            Value::Map(items) => {
                out.push('{');
                for (index, (name, item)) in items.iter().enumerate() {
                    out.push_str(if index > 0 { ", " } else { "" });
                    write_py_str_repr(name, out);
                    out.push_str(": ");
                    item.write_repr(out);
                }
                out.push('}');
            }
        }
    }

    pub fn to_py_string(&self) -> String {
        let mut s = String::new();
        self.write_str(&mut s);
        s
    }
}

/// Formats a float the way Python `repr` does.
pub fn write_py_float(v: f64, out: &mut String) {
    use std::fmt::Write;
    if v.is_nan() {
        out.push_str("nan");
    } else if v.is_infinite() {
        out.push_str(if v > 0.0 { "inf" } else { "-inf" });
    } else {
        let a = v.abs();
        if a != 0.0 && !(1e-4..1e16).contains(&a) {
            let mut s = format!("{:e}", v);
            // When two shortest representations are equally close Python picks the even one.
            let decimals = s.split_once('e').unwrap().0.split_once('.').map_or(0, |p| p.1.len());
            if decimals >= 15 {
                s = format!("{:.*e}", decimals, v);
            }
            let (mantissa, exp) = s.split_once('e').unwrap();
            let exp: i32 = exp.parse().unwrap();
            let sign = if exp < 0 { '-' } else { '+' };
            let _ = write!(out, "{}e{}{:02}", mantissa, sign, exp.abs());
        } else if v == v.trunc() {
            let _ = write!(out, "{:.1}", v);
        } else {
            let start = out.len();
            let _ = write!(out, "{}", v);
            let digits = out[start..].bytes().filter(u8::is_ascii_digit).count();
            if digits >= 16 {
                let decimals = out[start..].split_once('.').map_or(0, |p| p.1.len());
                out.truncate(start);
                let _ = write!(out, "{:.*}", decimals, v);
            }
        }
    }
}

fn is_printable(c: char) -> bool {
    if (c as u32) < 0x7f {
        return c >= ' ';
    }
    !matches!(c as u32,
        0x7f..=0xa0 | 0xad | 0x378..=0x379 | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x1680 | 0x180e
        | 0x2000..=0x200f | 0x2028..=0x202f | 0x205f..=0x206f | 0x3000 | 0xd800..=0xf8ff
        | 0xfdd0..=0xfdef | 0xfeff | 0xfff0..=0xfffb | 0xfffe..=0xffff | 0xe0000..=0x10ffff)
}

pub fn write_py_str_repr(s: &str, out: &mut String) {
    use std::fmt::Write;
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if is_printable(c) => out.push(c),
            c => {
                let v = c as u32;
                let _ = if v < 0x100 {
                    write!(out, "\\x{:02x}", v)
                } else if v < 0x10000 {
                    write!(out, "\\u{:04x}", v)
                } else {
                    write!(out, "\\U{:08x}", v)
                };
            }
        }
    }
    out.push(quote);
}

pub fn write_py_bytes_repr(b: &[u8], out: &mut String) {
    use std::fmt::Write;
    let quote = if b.contains(&b'\'') && !b.contains(&b'"') { '"' } else { '\'' };
    out.push('b');
    out.push(quote);
    for &c in b {
        match c {
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            c if c as char == quote => {
                out.push('\\');
                out.push(quote);
            }
            0x20..=0x7e => out.push(c as char),
            _ => {
                let _ = write!(out, "\\x{:02x}", c);
            }
        }
    }
    out.push(quote);
}

/// A set of attributes describing something that happened at one or more times.
#[derive(Clone, Debug)]
pub struct EventData {
    pub data_type: &'static str,
    pub fields: Vec<(&'static str, Value)>,
    pub corrupted: bool,
    pub recovered: bool,
}

impl EventData {
    pub fn new(data_type: &'static str) -> Self {
        EventData { data_type, fields: Vec::with_capacity(16), corrupted: false, recovered: false }
    }

    /// Sets an attribute; attributes without a value are not stored.
    pub fn set(&mut self, name: &'static str, value: impl Into<Value>) -> &mut Self {
        let value = value.into();
        if let Some(i) = self.fields.iter().position(|f| f.0 == name) {
            if value.is_none() {
                self.fields.remove(i);
            } else {
                self.fields[i].1 = value;
            }
        } else if !value.is_none() {
            self.fields.push((name, value));
        }
        self
    }

    /// Builder style variant of `set`.
    pub fn with(mut self, name: &'static str, value: impl Into<Value>) -> Self {
        self.set(name, value);
        self
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        self.fields.iter().find(|f| f.0 == name).map(|f| &f.1)
    }
}

/// Returns a static copy of a name, for attributes that are named after the data.
pub fn intern(name: &str) -> &'static str {
    use std::sync::Mutex;
    static NAMES: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    let mut names = NAMES.lock().unwrap();
    if let Some(known) = names.iter().find(|n| **n == name) {
        return known;
    }
    let name: &'static str = Box::leak(name.to_owned().into_boxed_str());
    names.push(name);
    name
}

impl From<&serde_json::Value> for Value {
    fn from(value: &serde_json::Value) -> Value {
        use serde_json::Value as Json;
        match value {
            Json::Null => Value::None,
            Json::Bool(value) => (*value).into(),
            Json::Number(number) => match (number.as_i64(), number.as_u64()) {
                (Some(value), _) => value.into(),
                (_, Some(value)) => value.into(),
                _ => number.as_f64().into(),
            },
            Json::String(text) => text.into(),
            Json::Array(items) => Value::List(items.iter().map(Value::from).collect()),
            Json::Object(_) => json_to_py_string(value).into(),
        }
    }
}

/// Returns the equivalent of Python `str(json.loads(text))`.
pub fn json_to_py_string(value: &serde_json::Value) -> String {
    use serde_json::Value as Json;
    fn write(value: &Json, out: &mut String) {
        match value {
            Json::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    out.push_str(if index > 0 { ", " } else { "" });
                    write(item, out);
                }
                out.push(']');
            }
            Json::Object(items) => {
                out.push('{');
                for (index, (key, item)) in items.iter().enumerate() {
                    out.push_str(if index > 0 { ", " } else { "" });
                    write_py_str_repr(key, out);
                    out.push_str(": ");
                    write(item, out);
                }
                out.push('}');
            }
            _ => Value::from(value).write_repr(out),
        }
    }
    let mut out = String::new();
    match value {
        Json::String(text) => out.push_str(text),
        _ => write(value, &mut out),
    }
    out
}
