//! Just enough JSON to write answers.

use std::fmt::{self, Display, Write};

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Bool(bool),
    Number(u64),
    String(String),
    Array(Vec<Json>),
    /// In this order.
    Object(Vec<(String, Json)>),
}

macro_rules! from {
    ($($t:ty: $v:ident => $e:expr;)*) => { $(impl From<$t> for Json { fn from($v: $t) -> Json { $e } })* };
}
from! {
    bool: v => Json::Bool(v);
    u8: v => Json::Number(v as u64);
    u32: v => Json::Number(v as u64);
    u64: v => Json::Number(v);
    usize: v => Json::Number(v as u64);
    &str: v => Json::String(v.into());
    String: v => Json::String(v);
    Vec<Json>: v => Json::Array(v);
}

/// An object: `obj! { "name" => value, ... }`
#[macro_export]
macro_rules! obj {
    ($($k:expr => $v:expr),* $(,)?) => { $crate::json::Json::Object(vec![$(($k.into(), $v.into())),*]) };
}

impl Json {
    /// Add to an object.
    pub fn put(&mut self, k: impl Into<String>, v: impl Into<Json>) {
        if let Json::Object(o) = self {
            o.push((k.into(), v.into()));
        }
    }
    pub fn map(items: impl IntoIterator<Item = (String, Json)>) -> Json {
        Json::Object(items.into_iter().collect())
    }
}

pub fn text(v: &impl Display) -> Json {
    Json::String(v.to_string())
}

fn quote(f: &mut fmt::Formatter<'_>, s: &str) -> fmt::Result {
    f.write_char('"')?;
    for c in s.chars() {
        match c {
            '"' | '\\' => write!(f, "\\{c}")?,
            c if c < ' ' => write!(f, "\\u{:04x}", c as u32)?,
            c => f.write_char(c)?,
        }
    }
    f.write_char('"')
}

impl Display for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Json::Bool(b) => write!(f, "{b}"),
            Json::Number(n) => write!(f, "{n}"),
            Json::String(s) => quote(f, s),
            Json::Array(a) => {
                f.write_char('[')?;
                for (i, v) in a.iter().enumerate() {
                    write!(f, "{}{v}", if i > 0 { "," } else { "" })?;
                }
                f.write_char(']')
            }
            Json::Object(o) => {
                f.write_char('{')?;
                for (i, (k, v)) in o.iter().enumerate() {
                    f.write_str(if i > 0 { "," } else { "" })?;
                    quote(f, k)?;
                    write!(f, ":{v}")?;
                }
                f.write_char('}')
            }
        }
    }
}

#[test]
fn escapes() {
    let j = obj! { "a\"b" => "x\\\n\u{e9}", "n" => vec![Json::from(1u32), Json::from(true)], "e" => obj! {} };
    assert_eq!(j.to_string(), "{\"a\\\"b\":\"x\\\\\\u000a\u{e9}\",\"n\":[1,true],\"e\":{}}");
}
