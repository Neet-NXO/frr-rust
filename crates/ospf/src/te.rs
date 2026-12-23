use crate::engine::*;
use crate::lsa::*;
use serde_json::Value;

pub fn show(_e: &Engine, _a: &[&str], _json: bool) -> Option<String> {
    None
}
pub fn describe(_k: &LsaKey, _b: &[u8]) -> String {
    String::new()
}
pub fn describe_json(_k: &LsaKey, _b: &[u8]) -> Value {
    Value::Null
}
