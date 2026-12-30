//! Non-generic `serde_json::Map` helpers for Channel A JSON codecs (`C3-066`, `C3-067`).
//!
//! Eliminates `20+` derived `serde` struct visitors (`MapDeserializer` / `visit_array` /
//! `value::ser`) so `vortex-bridge.exe` stays lean (`< 760 KB`) while enforcing identical
//! strict `C4-034` typing (required keys, non-null optionals, and absent-key omission).

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use vortex_error::{ErrorCode, TraceId, VortexError};

pub(crate) type JsonObj = Map<String, Value>;

pub(crate) fn ipc_invalid(tid: TraceId, msg: impl Into<String>) -> VortexError {
    VortexError::coded(ErrorCode::IpcFrameInvalid, tid, msg)
}

pub(crate) fn into_obj(val: Value, label: &str, tid: TraceId) -> Result<JsonObj, VortexError> {
    match val {
        Value::Object(map) => Ok(map),
        _ => Err(ipc_invalid(tid, format!("{label} must be a JSON object"))),
    }
}

pub(crate) fn req_str(obj: &mut JsonObj, key: &str, tid: TraceId) -> Result<String, VortexError> {
    match obj.remove(key) {
        Some(Value::String(s)) => Ok(s),
        _ => Err(ipc_invalid(tid, format!("Missing or non-string `{key}`"))),
    }
}

pub(crate) fn default_str(
    obj: &mut JsonObj,
    key: &str,
    tid: TraceId,
) -> Result<String, VortexError> {
    match obj.remove(key) {
        None => Ok(String::new()),
        Some(Value::String(s)) => Ok(s),
        _ => Err(ipc_invalid(tid, format!("Non-string `{key}`"))),
    }
}

pub(crate) fn opt_str(
    obj: &mut JsonObj,
    key: &str,
    tid: TraceId,
) -> Result<Option<String>, VortexError> {
    match obj.remove(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        _ => Err(ipc_invalid(tid, format!("Null or non-string `{key}`"))),
    }
}

pub(crate) fn req_bool(obj: &mut JsonObj, key: &str, tid: TraceId) -> Result<bool, VortexError> {
    match obj.remove(key) {
        Some(Value::Bool(b)) => Ok(b),
        _ => Err(ipc_invalid(tid, format!("Missing or non-boolean `{key}`"))),
    }
}

pub(crate) fn req_u64(obj: &mut JsonObj, key: &str, tid: TraceId) -> Result<u64, VortexError> {
    match obj.remove(key) {
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| ipc_invalid(tid, format!("Invalid u64 `{key}`"))),
        _ => Err(ipc_invalid(tid, format!("Missing or non-integer `{key}`"))),
    }
}

pub(crate) fn req_u32(obj: &mut JsonObj, key: &str, tid: TraceId) -> Result<u32, VortexError> {
    u32::try_from(req_u64(obj, key, tid)?)
        .map_err(|_| ipc_invalid(tid, format!("Out-of-range u32 `{key}`")))
}

pub(crate) fn req_i64(obj: &mut JsonObj, key: &str, tid: TraceId) -> Result<i64, VortexError> {
    match obj.remove(key) {
        Some(Value::Number(n)) => n
            .as_i64()
            .ok_or_else(|| ipc_invalid(tid, format!("Invalid i64 `{key}`"))),
        _ => Err(ipc_invalid(tid, format!("Missing or non-integer `{key}`"))),
    }
}

pub(crate) fn opt_u64(
    obj: &mut JsonObj,
    key: &str,
    tid: TraceId,
) -> Result<Option<u64>, VortexError> {
    match obj.remove(key) {
        None => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| ipc_invalid(tid, format!("Invalid u64 `{key}`"))),
        _ => Err(ipc_invalid(tid, format!("Null or non-integer `{key}`"))),
    }
}

pub(crate) fn opt_u32(
    obj: &mut JsonObj,
    key: &str,
    tid: TraceId,
) -> Result<Option<u32>, VortexError> {
    match opt_u64(obj, key, tid)? {
        None => Ok(None),
        Some(v) => u32::try_from(v)
            .map(Some)
            .map_err(|_| ipc_invalid(tid, format!("Out-of-range u32 `{key}`"))),
    }
}

pub(crate) fn opt_i32(
    obj: &mut JsonObj,
    key: &str,
    tid: TraceId,
) -> Result<Option<i32>, VortexError> {
    match obj.remove(key) {
        None => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .and_then(|v| i32::try_from(v).ok())
            .map(Some)
            .ok_or_else(|| ipc_invalid(tid, format!("Invalid i32 `{key}`"))),
        _ => Err(ipc_invalid(tid, format!("Null or non-integer `{key}`"))),
    }
}

pub(crate) fn req_obj(obj: &mut JsonObj, key: &str, tid: TraceId) -> Result<JsonObj, VortexError> {
    match obj.remove(key) {
        Some(Value::Object(m)) => Ok(m),
        _ => Err(ipc_invalid(tid, format!("Missing or non-object `{key}`"))),
    }
}

pub(crate) fn req_arr(
    obj: &mut JsonObj,
    key: &str,
    tid: TraceId,
) -> Result<Vec<Value>, VortexError> {
    match obj.remove(key) {
        Some(Value::Array(arr)) => Ok(arr),
        _ => Err(ipc_invalid(tid, format!("Missing or non-array `{key}`"))),
    }
}

pub(crate) fn default_arr(
    obj: &mut JsonObj,
    key: &str,
    tid: TraceId,
) -> Result<Vec<Value>, VortexError> {
    match obj.remove(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(arr)) => Ok(arr),
        _ => Err(ipc_invalid(tid, format!("Null or non-array `{key}`"))),
    }
}

fn parse_string_vec(arr: Vec<Value>, key: &str, tid: TraceId) -> Result<Vec<String>, VortexError> {
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        match item {
            Value::String(s) => out.push(s),
            _ => return Err(ipc_invalid(tid, format!("Non-string element in `{key}`"))),
        }
    }
    Ok(out)
}

pub(crate) fn req_str_vec(
    obj: &mut JsonObj,
    key: &str,
    tid: TraceId,
) -> Result<Vec<String>, VortexError> {
    parse_string_vec(req_arr(obj, key, tid)?, key, tid)
}

pub(crate) fn default_str_vec(
    obj: &mut JsonObj,
    key: &str,
    tid: TraceId,
) -> Result<Vec<String>, VortexError> {
    parse_string_vec(default_arr(obj, key, tid)?, key, tid)
}

pub(crate) fn req_str_map(
    obj: &mut JsonObj,
    key: &str,
    tid: TraceId,
) -> Result<BTreeMap<String, String>, VortexError> {
    let map = req_obj(obj, key, tid)?;
    let mut out = BTreeMap::new();
    for (k, v) in map {
        match v {
            Value::String(s) => {
                out.insert(k, s);
            }
            _ => return Err(ipc_invalid(tid, format!("Non-string value in `{key}`"))),
        }
    }
    Ok(out)
}

pub(crate) fn put_str(obj: &mut JsonObj, key: &str, val: &str) {
    obj.insert(key.to_owned(), Value::String(val.to_owned()));
}

pub(crate) fn put_opt_str(obj: &mut JsonObj, key: &str, val: Option<&str>) {
    if let Some(s) = val {
        obj.insert(key.to_owned(), Value::String(s.to_owned()));
    }
}

pub(crate) fn put_bool(obj: &mut JsonObj, key: &str, val: bool) {
    obj.insert(key.to_owned(), Value::Bool(val));
}

pub(crate) fn put_u64(obj: &mut JsonObj, key: &str, val: u64) {
    obj.insert(key.to_owned(), Value::from(val));
}

pub(crate) fn put_i64(obj: &mut JsonObj, key: &str, val: i64) {
    obj.insert(key.to_owned(), Value::from(val));
}

pub(crate) fn put_opt_u64(obj: &mut JsonObj, key: &str, val: Option<u64>) {
    if let Some(n) = val {
        obj.insert(key.to_owned(), Value::from(n));
    }
}

pub(crate) fn put_opt_u32(obj: &mut JsonObj, key: &str, val: Option<u32>) {
    if let Some(n) = val {
        obj.insert(key.to_owned(), Value::from(n));
    }
}

pub(crate) fn put_opt_i32(obj: &mut JsonObj, key: &str, val: Option<i32>) {
    if let Some(n) = val {
        obj.insert(key.to_owned(), Value::from(n));
    }
}

pub(crate) fn put_str_vec(obj: &mut JsonObj, key: &str, vals: &[String]) {
    obj.insert(
        key.to_owned(),
        Value::Array(vals.iter().cloned().map(Value::String).collect()),
    );
}

pub(crate) fn put_str_map(obj: &mut JsonObj, key: &str, vals: &BTreeMap<String, String>) {
    let mut m = JsonObj::with_capacity(vals.len());
    for (k, v) in vals {
        m.insert(k.clone(), Value::String(v.clone()));
    }
    obj.insert(key.to_owned(), Value::Object(m));
}
