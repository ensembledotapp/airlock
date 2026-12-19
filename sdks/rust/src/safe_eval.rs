//! Safe declarative path reading, predicate evaluation, and PII/secret redaction.
use std::collections::BTreeMap;
use crate::json::JsonValue;

const FORBIDDEN_SEGMENTS: &[&str] = &[
    "__proto__",
    "prototype",
    "constructor",
    "process",
    "env",
    "environ",
    "globalThis",
];

const SENSITIVE_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "authorization",
    "cookie",
    "session",
    "private_key",
    "credential",
    "email",
    "phone",
    "ssn",
    "credit_card",
    "card_number",
    "cvv",
    "iban",
];

pub fn is_sensitive_key(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_SUBSTRINGS.iter().any(|s| lower.contains(s))
}

pub fn redact_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (i, token) in input.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if token.starts_with("eyJ") && token.matches('.').count() == 2 && token.len() > 24 {
            out.push_str("[REDACTED_JWT]");
        } else if token.starts_with("sk_live_")
            || token.starts_with("sk_test_")
            || token.starts_with("ghp_")
            || token.starts_with("AKIA")
        {
            out.push_str("[REDACTED_KEY]");
        } else if token.contains('@') && token.contains('.') && !token.starts_with('@') {
            out.push_str("[REDACTED_EMAIL]");
        } else {
            out.push_str(token);
        }
    }
    out
}

pub fn read_safe_path<'a>(ctx: &'a JsonValue, path: &str) -> Option<&'a JsonValue> {
    let parts: Vec<&str> = path.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.len() > 8 {
        return None;
    }
    let mut cur = ctx;
    for seg in parts {
        if FORBIDDEN_SEGMENTS.contains(&seg) || seg.starts_with("__") {
            return None;
        }
        cur = match cur {
            JsonValue::Object(map) => map.get(seg)?,
            JsonValue::Array(arr) => {
                let idx: usize = seg.parse().ok()?;
                arr.get(idx)?
            }
            _ => return None,
        };
    }
    Some(cur)
}

pub fn evaluate_predicates(ctx: &JsonValue, predicates: &[JsonValue]) -> bool {
    for p in predicates {
        let Some(path) = p.get("path").and_then(|v| v.as_str()) else {
            return false;
        };
        let val = read_safe_path(ctx, path);
        if let Some(ex) = p.get("exists").and_then(|v| v.as_bool()) {
            if val.is_some() != ex {
                return false;
            }
        }
        if let Some(eq) = p.get("eq") {
            if val != Some(eq) {
                return false;
            }
        }
        if let Some(neq) = p.get("neq") {
            if val == Some(neq) {
                return false;
            }
        }
        if let Some(gt) = p.get("gt").and_then(|v| v.as_f64()) {
            if !val.and_then(|v| v.as_f64()).map(|n| n > gt).unwrap_or(false) {
                return false;
            }
        }
        if let Some(gte) = p.get("gte").and_then(|v| v.as_f64()) {
            if !val.and_then(|v| v.as_f64()).map(|n| n >= gte).unwrap_or(false) {
                return false;
            }
        }
        if let Some(lt) = p.get("lt").and_then(|v| v.as_f64()) {
            if !val.and_then(|v| v.as_f64()).map(|n| n < lt).unwrap_or(false) {
                return false;
            }
        }
        if let Some(lte) = p.get("lte").and_then(|v| v.as_f64()) {
            if !val.and_then(|v| v.as_f64()).map(|n| n <= lte).unwrap_or(false) {
                return false;
            }
        }
        if let Some(sub) = p.get("contains").and_then(|v| v.as_str()) {
            if !val.and_then(|v| v.as_str()).map(|s| s.contains(sub)).unwrap_or(false) {
                return false;
            }
        }
        if let Some(pref) = p.get("startsWith").and_then(|v| v.as_str()) {
            if !val.and_then(|v| v.as_str()).map(|s| s.starts_with(pref)).unwrap_or(false) {
                return false;
            }
        }
    }
    true
}

pub fn capture_attributes(
    ctx: &JsonValue,
    capture_spec: &BTreeMap<String, JsonValue>,
    redact_pii: bool,
    extra_redact: &[String],
) -> BTreeMap<String, JsonValue> {
    let mut out = BTreeMap::new();
    for (name, field) in capture_spec {
        let path = field.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let max_len = field.get("maxLen").and_then(|v| v.as_f64()).unwrap_or(256.0) as usize;
        let ftype = field.get("type").and_then(|v| v.as_str()).unwrap_or("string");

        let is_extra = extra_redact.iter().any(|k| k.eq_ignore_ascii_case(name));
        if redact_pii && (is_sensitive_key(name) || is_sensitive_key(path) || is_extra) {
            out.insert(name.clone(), JsonValue::String("[REDACTED]".into()));
            continue;
        }
        let Some(raw) = read_safe_path(ctx, path) else {
            continue;
        };
        match ftype {
            "boolean" => {
                if let Some(b) = raw.as_bool() {
                    out.insert(name.clone(), JsonValue::Bool(b));
                }
            }
            "number" => {
                if let Some(n) = raw.as_f64() {
                    out.insert(name.clone(), JsonValue::Number(n));
                }
            }
            _ => {
                let mut s = match raw {
                    JsonValue::String(s) => s.clone(),
                    other => other.to_json_string(),
                };
                if redact_pii {
                    s = redact_string(&s);
                }
                if s.len() > max_len {
                    s.truncate(max_len);
                    s.push_str("...");
                }
                out.insert(name.clone(), JsonValue::String(s));
            }
        }
    }
    out
}
