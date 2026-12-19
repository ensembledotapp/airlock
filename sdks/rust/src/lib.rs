//! Zero-dependency Live Observations SDK for Rust.
//! Polls Airlock (`GET /api/observations/poll`) and emits standard OTLP/HTTP JSON (`/v1/{traces,logs,metrics}`).
#![forbid(unsafe_code)]

pub mod json;
pub mod safe_eval;

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::json::{parse_json, JsonValue};
use crate::safe_eval::{capture_attributes, evaluate_predicates};

#[derive(Debug, Clone)]
pub struct Config {
    pub service: String,
    pub environment: String,
    pub control_url: String,
    pub otlp_endpoint: Option<String>,
    pub api_key: Option<String>,
    pub max_probe_cpu_ms_per_sec: f64,
    pub redact_attributes: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            service: "rust-app".into(),
            environment: "development".into(),
            control_url: String::new(),
            otlp_endpoint: None,
            api_key: None,
            max_probe_cpu_ms_per_sec: 25.0,
            redact_attributes: Vec::new(),
        }
    }
}

struct GuardState {
    window_start: Instant,
    events: u32,
    cpu_ms: f64,
    tripped_until: Option<Instant>,
}

pub struct ObservationRuntime {
    cfg: Config,
    otlp_base: String,
    by_target: RwLock<HashMap<String, Vec<JsonValue>>>,
    revision: Mutex<i64>,
    guards: Mutex<HashMap<String, GuardState>>,
    spans: Mutex<Vec<JsonValue>>,
    logs: Mutex<Vec<JsonValue>>,
    metrics: Mutex<Vec<JsonValue>>,
}

impl ObservationRuntime {
    pub fn new(cfg: Config) -> Self {
        let otlp_base = cfg
            .otlp_endpoint
            .clone()
            .unwrap_or_else(|| cfg.control_url.clone())
            .trim_end_matches('/')
            .to_string();
        let rt = Self {
            cfg,
            otlp_base,
            by_target: RwLock::new(HashMap::new()),
            revision: Mutex::new(-1),
            guards: Mutex::new(HashMap::new()),
            spans: Mutex::new(Vec::new()),
            logs: Mutex::new(Vec::new()),
            metrics: Mutex::new(Vec::new()),
        };
        if !rt.cfg.control_url.is_empty() {
            rt.poll_once();
        }
        rt
    }

    pub fn active_count(&self) -> usize {
        self.by_target
            .read()
            .map(|m| m.values().map(|v| v.len()).sum())
            .unwrap_or(0)
    }

    pub fn set_observations(&self, records: Vec<JsonValue>) {
        let mut map: HashMap<String, Vec<JsonValue>> = HashMap::new();
        for rec in records {
            if rec.get("status").and_then(|v| v.as_str()) != Some("active") {
                continue;
            }
            let Some(spec) = rec.get("spec") else { continue };
            let Some(target) = spec.get("target") else { continue };
            let Some(module) = target.get("module").and_then(|v| v.as_str()) else { continue };
            let Some(symbol) = target.get("symbol").and_then(|v| v.as_str()) else { continue };
            let key = format!("{}#{}", normalize_mod(module), symbol);
            map.entry(key).or_default().push(rec);
        }
        if let Ok(mut w) = self.by_target.write() {
            *w = map;
        }
    }

    pub fn poll_once(&self) {
        if self.cfg.control_url.is_empty() {
            return;
        }
        let path = format!(
            "/api/observations/poll?service={}&environment={}",
            url_encode(&self.cfg.service),
            url_encode(&self.cfg.environment),
        );
        let Ok(body) = http_request(&self.cfg.control_url, "GET", &path, None, self.cfg.api_key.as_deref()) else {
            return;
        };
        let Ok(parsed) = parse_json(&body) else { return };
        let rev = parsed.get("revision").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64;
        let obs = parsed
            .get("observations")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut cur_rev = self.revision.lock().unwrap();
        if rev != *cur_rev || self.active_count() != obs.len() {
            *cur_rev = rev;
            drop(cur_rev);
            self.set_observations(obs);
        }
    }

    /// Wraps a Rust function with an O(1) idle fast path.
    /// `args_fn` and `result_to_json` are ONLY invoked when an active probe matches `(module, symbol)`.
    pub fn observe<T, FA, FR, F>(
        &self,
        module_path: &str,
        symbol: &str,
        args_fn: FA,
        result_to_json: FR,
        f: F,
    ) -> T
    where
        FA: FnOnce() -> Vec<JsonValue>,
        FR: FnOnce(&T) -> JsonValue,
        F: FnOnce() -> T,
    {
        let matched = self.match_active(module_path, symbol);
        if matched.is_empty() {
            return f();
        }
        let args = args_fn();
        let start_nano = now_unix_nano();
        let start_inst = Instant::now();
        let trace_id = pseudo_hex(16);
        let span_id = pseudo_hex(8);

        for rec in &matched {
            if let Some(spec) = rec.get("spec") {
                if spec.get("at").and_then(|v| v.as_str()) == Some("enter") {
                    let ctx = JsonValue::obj(vec![("args", JsonValue::Array(args.clone()))]);
                    self.eval_and_emit(spec, &ctx, &trace_id, &span_id, &start_nano, &start_nano, 0.0, false);
                }
            }
        }

        let res = f();
        let end_nano = now_unix_nano();
        let dur_ms = start_inst.elapsed().as_secs_f64() * 1000.0;
        let res_json = result_to_json(&res);
        let ctx = JsonValue::obj(vec![
            ("args", JsonValue::Array(args)),
            ("result", res_json),
        ]);
        for rec in &matched {
            if let Some(spec) = rec.get("spec") {
                let at = spec.get("at").and_then(|v| v.as_str()).unwrap_or("return");
                if at == "return" || at == "span" {
                    self.eval_and_emit(spec, &ctx, &trace_id, &span_id, &start_nano, &end_nano, dur_ms, false);
                }
            }
        }
        res
    }

    fn match_active(&self, module_path: &str, symbol: &str) -> Vec<JsonValue> {
        let Ok(r) = self.by_target.read() else { return Vec::new() };
        if r.is_empty() {
            return Vec::new();
        }
        let key = format!("{}#{}", normalize_mod(module_path), symbol);
        r.get(&key).cloned().unwrap_or_default()
    }

    fn check_guard(&self, spec: &JsonValue) -> bool {
        let id = spec.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let max_ev = spec.get("maxEventsPerSec").and_then(|v| v.as_f64()).unwrap_or(50.0) as u32;
        let now = Instant::now();
        let mut guards = self.guards.lock().unwrap();
        let st = guards.entry(id).or_insert_with(|| GuardState {
            window_start: now,
            events: 0,
            cpu_ms: 0.0,
            tripped_until: None,
        });
        if st.tripped_until.map(|t| t > now).unwrap_or(false) {
            return false;
        }
        if now.duration_since(st.window_start) >= Duration::from_secs(1) {
            st.window_start = now;
            st.events = 0;
            st.cpu_ms = 0.0;
        }
        if st.events >= max_ev {
            return false;
        }
        st.events += 1;
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_and_emit(
        &self,
        spec: &JsonValue,
        ctx: &JsonValue,
        trace_id: &str,
        span_id: &str,
        start_nano: &str,
        end_nano: &str,
        dur_ms: f64,
        is_err: bool,
    ) {
        if !self.check_guard(spec) {
            return;
        }
        let t0 = Instant::now();
        if let Some(preds) = spec.get("when").and_then(|v| v.as_array()) {
            if !preds.is_empty() && !evaluate_predicates(ctx, preds) {
                return;
            }
        }
        let redact = spec.get("redactPii").and_then(|v| v.as_bool()).unwrap_or(true);
        let empty = BTreeMap::new();
        let capture_map = spec.get("capture").and_then(|v| v.as_object()).unwrap_or(&empty);
        let mut attrs = capture_attributes(ctx, capture_map, redact, &self.cfg.redact_attributes);
        let target = spec.get("target");
        attrs.insert("airlock.observation.id".into(), JsonValue::String(spec.get("id").and_then(|v| v.as_str()).unwrap_or("").into()));
        attrs.insert("code.filepath".into(), JsonValue::String(target.and_then(|t| t.get("module")).and_then(|v| v.as_str()).unwrap_or("").into()));
        attrs.insert("code.function".into(), JsonValue::String(target.and_then(|t| t.get("symbol")).and_then(|v| v.as_str()).unwrap_or("").into()));
        attrs.insert("airlock.observation.at".into(), JsonValue::String(spec.get("at").and_then(|v| v.as_str()).unwrap_or("return").into()));
        let otlp_attrs = encode_attrs(&attrs);

        if let Some(emit) = spec.get("emit") {
            if emit.get("span").and_then(|v| v.as_bool()).unwrap_or(false) {
                let name = emit
                    .get("event")
                    .and_then(|v| v.as_str())
                    .or_else(|| target.and_then(|t| t.get("symbol")).and_then(|v| v.as_str()))
                    .unwrap_or("observation");
                self.spans.lock().unwrap().push(JsonValue::obj(vec![
                    ("traceId", JsonValue::String(trace_id.into())),
                    ("spanId", JsonValue::String(span_id.into())),
                    ("name", JsonValue::String(name.into())),
                    ("kind", JsonValue::Number(1.0)),
                    ("startTimeUnixNano", JsonValue::String(start_nano.into())),
                    ("endTimeUnixNano", JsonValue::String(end_nano.into())),
                    ("status", JsonValue::obj(vec![("code", JsonValue::Number(if is_err { 2.0 } else { 1.0 }))])),
                    ("attributes", otlp_attrs.clone()),
                ]));
            }
            if let Some(ev) = emit.get("event").and_then(|v| v.as_str()) {
                self.logs.lock().unwrap().push(JsonValue::obj(vec![
                    ("timeUnixNano", JsonValue::String(end_nano.into())),
                    ("severityText", JsonValue::String(if is_err { "ERROR" } else { "INFO" }.into())),
                    ("body", JsonValue::obj(vec![("stringValue", JsonValue::String(ev.into()))])),
                    ("traceId", JsonValue::String(trace_id.into())),
                    ("spanId", JsonValue::String(span_id.into())),
                    ("attributes", otlp_attrs.clone()),
                ]));
            }
            if let Some(metric) = emit.get("metric") {
                if let Some(mname) = metric.get("name").and_then(|v| v.as_str()) {
                    let kind = metric.get("kind").and_then(|v| v.as_str()).unwrap_or("counter");
                    let val = if kind == "histogram" { dur_ms } else { 1.0 };
                    self.metrics.lock().unwrap().push(JsonValue::obj(vec![
                        ("name", JsonValue::String(mname.into())),
                        (
                            "sum",
                            JsonValue::obj(vec![
                                ("isMonotonic", JsonValue::Bool(true)),
                                (
                                    "dataPoints",
                                    JsonValue::Array(vec![JsonValue::obj(vec![
                                        ("timeUnixNano", JsonValue::String(end_nano.into())),
                                        ("asDouble", JsonValue::Number(val)),
                                        ("attributes", otlp_attrs),
                                    ])]),
                                ),
                            ]),
                        ),
                    ]));
                }
            }
        }

        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let id = spec.get("id").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(st) = self.guards.lock().unwrap().get_mut(id) {
            st.cpu_ms += elapsed_ms;
            if st.cpu_ms > self.cfg.max_probe_cpu_ms_per_sec {
                st.tripped_until = Some(Instant::now() + Duration::from_secs(30));
            }
        }
    }

    pub fn flush(&self) {
        if self.otlp_base.is_empty() {
            return;
        }
        let spans = std::mem::take(&mut *self.spans.lock().unwrap());
        let logs = std::mem::take(&mut *self.logs.lock().unwrap());
        let metrics = std::mem::take(&mut *self.metrics.lock().unwrap());
        let res = self.resource();

        if !spans.is_empty() {
            let body = JsonValue::obj(vec![(
                "resourceSpans",
                JsonValue::Array(vec![JsonValue::obj(vec![
                    ("resource", res.clone()),
                    ("scopeSpans", JsonValue::Array(vec![JsonValue::obj(vec![("spans", JsonValue::Array(spans))])])),
                ])]),
            )]);
            let _ = http_request(&self.otlp_base, "POST", "/v1/traces", Some(&body.to_json_string()), self.cfg.api_key.as_deref());
        }
        if !logs.is_empty() {
            let body = JsonValue::obj(vec![(
                "resourceLogs",
                JsonValue::Array(vec![JsonValue::obj(vec![
                    ("resource", res.clone()),
                    ("scopeLogs", JsonValue::Array(vec![JsonValue::obj(vec![("logRecords", JsonValue::Array(logs))])])),
                ])]),
            )]);
            let _ = http_request(&self.otlp_base, "POST", "/v1/logs", Some(&body.to_json_string()), self.cfg.api_key.as_deref());
        }
        if !metrics.is_empty() {
            let body = JsonValue::obj(vec![(
                "resourceMetrics",
                JsonValue::Array(vec![JsonValue::obj(vec![
                    ("resource", res),
                    ("scopeMetrics", JsonValue::Array(vec![JsonValue::obj(vec![("metrics", JsonValue::Array(metrics))])])),
                ])]),
            )]);
            let _ = http_request(&self.otlp_base, "POST", "/v1/metrics", Some(&body.to_json_string()), self.cfg.api_key.as_deref());
        }
    }

    fn resource(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("service.name".into(), JsonValue::String(self.cfg.service.clone()));
        m.insert("deployment.environment.name".into(), JsonValue::String(self.cfg.environment.clone()));
        m.insert("telemetry.sdk.name".into(), JsonValue::String("airlock-observe-rust".into()));
        m.insert("telemetry.sdk.language".into(), JsonValue::String("rust".into()));
        JsonValue::obj(vec![("attributes", encode_attrs(&m))])
    }
}

fn normalize_mod(p: &str) -> String {
    let s = p.replace('\\', "/");
    let s = s.strip_prefix("./").unwrap_or(&s);
    s.strip_suffix(".rs").unwrap_or(s).to_string()
}

fn encode_attrs(map: &BTreeMap<String, JsonValue>) -> JsonValue {
    let mut arr = Vec::with_capacity(map.len());
    for (k, v) in map {
        let val_obj = match v {
            JsonValue::Bool(b) => JsonValue::obj(vec![("boolValue", JsonValue::Bool(*b))]),
            JsonValue::Number(n) => JsonValue::obj(vec![("doubleValue", JsonValue::Number(*n))]),
            JsonValue::String(s) => JsonValue::obj(vec![("stringValue", JsonValue::String(s.clone()))]),
            other => JsonValue::obj(vec![("stringValue", JsonValue::String(other.to_json_string()))]),
        };
        arr.push(JsonValue::obj(vec![
            ("key", JsonValue::String(k.clone())),
            ("value", val_obj),
        ]));
    }
    JsonValue::Array(arr)
}

fn now_unix_nano() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().to_string())
        .unwrap_or_else(|_| "0".into())
}

fn pseudo_hex(num_bytes: usize) -> String {
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x5eed)
        ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = String::with_capacity(num_bytes * 2);
    for _ in 0..num_bytes {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        out.push_str(&format!("{:02x}", (seed & 0xff) as u8));
    }
    out
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn http_request(base_url: &str, method: &str, path: &str, body: Option<&str>, api_key: Option<&str>) -> Result<String, String> {
    let stripped = base_url
        .strip_prefix("http://")
        .ok_or_else(|| "only http:// is supported by zero-dep TcpStream transport".to_string())?;
    let host_port = stripped.split('/').next().unwrap_or(stripped);
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{}:80", host_port)
    };
    let mut stream = TcpStream::connect(&addr).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n"
    );
    if let Some(key) = api_key {
        req.push_str(&format!("Authorization: Bearer {key}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).map_err(|e| e.to_string())?;
    let idx = raw.find("\r\n\r\n").ok_or_else(|| "malformed HTTP response".to_string())?;
    Ok(raw[idx + 4..].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex as StdMutex};
    use std::thread;

    #[test]
    fn safe_path_predicates_and_pii_redaction() {
        let ctx = JsonValue::obj(vec![
            (
                "args",
                JsonValue::Array(vec![JsonValue::obj(vec![
                    ("postalCode", JsonValue::String("".into())),
                    ("customerEmail", JsonValue::String("alice@example.com".into())),
                    ("note", JsonValue::String("token sk_live_1234567890abcdef".into())),
                ])]),
            ),
            (
                "result",
                JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(false)),
                    ("code", JsonValue::String("INVALID_POSTAL".into())),
                ]),
            ),
        ]);

        assert!(safe_eval::read_safe_path(&ctx, "args.0.__proto__").is_none());
        let preds = vec![JsonValue::obj(vec![
            ("path", JsonValue::String("result.ok".into())),
            ("eq", JsonValue::Bool(false)),
        ])];
        assert!(evaluate_predicates(&ctx, &preds));

        let mut cap = BTreeMap::new();
        cap.insert("postalCode".into(), JsonValue::obj(vec![("path", JsonValue::String("args.0.postalCode".into())), ("type", JsonValue::String("string".into()))]));
        cap.insert("customerEmail".into(), JsonValue::obj(vec![("path", JsonValue::String("args.0.customerEmail".into())), ("type", JsonValue::String("string".into()))]));
        cap.insert("note".into(), JsonValue::obj(vec![("path", JsonValue::String("args.0.note".into())), ("type", JsonValue::String("string".into()))]));
        let attrs = capture_attributes(&ctx, &cap, true, &[]);
        assert_eq!(attrs.get("customerEmail").and_then(|v| v.as_str()), Some("[REDACTED]"));
        assert!(attrs.get("note").and_then(|v| v.as_str()).unwrap().contains("[REDACTED_KEY]"));
    }

    #[test]
    fn poll_observe_and_flush_otlp_end_to_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(StdMutex::new(Vec::<(String, String)>::new()));
        let rec_clone = Arc::clone(&received);

        let handle = thread::spawn(move || {
            // Serve 3 requests: 1 poll + 1 traces + 1 logs
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    reader.read_exact(&mut body).unwrap();
                }
                let body_str = String::from_utf8_lossy(&body).to_string();

                let resp_body = if path.starts_with("/api/observations/poll") {
                    r#"{"service":"checkout-rs","environment":"production","revision":1,"observations":[{"id":"checkout.rs.postal","status":"active","revision":1,"spec":{"id":"checkout.rs.postal","runtime":"rust","service":"checkout-rs","environment":"production","target":{"module":"src/checkout.rs","symbol":"validate_order"},"at":"return","when":[{"path":"result.ok","eq":false}],"capture":{"postalCode":{"path":"args.0.postalCode","type":"string","maxLen":32},"customerEmail":{"path":"args.0.customerEmail","type":"string","maxLen":64},"errorCode":{"path":"result.code","type":"string","maxLen":32}},"emit":{"event":"checkout.validation_failed","span":true}}}]}"#.to_string()
                } else {
                    rec_clone.lock().unwrap().push((path, body_str));
                    "{}".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });

        let rt = ObservationRuntime::new(Config {
            service: "checkout-rs".into(),
            environment: "production".into(),
            control_url: format!("http://127.0.0.1:{port}"),
            ..Config::default()
        });
        assert_eq!(rt.active_count(), 1);

        // Passing order -> filtered out by predicate
        let ok1 = rt.observe(
            "src/checkout.rs",
            "validate_order",
            || vec![JsonValue::obj(vec![("postalCode", JsonValue::String("94107".into())), ("customerEmail", JsonValue::String("ok@example.com".into()))])],
            |ok| JsonValue::obj(vec![("ok", JsonValue::Bool(*ok))]),
            || true,
        );
        assert!(ok1);

        // Failing order -> captured & emitted
        let ok2 = rt.observe(
            "src/checkout.rs",
            "validate_order",
            || vec![JsonValue::obj(vec![("postalCode", JsonValue::String("".into())), ("customerEmail", JsonValue::String("vip@example.com".into()))])],
            |ok| JsonValue::obj(vec![("ok", JsonValue::Bool(*ok)), ("code", JsonValue::String("INVALID_POSTAL".into()))]),
            || false,
        );
        assert!(!ok2);

        rt.flush();
        handle.join().unwrap();

        let rec = received.lock().unwrap();
        assert_eq!(rec.len(), 2);
        let logs = rec.iter().find(|(p, _)| p == "/v1/logs").unwrap();
        assert!(logs.1.contains("INVALID_POSTAL"));
        assert!(logs.1.contains("[REDACTED]"));
        assert!(!logs.1.contains("vip@example.com"));
    }
}
