# `airlock-observe` (Rust SDK)

MIT-licensed, **zero-dependency**, `#![forbid(unsafe_code)]` Live Observations SDK for Rust.

- Zero allocations on idle fast path (argument/result serialization closures only run when a probe matches).
- Safe declarative path evaluation, PII/secret redaction, rate/CPU circuit breaker, and standard OTLP/HTTP JSON output.

```rust
use airlock_observe::{Config, ObservationRuntime, json::JsonValue};

let rt = ObservationRuntime::new(Config {
    service: "checkout-rs".into(),
    environment: "production".into(),
    control_url: "http://127.0.0.1:7440".into(),
    ..Config::default()
});
```
