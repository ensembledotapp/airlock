# `airlock-observe` (Python SDK)

MIT-licensed, **zero-dependency** Live Observations SDK for Python.

- **Python 3.12+:** Zero-code-change runtime hooking via PEP 669 (`sys.monitoring`). Untouched functions return `sys.monitoring.DISABLE` for near-zero runtime overhead; new probes activate live with zero restart.
- **Python 3.9+:** Works everywhere via the `@observe("module.py", "fn_name")` decorator (sync & async).
- **Safe by design:** Zero `eval`, never triggers `@property` descriptors, automatic PII/secret redaction, rate limiter + CPU-budget circuit breaker, and standard OTLP/HTTP JSON output.

## Quickstart

```python
import airlock_observe

airlock_observe.init_observations(
    service="billing-api",
    environment="production",
    control_url="http://127.0.0.1:7440",
    api_key="airlock-dev-ingest",
)
```
