# Airlock Go Live Observations SDK (`sdks/go`)

MIT-licensed, **zero-dependency** Live Observations SDK for Go (`go 1.21+`).

- Safe reflection path traversal (only exported fields + JSON tags + maps/slices; never calls methods or panics).
- Automatic PII/secret redaction, per-probe rate limiting, CPU-budget circuit breaker, and W3C `traceparent` via `context.Context`.
- Standard OTLP/HTTP JSON export to Airlock or any OTel backend.

## Quickstart

```go
rt := observe.New(observe.Config{
    Service:     "checkout-go",
    Environment: "production",
    ControlURL:  "http://127.0.0.1:7440",
    APIKey:      "airlock-dev-ingest",
})
defer rt.Shutdown()

res, err := observe.Observe(rt, ctx, "pkg/checkout/validate.go", "ValidateOrder", []any{order}, func() (Result, error) {
    return validateOrder(order)
})
```
