# `airlock-observe` (Ruby SDK)

MIT-licensed, **zero-dependency** Live Observations SDK for Ruby using built-in `TracePoint`.

```ruby
require "airlock_observe"

rt = AirlockObserve::Runtime.new(
  service: "checkout-rb",
  environment: "production",
  control_url: "http://127.0.0.1:7440",
  api_key: "airlock-dev-ingest"
)
```
