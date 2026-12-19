# frozen_string_literal: true

require "json"
require "webrick"
require_relative "../lib/airlock_observe"

def assert_eq(expected, actual, msg = "")
  raise "Assertion failed (#{msg}): expected #{expected.inspect}, got #{actual.inspect}" unless expected == actual
end

# 1. Safe path reading (skips methods, blocks forbidden segments, redacts PII)
class FakeOrder
  attr_reader :method_calls
  def initialize(postal, email)
    @postalCode = postal
    @customerEmail = email
    @method_calls = 0
  end

  def side_effect
    @method_calls += 1
    "boom"
  end
end

o = FakeOrder.new("94107", "alice@example.com")
assert_eq("94107", AirlockObserve::SafeEval.read_safe_path({ "args" => [o] }, "args.0.postalCode"), "ivar read")
assert_eq(nil, AirlockObserve::SafeEval.read_safe_path({ "args" => [o] }, "args.0.side_effect"), "method skipped")
assert_eq(0, o.method_calls, "method never invoked")
assert_eq(nil, AirlockObserve::SafeEval.read_safe_path({ "args" => [o] }, "args.0.__send__"), "forbidden blocked")

attrs = AirlockObserve::SafeEval.capture_attributes(
  { "args" => [{ "postalCode" => "", "customerEmail" => "alice@example.com", "note" => "token sk_live_1234567890abcdef" }] },
  {
    "postalCode" => { "path" => "args.0.postalCode", "type" => "string", "maxLen" => 32 },
    "customerEmail" => { "path" => "args.0.customerEmail", "type" => "string", "maxLen" => 64 },
    "note" => { "path" => "args.0.note", "type" => "string", "maxLen" => 64 }
  },
  redact_pii: true
)
assert_eq("[REDACTED]", attrs["customerEmail"], "email redacted")
raise "expected key redaction" unless attrs["note"].include?("[REDACTED_KEY]")

# 2. Zero-code-change TracePoint interception + OTLP export
def plain_ruby_validate(order)
  return { "ok" => false, "code" => "INVALID_POSTAL" } if order["postalCode"].to_s.empty?
  { "ok" => true }
end

received_logs = []
received_spans = []
srv = WEBrick::HTTPServer.new(Port: 0, BindAddress: "127.0.0.1", Logger: WEBrick::Log.new(File::NULL), AccessLog: [])
srv.mount_proc("/api/observations/poll") do |_req, res|
  res.content_type = "application/json"
  res.body = JSON.generate(
    service: "checkout-rb",
    environment: "production",
    revision: 1,
    observations: [
      {
        id: "checkout.rb.postal",
        status: "active",
        revision: 1,
        spec: {
          id: "checkout.rb.postal",
          runtime: "ruby",
          service: "checkout-rb",
          environment: "production",
          target: { module: "test/test_observe.rb", symbol: "plain_ruby_validate" },
          at: "return",
          when: [{ path: "result.ok", eq: false }],
          capture: {
            postalCode: { path: "args.0.postalCode", type: "string", maxLen: 32 },
            customerEmail: { path: "args.0.customerEmail", type: "string", maxLen: 64 },
            errorCode: { path: "result.code", type: "string", maxLen: 32 }
          },
          emit: { event: "checkout.validation_failed", span: true }
        }
      }
    ]
  )
end
srv.mount_proc("/v1/logs") { |req, res| received_logs << JSON.parse(req.body); res.body = "{}" }
srv.mount_proc("/v1/traces") { |req, res| received_spans << JSON.parse(req.body); res.body = "{}" }

port = srv.config[:Port]
t = Thread.new { srv.start }

rt = AirlockObserve::Runtime.new(
  service: "checkout-rb",
  environment: "production",
  control_url: "http://127.0.0.1:#{port}",
  enable_tracepoint: true
)
begin
  assert_eq(1, rt.active_count, "active probes")
  # Zero code changes on plain_ruby_validate!
  plain_ruby_validate({ "postalCode" => "94107", "customerEmail" => "ok@example.com" })
  plain_ruby_validate({ "postalCode" => "", "customerEmail" => "vip@example.com" })
  rt.flush
  assert_eq(1, received_logs.length, "1 OTLP log batch")
  assert_eq(1, received_spans.length, "1 OTLP span batch")
  log_attrs = received_logs[0]["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["attributes"]
  kv = log_attrs.each_with_object({}) { |a, h| h[a["key"]] = a["value"].values.first }
  assert_eq("INVALID_POSTAL", kv["errorCode"], "errorCode captured")
  assert_eq("[REDACTED]", kv["customerEmail"], "customerEmail redacted")
  puts "Ruby SDK tests passed (safe-eval + zero-code-change TracePoint + OTLP)!"
ensure
  rt.shutdown
  srv.shutdown
  t.join(1)
end
