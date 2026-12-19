import http.server
import json
import sys
import threading
import unittest

from airlock_observe import (
    ObservationRuntime,
    capture_attributes,
    evaluate_predicates,
    parse_traceparent,
    read_safe_path,
    reset_trace_context,
    set_trace_context,
)


class _Order:
    def __init__(self, postal_code: str, customer_email: str) -> None:
        self.postal_code = postal_code
        self.customer_email = customer_email
        self.getter_calls = 0

    @property
    def dangerous_computed(self) -> str:
        self.getter_calls += 1
        return "side-effect"


def plain_uninstrumented_validate(order: dict) -> dict:
    if not order.get("postalCode"):
        return {"ok": False, "code": "INVALID_POSTAL"}
    return {"ok": True}


class TestAirlockObservePython(unittest.TestCase):
    def test_safe_path_skips_properties_and_blocks_dunders(self) -> None:
        order = _Order("94107", "alice@example.com")
        self.assertEqual(read_safe_path({"args": [order]}, "args.0.postal_code"), "94107")
        self.assertIsNone(read_safe_path({"args": [order]}, "args.0.dangerous_computed"))
        self.assertEqual(order.getter_calls, 0, "@property must never be invoked")
        self.assertIsNone(read_safe_path({"args": [order]}, "args.0.__class__.__bases__"))
        self.assertIsNone(read_safe_path({"args": [order]}, "args.0.__dict__"))

    def test_predicates_and_pii_redaction(self) -> None:
        ctx = {
            "args": [{"postalCode": "", "customerEmail": "alice@example.com", "note": "key sk_live_1234567890abcdef"}],
            "result": {"ok": False, "code": "INVALID_POSTAL"},
        }
        self.assertTrue(evaluate_predicates(ctx, [{"path": "result.ok", "eq": False}]))
        self.assertFalse(evaluate_predicates(ctx, [{"path": "result.ok", "eq": True}]))
        attrs = capture_attributes(
            ctx,
            {
                "postal": {"path": "args.0.postalCode", "type": "string", "maxLen": 32},
                "customerEmail": {"path": "args.0.customerEmail", "type": "string", "maxLen": 64},
                "note": {"path": "args.0.note", "type": "string", "maxLen": 64},
                "code": {"path": "result.code", "type": "string", "maxLen": 32},
            },
            redact_pii=True,
        )
        self.assertEqual(attrs["postal"], "")
        self.assertEqual(attrs["code"], "INVALID_POSTAL")
        self.assertEqual(attrs["customerEmail"], "[REDACTED]")
        self.assertIn("[REDACTED_KEY]", attrs["note"])

    def test_zero_code_change_sys_monitoring_and_otlp_export(self) -> None:
        received_logs = []
        received_spans = []

        probe_payload = {
            "service": "checkout-py",
            "environment": "production",
            "revision": 1,
            "observations": [
                {
                    "id": "checkout.py.postal",
                    "status": "active",
                    "revision": 1,
                    "spec": {
                        "id": "checkout.py.postal",
                        "runtime": "python",
                        "service": "checkout-py",
                        "environment": "production",
                        "target": {"module": "tests/test_observe.py", "symbol": "plain_uninstrumented_validate"},
                        "at": "return",
                        "when": [{"path": "result.ok", "eq": False}],
                        "capture": {
                            "postalCode": {"path": "args.0.postalCode", "type": "string", "maxLen": 32},
                            "customerEmail": {"path": "args.0.customerEmail", "type": "string", "maxLen": 64},
                            "errorCode": {"path": "result.code", "type": "string", "maxLen": 32},
                        },
                        "emit": {"event": "checkout.validation_failed", "span": True},
                        "redactPii": True,
                        "maxEventsPerSec": 50,
                    },
                }
            ],
        }

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/api/observations/poll"):
                    body = json.dumps(probe_payload).encode()
                    self.send_response(200)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("content-length", "0"))
                data = json.loads(self.rfile.read(length).decode())
                if self.path == "/v1/logs":
                    received_logs.append(data)
                elif self.path == "/v1/traces":
                    received_spans.append(data)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, format, *args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        rt = ObservationRuntime()
        try:
            rt.init(
                service="checkout-py",
                environment="production",
                control_url=f"http://127.0.0.1:{port}",
                poll_interval_sec=60.0,
                enable_sys_monitoring=True,
            )
            self.assertEqual(rt.active_count(), 1)

            tp = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            self.assertIsNotNone(tp)
            tok = set_trace_context(tp[0], tp[1])
            try:
                if hasattr(sys, "monitoring"):
                    # Zero-code-change! Call the plain un-decorated function directly:
                    res1 = plain_uninstrumented_validate({"postalCode": "94107", "customerEmail": "ok@example.com"})
                    res2 = plain_uninstrumented_validate({"postalCode": "", "customerEmail": "vip@example.com"})
                else:
                    wrapped = rt.observe("tests/test_observe.py", "plain_uninstrumented_validate")(plain_uninstrumented_validate)
                    res1 = wrapped({"postalCode": "94107", "customerEmail": "ok@example.com"})
                    res2 = wrapped({"postalCode": "", "customerEmail": "vip@example.com"})
                self.assertTrue(res1["ok"])
                self.assertFalse(res2["ok"])
            finally:
                reset_trace_context(tok)

            rt.flush()
            self.assertEqual(len(received_logs), 1)
            log_rec = received_logs[0]["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
            self.assertEqual(log_rec["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736")
            attrs = {a["key"]: next(iter(a["value"].values())) for a in log_rec["attributes"]}
            self.assertEqual(attrs["errorCode"], "INVALID_POSTAL")
            self.assertEqual(attrs["customerEmail"], "[REDACTED]")
            self.assertEqual(len(received_spans), 1)
        finally:
            rt.shutdown()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
