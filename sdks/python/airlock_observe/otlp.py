"""Zero-dependency OTLP/HTTP JSON exporter using Python stdlib (`urllib.request`)."""
from __future__ import annotations

import json
import secrets
import threading
import time
import urllib.request
from typing import Any, Dict, List, Optional


def new_trace_id() -> str:
    return secrets.token_hex(16)


def new_span_id() -> str:
    return secrets.token_hex(8)


def now_unix_nano() -> str:
    return str(time.time_ns())


def _encode_attrs(attrs: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for k, v in attrs.items():
        if isinstance(v, bool):
            out.append({"key": k, "value": {"boolValue": v}})
        elif isinstance(v, int):
            out.append({"key": k, "value": {"intValue": str(v)}})
        elif isinstance(v, float):
            out.append({"key": k, "value": {"doubleValue": v}})
        else:
            out.append({"key": k, "value": {"stringValue": str(v)}})
    return out


class OtlpHttpExporter:
    def __init__(
        self,
        endpoint: str,
        service: str,
        environment: str,
        api_key: Optional[str] = None,
        flush_interval_sec: float = 2.0,
        timeout_sec: float = 3.0,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.service = service
        self.environment = environment
        self.api_key = api_key
        self.timeout_sec = timeout_sec
        self._lock = threading.Lock()
        self._spans: List[Dict[str, Any]] = []
        self._logs: List[Dict[str, Any]] = []
        self._metrics: List[Dict[str, Any]] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, args=(flush_interval_sec,), daemon=True)
        self._thread.start()

    def _resource(self) -> Dict[str, Any]:
        return {
            "attributes": _encode_attrs(
                {
                    "service.name": self.service,
                    "deployment.environment.name": self.environment,
                    "telemetry.sdk.name": "airlock-observe-python",
                    "telemetry.sdk.language": "python",
                }
            )
        }

    def record_span(
        self,
        *,
        trace_id: str,
        span_id: str,
        name: str,
        start_nano: str,
        end_nano: str,
        status: str,
        attributes: Dict[str, Any],
        parent_span_id: Optional[str] = None,
    ) -> None:
        span: Dict[str, Any] = {
            "traceId": trace_id,
            "spanId": span_id,
            "name": name,
            "kind": 1,
            "startTimeUnixNano": start_nano,
            "endTimeUnixNano": end_nano,
            "status": {"code": 2 if status == "error" else 1},
            "attributes": _encode_attrs(attributes),
        }
        if parent_span_id:
            span["parentSpanId"] = parent_span_id
        with self._lock:
            self._spans.append(span)

    def record_log(
        self,
        *,
        time_nano: str,
        severity: str,
        body: str,
        trace_id: str,
        span_id: str,
        attributes: Dict[str, Any],
    ) -> None:
        rec = {
            "timeUnixNano": time_nano,
            "severityText": severity,
            "body": {"stringValue": body},
            "traceId": trace_id,
            "spanId": span_id,
            "attributes": _encode_attrs(attributes),
        }
        with self._lock:
            self._logs.append(rec)

    def record_metric(
        self,
        *,
        time_nano: str,
        name: str,
        kind: str,
        value: float,
        attributes: Dict[str, Any],
    ) -> None:
        dp = {"timeUnixNano": time_nano, "asDouble": float(value), "attributes": _encode_attrs(attributes)}
        if kind == "histogram":
            m = {"name": name, "histogram": {"dataPoints": [{"timeUnixNano": time_nano, "count": "1", "sum": float(value), "attributes": _encode_attrs(attributes)}]}}
        elif kind == "gauge":
            m = {"name": name, "gauge": {"dataPoints": [dp]}}
        else:
            m = {"name": name, "sum": {"dataPoints": [dp], "isMonotonic": True}}
        with self._lock:
            self._metrics.append(m)

    def _post(self, path: str, payload: Dict[str, Any]) -> None:
        data = json.dumps(payload).encode("utf-8")
        headers = {"content-type": "application/json"}
        if self.api_key:
            headers["authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(f"{self.endpoint}{path}", data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec):
                pass
        except Exception:
            # Never crash the host application on telemetry transport errors
            pass

    def flush(self) -> None:
        with self._lock:
            spans, self._spans = self._spans, []
            logs, self._logs = self._logs, []
            metrics, self._metrics = self._metrics, []
        if spans:
            self._post(
                "/v1/traces",
                {"resourceSpans": [{"resource": self._resource(), "scopeSpans": [{"spans": spans}]}]},
            )
        if logs:
            self._post(
                "/v1/logs",
                {"resourceLogs": [{"resource": self._resource(), "scopeLogs": [{"logRecords": logs}]}]},
            )
        if metrics:
            self._post(
                "/v1/metrics",
                {"resourceMetrics": [{"resource": self._resource(), "scopeMetrics": [{"metrics": metrics}]}]},
            )

    def _loop(self, interval: float) -> None:
        while not self._stop.wait(interval):
            self.flush()

    def shutdown(self) -> None:
        self._stop.set()
        self.flush()
