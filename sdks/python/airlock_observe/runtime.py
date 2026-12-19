"""
Live Observations runtime for Python.
- Python 3.12+: zero-code-change runtime hooking via PEP 669 `sys.monitoring`
  (returns `sys.monitoring.DISABLE` for untouched code objects -> near-zero overhead).
- Python 3.9+: also supports explicit `@observe(module, symbol)` decorator (sync & async).
- W3C `traceparent` context propagation via `contextvars`.
"""
from __future__ import annotations

import contextvars
import functools
import inspect
import json
import os
import re
import sys
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar

from .otlp import OtlpHttpExporter, new_span_id, new_trace_id, now_unix_nano
from .safe_eval import capture_attributes, evaluate_predicates, read_safe_path

F = TypeVar("F", bound=Callable[..., Any])

_TRACE_CTX: contextvars.ContextVar[Optional[Tuple[str, Optional[str]]]] = contextvars.ContextVar(
    "airlock_trace_ctx", default=None
)
_TRACEPARENT_RE = re.compile(r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$", re.IGNORECASE)


def parse_traceparent(header: Optional[str]) -> Optional[Tuple[str, str]]:
    if not header:
        return None
    m = _TRACEPARENT_RE.match(header.strip())
    if not m:
        return None
    trace_id, parent_span_id = m.group(2).lower(), m.group(3).lower()
    if set(trace_id) == {"0"} or set(parent_span_id) == {"0"}:
        return None
    return (trace_id, parent_span_id)


def set_trace_context(trace_id: str, parent_span_id: Optional[str] = None) -> contextvars.Token[Any]:
    return _TRACE_CTX.set((trace_id, parent_span_id))


def reset_trace_context(token: contextvars.Token[Any]) -> None:
    _TRACE_CTX.reset(token)


def get_trace_context() -> Optional[Tuple[str, Optional[str]]]:
    return _TRACE_CTX.get()


def _normalize_mod(path: str, root_dir: str = "") -> str:
    p = path.replace("\\", "/")
    if root_dir:
        rd = root_dir.replace("\\", "/").rstrip("/") + "/"
        if p.startswith(rd):
            p = p[len(rd) :]
    p = p.lstrip("./")
    if p.endswith(".py"):
        p = p[:-3]
    return p


class _GuardState:
    __slots__ = ("window_start", "events", "cpu_ms", "tripped_until")

    def __init__(self, now: float) -> None:
        self.window_start = now
        self.events = 0
        self.cpu_ms = 0.0
        self.tripped_until = 0.0


class ObservationRuntime:
    def __init__(self) -> None:
        self.service = "python-app"
        self.environment = "development"
        self.control_url: Optional[str] = None
        self.api_key: Optional[str] = None
        self.root_dir: str = os.getcwd()
        self.max_probe_cpu_ms_per_sec: float = 25.0
        self.redact_attributes: List[str] = []

        self.exporter: Optional[OtlpHttpExporter] = None
        self._lock = threading.RLock()
        self._by_target: Dict[str, List[Dict[str, Any]]] = {}
        self._by_symbol: Dict[str, List[Tuple[str, List[Dict[str, Any]]]]] = {}
        self._guards: Dict[str, _GuardState] = {}
        self._revision: int = -1
        self._poll_stop = threading.Event()
        self._poll_thread: Optional[threading.Thread] = None
        self._local = threading.local()
        self._tool_id: Optional[int] = None

    def init(
        self,
        *,
        service: str,
        environment: str = "development",
        control_url: Optional[str] = None,
        otlp_endpoint: Optional[str] = None,
        api_key: Optional[str] = None,
        poll_interval_sec: float = 2.0,
        root_dir: Optional[str] = None,
        enable_sys_monitoring: bool = True,
        max_probe_cpu_ms_per_sec: float = 25.0,
        redact_attributes: Optional[List[str]] = None,
    ) -> "ObservationRuntime":
        self.service = service
        self.environment = environment
        self.control_url = control_url.rstrip("/") if control_url else None
        self.api_key = api_key
        self.root_dir = root_dir or os.getcwd()
        self.max_probe_cpu_ms_per_sec = max_probe_cpu_ms_per_sec
        self.redact_attributes = list(redact_attributes or [])

        endpoint = (otlp_endpoint or control_url or "").rstrip("/")
        if endpoint:
            self.exporter = OtlpHttpExporter(
                endpoint=endpoint,
                service=service,
                environment=environment,
                api_key=api_key,
            )

        if enable_sys_monitoring:
            self._install_sys_monitoring()

        if self.control_url:
            self.poll_once()
            self._poll_stop.clear()
            self._poll_thread = threading.Thread(
                target=self._poll_loop, args=(poll_interval_sec,), daemon=True
            )
            self._poll_thread.start()
        return self

    def set_observations(self, records: List[Dict[str, Any]]) -> None:
        by_target: Dict[str, List[Dict[str, Any]]] = {}
        by_symbol: Dict[str, List[Tuple[str, List[Dict[str, Any]]]]] = {}
        for rec in records:
            if rec.get("status") != "active":
                continue
            spec = rec.get("spec", {})
            target = spec.get("target", {})
            mod = _normalize_mod(str(target.get("module", "")))
            sym = str(target.get("symbol", ""))
            if not mod or not sym:
                continue
            key = f"{mod}#{sym}"
            by_target.setdefault(key, []).append(rec)
        for key, recs in by_target.items():
            mod, sym = key.split("#", 1)
            short_sym = sym.split(".")[-1]
            by_symbol.setdefault(short_sym, []).append((mod, recs))
        with self._lock:
            self._by_target = by_target
            self._by_symbol = by_symbol
        if self._tool_id is not None and hasattr(sys, "monitoring"):
            sys.monitoring.restart_events()

    def active_count(self) -> int:
        with self._lock:
            return sum(len(v) for v in self._by_target.values())

    def poll_once(self) -> None:
        if not self.control_url:
            return
        qs = urllib.parse.urlencode({"service": self.service, "environment": self.environment})
        url = f"{self.control_url}/api/observations/poll?{qs}"
        headers: Dict[str, str] = {}
        if self.api_key:
            headers["authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            rev = int(data.get("revision", 0))
            obs = data.get("observations", [])
            if rev != self._revision or self.active_count() != len(obs):
                self._revision = rev
                self.set_observations(obs)
        except Exception:
            pass

    def _poll_loop(self, interval: float) -> None:
        while not self._poll_stop.wait(interval):
            self.poll_once()

    def _match_active(self, mod: str, sym: str) -> List[Dict[str, Any]]:
        norm_mod = _normalize_mod(mod, self.root_dir)
        key = f"{norm_mod}#{sym}"
        with self._lock:
            recs = self._by_target.get(key)
            if not recs:
                # Suffix match (e.g. probe module `checkout/validate.py` matching `/abs/src/checkout/validate.py`)
                short = sym.split(".")[-1]
                for target_mod, cand in self._by_symbol.get(short, ()):
                    if norm_mod == target_mod or norm_mod.endswith("/" + target_mod) or target_mod.endswith("/" + norm_mod):
                        recs = cand
                        break
        if not recs:
            return []
        now = time.time()
        out: List[Dict[str, Any]] = []
        for r in recs:
            exp = r.get("expiresAt")
            if exp:
                try:
                    dt = datetime.fromisoformat(exp.replace("Z", "+00:00"))
                    if dt.timestamp() <= now:
                        continue
                except Exception:
                    pass
            out.append(r)
        return out

    def _check_rate_and_breaker(self, spec: Dict[str, Any]) -> Optional[_GuardState]:
        pid = str(spec.get("id", ""))
        now = time.monotonic()
        with self._lock:
            st = self._guards.get(pid)
            if st is None:
                st = _GuardState(now)
                self._guards[pid] = st
            if st.tripped_until > now:
                return None
            if now - st.window_start >= 1.0:
                st.window_start = now
                st.events = 0
                st.cpu_ms = 0.0
            max_ev = int(spec.get("maxEventsPerSec", 50))
            if st.events >= max_ev:
                return None
            st.events += 1
            return st

    def _evaluate_and_emit(
        self,
        spec: Dict[str, Any],
        ctx: Dict[str, Any],
        *,
        trace_id: str,
        span_id: str,
        parent_span_id: Optional[str],
        start_nano: str,
        end_nano: str,
        duration_ms: float,
        is_error: bool,
    ) -> None:
        guard = self._check_rate_and_breaker(spec)
        if guard is None:
            return
        t0 = time.perf_counter()
        try:
            when = spec.get("when") or []
            if when and not evaluate_predicates(ctx, when):
                return
            captured = capture_attributes(
                ctx,
                spec.get("capture") or {},
                redact_pii=bool(spec.get("redactPii", True)),
                extra_redact_keys=self.redact_attributes,
            )
            target = spec.get("target") or {}
            base_attrs: Dict[str, Any] = {
                "airlock.observation.id": spec["id"],
                "code.filepath": target.get("module", ""),
                "code.function": target.get("symbol", ""),
                "airlock.observation.at": spec.get("at", "return"),
                **captured,
            }
            if is_error and isinstance(ctx.get("error"), BaseException):
                err = ctx["error"]
                base_attrs["exception.type"] = type(err).__name__
                base_attrs["exception.message"] = str(err)[:512]

            emit = spec.get("emit") or {}
            if emit.get("span") and self.exporter:
                self.exporter.record_span(
                    trace_id=trace_id,
                    span_id=span_id,
                    parent_span_id=parent_span_id,
                    name=str(emit.get("event") or target.get("symbol") or "observation"),
                    start_nano=start_nano,
                    end_nano=end_nano,
                    status="error" if is_error else "ok",
                    attributes=base_attrs,
                )
            if emit.get("event") and self.exporter:
                body = str(emit["event"])
                if is_error and isinstance(ctx.get("error"), BaseException):
                    body = f"{body}: {ctx['error']}"
                self.exporter.record_log(
                    time_nano=end_nano,
                    severity="ERROR" if is_error else "INFO",
                    body=body,
                    trace_id=trace_id,
                    span_id=span_id,
                    attributes=base_attrs,
                )
            metric = emit.get("metric")
            if metric and self.exporter:
                val = 1.0
                if metric.get("kind") == "histogram":
                    vp = metric.get("valuePath")
                    rv = read_safe_path(ctx, vp) if vp else duration_ms
                    val = float(rv) if isinstance(rv, (int, float)) else duration_ms
                self.exporter.record_metric(
                    time_nano=end_nano,
                    name=str(metric["name"]),
                    kind=str(metric.get("kind", "counter")),
                    value=val,
                    attributes=base_attrs,
                )
        finally:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            guard.cpu_ms += elapsed_ms
            if guard.cpu_ms > self.max_probe_cpu_ms_per_sec:
                guard.tripped_until = time.monotonic() + 30.0

    # ── PEP 669 sys.monitoring zero-code-change runtime hooks (Python 3.12+) ──

    def _install_sys_monitoring(self) -> None:
        if not hasattr(sys, "monitoring"):
            return
        mon = sys.monitoring
        tool_id: Optional[int] = None
        for candidate in (4, 3, 2, 5):
            if mon.get_tool(candidate) is None:
                tool_id = candidate
                break
        if tool_id is None:
            return
        mon.use_tool_id(tool_id, "airlock-observe")
        self._tool_id = tool_id
        ev = mon.events
        # PY_START and PY_UNWIND are enabled globally (non-matching PY_START returns DISABLE;
        # PY_UNWIND only fires on uncaught frame unwinds). PY_RETURN is enabled locally per matched code object.
        mon.set_events(tool_id, ev.PY_START | ev.PY_UNWIND)
        mon.register_callback(tool_id, ev.PY_START, self._on_py_start)
        mon.register_callback(tool_id, ev.PY_RETURN, self._on_py_return)
        mon.register_callback(tool_id, ev.PY_UNWIND, self._on_py_unwind)

    def _frame_stack(self) -> List[Dict[str, Any]]:
        st = getattr(self._local, "stack", None)
        if st is None:
            st = []
            self._local.stack = st
        return st

    def _on_py_start(self, code: Any, _offset: int) -> Any:
        if not self._by_target:
            return sys.monitoring.DISABLE
        fname = code.co_filename
        sym = getattr(code, "co_qualname", code.co_name)
        active = self._match_active(fname, sym)
        if not active:
            return sys.monitoring.DISABLE

        if self._tool_id is not None:
            sys.monitoring.set_local_events(self._tool_id, code, sys.monitoring.events.PY_RETURN)

        args_list: List[Any] = []
        named_args: Dict[str, Any] = {}
        try:
            frame = sys._getframe(1)
            arg_names = code.co_varnames[: code.co_argcount]
            for name in arg_names:
                val = frame.f_locals.get(name)
                args_list.append(val)
                named_args[name] = val
        except Exception:
            pass

        tctx = get_trace_context()
        trace_id = tctx[0] if tctx else new_trace_id()
        parent_span_id = tctx[1] if tctx else None
        span_id = new_span_id()
        start_nano = now_unix_nano()
        start_perf = time.perf_counter()

        for rec in active:
            spec = rec["spec"]
            if spec.get("at") == "enter":
                self._evaluate_and_emit(
                    spec,
                    {"args": args_list, "kwargs": named_args},
                    trace_id=trace_id,
                    span_id=span_id,
                    parent_span_id=parent_span_id,
                    start_nano=start_nano,
                    end_nano=start_nano,
                    duration_ms=0.0,
                    is_error=False,
                )

        self._frame_stack().append(
            {
                "code": code,
                "active": active,
                "args": args_list,
                "kwargs": named_args,
                "trace_id": trace_id,
                "parent_span_id": parent_span_id,
                "span_id": span_id,
                "start_nano": start_nano,
                "start_perf": start_perf,
            }
        )
        return None

    def _on_py_return(self, code: Any, _offset: int, retval: Any) -> Any:
        st = self._frame_stack()
        if not st or st[-1]["code"] is not code:
            return None
        entry = st.pop()
        end_nano = now_unix_nano()
        duration_ms = (time.perf_counter() - entry["start_perf"]) * 1000.0
        for rec in entry["active"]:
            spec = rec["spec"]
            if spec.get("at") in ("return", "span"):
                self._evaluate_and_emit(
                    spec,
                    {"args": entry["args"], "kwargs": entry["kwargs"], "result": retval},
                    trace_id=entry["trace_id"],
                    span_id=entry["span_id"],
                    parent_span_id=entry["parent_span_id"],
                    start_nano=entry["start_nano"],
                    end_nano=end_nano,
                    duration_ms=duration_ms,
                    is_error=False,
                )
        return None

    def _on_py_unwind(self, code: Any, _offset: int, exception: BaseException) -> Any:
        st = self._frame_stack()
        if not st or st[-1]["code"] is not code:
            return None
        entry = st.pop()
        end_nano = now_unix_nano()
        duration_ms = (time.perf_counter() - entry["start_perf"]) * 1000.0
        for rec in entry["active"]:
            spec = rec["spec"]
            if spec.get("at") in ("unwind", "span"):
                self._evaluate_and_emit(
                    spec,
                    {"args": entry["args"], "kwargs": entry["kwargs"], "error": exception},
                    trace_id=entry["trace_id"],
                    span_id=entry["span_id"],
                    parent_span_id=entry["parent_span_id"],
                    start_nano=entry["start_nano"],
                    end_nano=end_nano,
                    duration_ms=duration_ms,
                    is_error=True,
                )
        return None

    # ── Explicit decorator (works on Python 3.9+ sync & async functions) ─────

    def observe(self, module_path: str, symbol: str) -> Callable[[F], F]:
        def decorator(fn: F) -> F:
            if inspect.iscoroutinefunction(fn):
                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    active = self._match_active(module_path, symbol)
                    if not active:
                        return await fn(*args, **kwargs)
                    tctx = get_trace_context()
                    trace_id = tctx[0] if tctx else new_trace_id()
                    parent_span_id = tctx[1] if tctx else None
                    span_id = new_span_id()
                    start_nano = now_unix_nano()
                    start_perf = time.perf_counter()
                    for rec in active:
                        if rec["spec"].get("at") == "enter":
                            self._evaluate_and_emit(
                                rec["spec"],
                                {"args": list(args), "kwargs": kwargs},
                                trace_id=trace_id,
                                span_id=span_id,
                                parent_span_id=parent_span_id,
                                start_nano=start_nano,
                                end_nano=start_nano,
                                duration_ms=0.0,
                                is_error=False,
                            )
                    try:
                        res = await fn(*args, **kwargs)
                    except BaseException as exc:
                        end_nano = now_unix_nano()
                        dur = (time.perf_counter() - start_perf) * 1000.0
                        for rec in active:
                            if rec["spec"].get("at") in ("unwind", "span"):
                                self._evaluate_and_emit(
                                    rec["spec"],
                                    {"args": list(args), "kwargs": kwargs, "error": exc},
                                    trace_id=trace_id,
                                    span_id=span_id,
                                    parent_span_id=parent_span_id,
                                    start_nano=start_nano,
                                    end_nano=end_nano,
                                    duration_ms=dur,
                                    is_error=True,
                                )
                        raise
                    end_nano = now_unix_nano()
                    dur = (time.perf_counter() - start_perf) * 1000.0
                    for rec in active:
                        if rec["spec"].get("at") in ("return", "span"):
                            self._evaluate_and_emit(
                                rec["spec"],
                                {"args": list(args), "kwargs": kwargs, "result": res},
                                trace_id=trace_id,
                                span_id=span_id,
                                parent_span_id=parent_span_id,
                                start_nano=start_nano,
                                end_nano=end_nano,
                                duration_ms=dur,
                                is_error=False,
                            )
                    return res

                return async_wrapper  # type: ignore[return-value]

            @functools.wraps(fn)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                active = self._match_active(module_path, symbol)
                if not active:
                    return fn(*args, **kwargs)
                tctx = get_trace_context()
                trace_id = tctx[0] if tctx else new_trace_id()
                parent_span_id = tctx[1] if tctx else None
                span_id = new_span_id()
                start_nano = now_unix_nano()
                start_perf = time.perf_counter()
                for rec in active:
                    if rec["spec"].get("at") == "enter":
                        self._evaluate_and_emit(
                            rec["spec"],
                            {"args": list(args), "kwargs": kwargs},
                            trace_id=trace_id,
                            span_id=span_id,
                            parent_span_id=parent_span_id,
                            start_nano=start_nano,
                            end_nano=start_nano,
                            duration_ms=0.0,
                            is_error=False,
                        )
                try:
                    res = fn(*args, **kwargs)
                except BaseException as exc:
                    end_nano = now_unix_nano()
                    dur = (time.perf_counter() - start_perf) * 1000.0
                    for rec in active:
                        if rec["spec"].get("at") in ("unwind", "span"):
                            self._evaluate_and_emit(
                                rec["spec"],
                                {"args": list(args), "kwargs": kwargs, "error": exc},
                                trace_id=trace_id,
                                span_id=span_id,
                                parent_span_id=parent_span_id,
                                start_nano=start_nano,
                                end_nano=end_nano,
                                duration_ms=dur,
                                is_error=True,
                            )
                    raise
                end_nano = now_unix_nano()
                dur = (time.perf_counter() - start_perf) * 1000.0
                for rec in active:
                    if rec["spec"].get("at") in ("return", "span"):
                        self._evaluate_and_emit(
                            rec["spec"],
                            {"args": list(args), "kwargs": kwargs, "result": res},
                            trace_id=trace_id,
                            span_id=span_id,
                            parent_span_id=parent_span_id,
                            start_nano=start_nano,
                            end_nano=end_nano,
                            duration_ms=dur,
                            is_error=False,
                        )
                return res

            return sync_wrapper  # type: ignore[return-value]

        return decorator

    def flush(self) -> None:
        if self.exporter:
            self.exporter.flush()

    def shutdown(self) -> None:
        self._poll_stop.set()
        if self._tool_id is not None and hasattr(sys, "monitoring"):
            mon = sys.monitoring
            ev = mon.events
            mon.set_events(self._tool_id, 0)
            mon.register_callback(self._tool_id, ev.PY_START, None)
            mon.register_callback(self._tool_id, ev.PY_RETURN, None)
            mon.register_callback(self._tool_id, ev.PY_UNWIND, None)
            mon.free_tool_id(self._tool_id)
            self._tool_id = None
        if self.exporter:
            self.exporter.shutdown()


default_runtime = ObservationRuntime()


def init_observations(**kwargs: Any) -> ObservationRuntime:
    return default_runtime.init(**kwargs)


def observe(module_path: str, symbol: str) -> Callable[[F], F]:
    return default_runtime.observe(module_path, symbol)
