"""
Zero-eval safe path reader, declarative predicate evaluator, and PII/secret redactor.
Never invokes Python `@property` descriptors or arbitrary `__getattr__` methods (zero side effects).
"""
from __future__ import annotations

import inspect
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence

FORBIDDEN_SEGMENTS = frozenset(
    {
        "__proto__",
        "prototype",
        "constructor",
        "__class__",
        "__bases__",
        "__subclasses__",
        "__globals__",
        "__builtins__",
        "__dict__",
        "__code__",
        "__closure__",
        "__init__",
        "__new__",
        "__mro__",
        "process",
        "env",
        "environ",
        "globalThis",
    }
)

SENSITIVE_KEY_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[-_]?key|auth(orization)?|cookie|session|private[-_]?key|credential|email|phone|ssn|social[-_]?security|credit[-_]?card|card[-_]?number|cvv|iban)",
    re.IGNORECASE,
)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
SECRET_PREFIX_RE = re.compile(r"\b(sk_(?:live|test)_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def redact_string(val: str) -> str:
    out = JWT_RE.sub("[REDACTED_JWT]", val)
    out = SECRET_PREFIX_RE.sub("[REDACTED_KEY]", out)
    out = EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = CARD_RE.sub("[REDACTED_CARD]", out)
    return out


def _safe_step(obj: Any, seg: str) -> Any:
    if obj is None or seg in FORBIDDEN_SEGMENTS or seg.startswith("__"):
        return None
    if isinstance(obj, dict):
        if seg in obj:
            return obj[seg]
        if seg.isdigit():
            idx = int(seg)
            if idx in obj:
                return obj[idx]
        return None
    if isinstance(obj, (list, tuple)):
        if seg.isdigit():
            idx = int(seg)
            return obj[idx] if 0 <= idx < len(obj) else None
        return None
    # Inspect statically without triggering @property, __getattr__, or descriptors
    try:
        static = inspect.getattr_static(obj, seg)
    except AttributeError:
        return None
    if isinstance(static, property) or hasattr(static, "__get__") and not isinstance(static, (int, float, str, bool, bytes, list, dict, tuple, set)):
        # Check whether it's a plain instance attribute stored in __dict__
        inst_dict = object.__getattribute__(obj, "__dict__") if hasattr(obj, "__dict__") else None
        if isinstance(inst_dict, dict) and seg in inst_dict:
            return inst_dict[seg]
        return None
    # Plain attribute in instance __dict__ or slot value (never call methods)
    if callable(static):
        return None
    return static


def read_safe_path(ctx: Dict[str, Any], path: str, max_depth: int = 8) -> Any:
    parts = [p for p in path.split(".") if p]
    if not parts or len(parts) > max_depth:
        return None
    cur: Any = ctx
    for seg in parts:
        if seg in FORBIDDEN_SEGMENTS or seg.startswith("__"):
            return None
        cur = _safe_step(cur, seg)
        if cur is None:
            return None
    return cur


def evaluate_predicates(ctx: Dict[str, Any], predicates: Sequence[Dict[str, Any]]) -> bool:
    for p in predicates:
        val = read_safe_path(ctx, str(p.get("path", "")))
        if "exists" in p and p["exists"] is not None:
            if (val is not None) != bool(p["exists"]):
                return False
        if "eq" in p and val != p["eq"]:
            return False
        if "neq" in p and val == p["neq"]:
            return False
        if "gt" in p and p["gt"] is not None:
            if not isinstance(val, (int, float)) or isinstance(val, bool) or not (val > p["gt"]):
                return False
        if "gte" in p and p["gte"] is not None:
            if not isinstance(val, (int, float)) or isinstance(val, bool) or not (val >= p["gte"]):
                return False
        if "lt" in p and p["lt"] is not None:
            if not isinstance(val, (int, float)) or isinstance(val, bool) or not (val < p["lt"]):
                return False
        if "lte" in p and p["lte"] is not None:
            if not isinstance(val, (int, float)) or isinstance(val, bool) or not (val <= p["lte"]):
                return False
        if "contains" in p and p["contains"] is not None:
            if not isinstance(val, str) or str(p["contains"]) not in val:
                return False
        if "startsWith" in p and p["startsWith"] is not None:
            if not isinstance(val, str) or not val.startswith(str(p["startsWith"])):
                return False
    return True


def capture_attributes(
    ctx: Dict[str, Any],
    capture_spec: Dict[str, Dict[str, Any]],
    *,
    redact_pii: bool = True,
    extra_redact_keys: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    extra = {k.lower() for k in (extra_redact_keys or ())}
    out: Dict[str, Any] = {}
    for attr_name, field in capture_spec.items():
        path = str(field.get("path", ""))
        max_len = int(field.get("maxLen", 256))
        if redact_pii and (
            SENSITIVE_KEY_RE.search(attr_name)
            or SENSITIVE_KEY_RE.search(path)
            or attr_name.lower() in extra
        ):
            out[attr_name] = "[REDACTED]"
            continue
        raw = read_safe_path(ctx, path)
        if raw is None:
            continue
        ftype = field.get("type", "string")
        if ftype == "boolean":
            out[attr_name] = bool(raw)
        elif ftype == "number":
            if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                out[attr_name] = float(raw) if isinstance(raw, float) else int(raw)
        else:
            s = str(raw)
            if redact_pii:
                s = redact_string(s)
            if len(s) > max_len:
                s = s[:max_len] + "..."
            out[attr_name] = s
    return out
