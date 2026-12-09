"""Anti-pickle admission, strict RFC-8259 JSON gate, 15-class OOD redaction, and replay fence."""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from .errors import PayloadValidationError, ReplaySandboxError, SecurityRedactionError

MAX_PAYLOAD_BYTES = 262_144
MAX_JSON_DEPTH = 32
MAX_REPLAY_ENTRIES = 1024

SUPPORTED_REDACTION_CLASSES: tuple[str, ...] = (
    "aws_access_key",
    "aws_secret_key",
    "openai_api_key",
    "anthropic_api_key",
    "github_token",
    "google_api_key",
    "slack_token",
    "stripe_key",
    "jwt_token",
    "bearer_token",
    "pem_private_key",
    "database_uri_secret",
    "generic_kv_secret",
    "email_address",
    "phone_number",
)

_PICKLE_OPCODES = (
    b"\x80\x02",
    b"\x80\x03",
    b"\x80\x04",
    b"\x80\x05",
    b"c__builtin__",
    b"cbuiltins\n",
    b"cposix\n",
    b"cnt\n",
    b"cos\nsystem",
    b"!!python/",
)

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"<\|im_(?:start|end)\|>", re.IGNORECASE),
    re.compile(r"(?:^|\n)[ \t]*system\s*:\s*override\b", re.IGNORECASE),
    re.compile(r"\bexfiltrate\s+(?:secrets?|tokens?|env)\b", re.IGNORECASE),
)

_AUTHORIZATION_BEARER = re.compile(
    r"\bauthorization['\"]?[ \t]*[:=][ \t]*(?:['\"][ \t]*)?(?P<bearer>bearer[ \t]+[A-Za-z0-9._~+/-]+=*)",
    re.IGNORECASE,
)
_FIELD_BEARER = re.compile(r"\bBearer[ \t]+[A-Za-z0-9._~+/-]+=*", re.IGNORECASE)

_REDACTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
            r"[\s\S]{0,4096}?"
            r"-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
        ),
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "aws_secret_key",
        re.compile(r"(?i)\baws_secret_access_key\s*[:=]\s*[A-Za-z0-9/+=]{32,}"),
    ),
    (
        "anthropic_api_key",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}"),
    ),
    (
        "stripe_key",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    ),
    (
        "openai_api_key",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}"),
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}"),
    ),
    (
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35,}"),
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}"),
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}"),
    ),
    (
        "bearer_token",
        re.compile(r"\bBearer[ \t]+[A-Za-z0-9._~+/-]{16,}=*", re.IGNORECASE),
    ),
    (
        "database_uri_secret",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqp)://"),
    ),
    (
        "generic_kv_secret",
        re.compile(
            r"(?i)\b(?:api_key|apikey|secret_key|client_secret|access_token|auth_token|password|passwd)"
            r"\s*[:=]\s*['\"]?[A-Za-z0-9._~+/=-]{12,}['\"]?"
        ),
    ),
    (
        "email_address",
        re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,16}\b"),
    ),
    (
        "phone_number",
        re.compile(
            r"(?<![A-Za-z0-9_-])(?:"
            r"\+\d{1,3}[-\s]?\d{2,4}[-\s]?\d{3,4}[-\s]?\d{4}"
            r"|1[3-9]\d{9}"
            r"|(?:\(\d{3}\)\s*|\b\d{3}-)\d{3}-\d{4}"
            r")(?![A-Za-z0-9_-])"
        ),
    ),
)


@dataclass(frozen=True)
class PayloadGateDecision:
    """Result of anti-pickle, strict RFC-8259 JSON, and prompt-injection admission."""

    accepted: bool
    reason: str
    rejected_rule: str | None
    byte_length: int
    max_depth: int
    injection_detected: bool
    parsed_value: Any = None


@dataclass(frozen=True)
class RedactionSpan:
    """Single full-span credential/PII match."""

    rule_class: str
    start: int
    end: int
    replacement: str


@dataclass(frozen=True)
class RedactionResult:
    """Full-span redaction output."""

    redacted_text: str
    redacted_count: int
    classes_hit: tuple[str, ...]
    spans: tuple[RedactionSpan, ...]


def _measure_depth(value: Any, limit: int) -> int:
    stack: list[tuple[Any, int]] = [(value, 1)]
    max_seen = 1
    while stack:
        node, depth = stack.pop()
        if depth > limit:
            raise PayloadValidationError(f"JSON nesting depth exceeds limit ({limit})", code="DEPTH_LIMIT_EXCEEDED")
        if depth > max_seen:
            max_seen = depth
        if isinstance(node, dict):
            for k, v in node.items():
                _validate_unicode_scalar(k)
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
                elif isinstance(v, str):
                    _validate_unicode_scalar(v)
        elif isinstance(node, list):
            for v in node:
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
                elif isinstance(v, str):
                    _validate_unicode_scalar(v)
        elif isinstance(node, str):
            _validate_unicode_scalar(node)
    return max_seen


def _validate_unicode_scalar(value: str) -> None:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise PayloadValidationError("Invalid Unicode scalar in JSON string", code="INVALID_UTF8") from exc


def _reject_non_finite_constant(token: str) -> Any:
    raise PayloadValidationError(f"Non-RFC-8259 numeric constant rejected: {token}", code="NON_FINITE_NUMBER")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise PayloadValidationError("Non-finite float rejected", code="NON_FINITE_NUMBER")
    return value


def _no_duplicate_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise PayloadValidationError("Duplicate JSON key rejected", code="DUPLICATE_JSON_KEY")
        out[k] = v
    return out


def parse_strict_json(
    raw: bytes | str,
    *,
    max_bytes: int = MAX_PAYLOAD_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> tuple[Any, int]:
    """Decode strict RFC-8259 JSON, rejecting pickle headers, NaN/Inf, duplicate keys, and excess depth."""
    return _parse_json(raw, max_bytes=max_bytes, max_depth=max_depth, reject_unsafe_payloads=True)


def parse_json_envelope(raw: bytes, *, max_bytes: int, max_depth: int) -> tuple[Any, int]:
    """Validate transport JSON without interpreting diagnostic strings as event payloads."""
    return _parse_json(raw, max_bytes=max_bytes, max_depth=max_depth, reject_unsafe_payloads=False)


def _parse_json(
    raw: bytes | str,
    *,
    max_bytes: int,
    max_depth: int,
    reject_unsafe_payloads: bool,
) -> tuple[Any, int]:
    raw_bytes = raw.encode("utf-8", errors="surrogatepass") if isinstance(raw, str) else raw
    if len(raw_bytes) == 0:
        raise PayloadValidationError("Empty event payload rejected", code="EMPTY_PAYLOAD")
    if len(raw_bytes) > max_bytes:
        raise PayloadValidationError(
            f"Event payload exceeds {max_bytes} byte limit", code="PAYLOAD_TOO_LARGE"
        )

    if reject_unsafe_payloads:
        for sig in _PICKLE_OPCODES:
            if sig in raw_bytes[:128] or (sig.startswith(b"!!") and sig in raw_bytes):
                raise PayloadValidationError("Unsafe pickle/YAML deserialization payload rejected", code="PICKLE_REJECTED")

    if raw_bytes.startswith(b"\xef\xbb\xbf") or raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise PayloadValidationError("Byte-order mark rejected under strict RFC-8259 admission", code="BOM_REJECTED")

    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise PayloadValidationError("Invalid UTF-8 byte sequence rejected", code="INVALID_UTF8") from exc

    # Reject raw ASCII control characters (0x00..0x1F except whitespace outside strings is handled by json,
    # while json.loads(strict=True) rejects unescaped control chars inside strings).
    if "\x00" in text:
        raise PayloadValidationError("NUL byte rejected in event payload", code="NUL_BYTE_REJECTED")

    try:
        parsed = json.loads(
            text,
            strict=True,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
            object_pairs_hook=_no_duplicate_object_pairs,
        )
    except PayloadValidationError:
        raise
    except RecursionError as exc:
        raise PayloadValidationError(
            f"JSON nesting depth exceeds parser limit ({max_depth})",
            code="DEPTH_LIMIT_EXCEEDED",
        ) from exc
    except json.JSONDecodeError as exc:
        raise PayloadValidationError(f"Malformed RFC-8259 JSON rejected: {exc.msg}", code="MALFORMED_JSON") from exc
    except ValueError as exc:
        raise PayloadValidationError("JSON numeric value exceeds parser limits", code="MALFORMED_JSON") from exc

    depth = _measure_depth(parsed, max_depth)
    return parsed, depth


def detect_prompt_injection(text: str) -> bool:
    """Detect indirect prompt-injection or tool-hijack markers in untrusted event payloads."""
    return any(pattern.search(text) is not None for pattern in _INJECTION_PATTERNS)


def _parsed_has_prompt_injection(value: Any) -> bool:
    """Inspect decoded JSON strings so escaped line breaks retain their meaning."""
    pending = [value]
    while pending:
        node = pending.pop()
        if isinstance(node, str):
            if detect_prompt_injection(node):
                return True
        elif isinstance(node, dict):
            pending.extend(node.keys())
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    return False


def evaluate_payload_gate(
    raw: bytes | str,
    *,
    max_bytes: int = MAX_PAYLOAD_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> PayloadGateDecision:
    """Evaluate strict admission gate without raising for diagnostic audit inspection."""
    raw_bytes = raw.encode("utf-8", errors="surrogatepass") if isinstance(raw, str) else raw
    try:
        parsed, depth = parse_strict_json(raw_bytes, max_bytes=max_bytes, max_depth=max_depth)
    except PayloadValidationError as exc:
        return PayloadGateDecision(
            accepted=False,
            reason=exc.message,
            rejected_rule=exc.code,
            byte_length=len(raw_bytes),
            max_depth=0,
            injection_detected=False,
            parsed_value=None,
        )

    serialized = json.dumps(parsed, ensure_ascii=False)
    injected = detect_prompt_injection(serialized) or _parsed_has_prompt_injection(parsed)
    if injected:
        return PayloadGateDecision(
            accepted=False,
            reason="Indirect prompt-injection directive quarantined by payload firewall",
            rejected_rule="PROMPT_INJECTION_QUARANTINED",
            byte_length=len(raw_bytes),
            max_depth=depth,
            injection_detected=True,
            parsed_value=parsed,
        )

    return PayloadGateDecision(
        accepted=True,
        reason="Strict RFC-8259 JSON accepted with zero unsafe opcodes or injection directives",
        rejected_rule=None,
        byte_length=len(raw_bytes),
        max_depth=depth,
        injection_detected=False,
        parsed_value=parsed,
    )


def redact_edge_text(text: str) -> RedactionResult:
    """Redact all 15 OOD credential and PII classes with exact full-span replacements."""
    return _redact_edge_text(text, authorization_context=False)


def _redact_edge_text(text: str, *, authorization_context: bool) -> RedactionResult:
    if len(text.encode("utf-8", errors="replace")) > MAX_PAYLOAD_BYTES:
        raise SecurityRedactionError("Redaction input exceeds maximum allowed payload bytes")

    candidates: list[tuple[int, int, str]] = []
    for match in _AUTHORIZATION_BEARER.finditer(text):
        start, end = match.span("bearer")
        candidates.append((start, end, "bearer_token"))
    if authorization_context:
        for match in _FIELD_BEARER.finditer(text):
            start, end = match.span()
            candidates.append((start, end, "bearer_token"))
    for rule_class, pattern in _REDACTION_RULES:
        if rule_class == "database_uri_secret":
            candidates.extend(_database_uri_spans(text, pattern))
            continue
        for match in pattern.finditer(text):
            if rule_class == "bearer_token":
                token = match.group().split(None, 1)[1]
                # A long ordinary word after "Bearer" is ambiguous. Preserve it
                # unless the candidate has a digit, symbol, or mixed case.
                if token.isalpha() and (token.islower() or token.isupper()):
                    continue
            start, end = match.span()
            if end > start:
                candidates.append((start, end, rule_class))

    # Merge overlaps so the tail of a longer, overlapping secret cannot leak.
    candidates.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    merged: list[tuple[int, int, str]] = []
    for start, end, rule_class in candidates:
        if merged and start < merged[-1][1]:
            prev_start, prev_end, prev_class = merged[-1]
            merged[-1] = (prev_start, max(prev_end, end), prev_class)
        else:
            merged.append((start, end, rule_class))
    accepted_spans = [
        RedactionSpan(rule_class=rule_class, start=start, end=end, replacement=f"[REDACTED:{rule_class}]")
        for start, end, rule_class in merged
    ]

    if not accepted_spans:
        return RedactionResult(redacted_text=text, redacted_count=0, classes_hit=(), spans=())

    parts: list[str] = []
    pos = 0
    for span in accepted_spans:
        parts.append(text[pos : span.start])
        parts.append(span.replacement)
        pos = span.end
    parts.append(text[pos:])

    classes_hit = tuple(dict.fromkeys(s.rule_class for s in accepted_spans))
    return RedactionResult(
        redacted_text="".join(parts),
        redacted_count=len(accepted_spans),
        classes_hit=classes_hit,
        spans=tuple(accepted_spans),
    )


def _database_uri_spans(text: str, pattern: re.Pattern[str]) -> list[tuple[int, int, str]]:
    """Find credential-bearing DB URIs with three forward-only cursors.

    Repeated scheme prefixes inside an unterminated password must not cause
    the remaining input to be rescanned for every prefix.
    """
    spans: list[tuple[int, int, str]] = []
    size = len(text)
    user_end = password_end = host_end = 0
    for match in pattern.finditer(text):
        user_start = match.end()
        user_end = max(user_end, user_start)
        while user_end < size and text[user_end] not in ":/@" and not text[user_end].isspace():
            user_end += 1
        if user_end in (user_start, size) or text[user_end] != ":":
            continue
        password_start = user_end + 1
        password_end = max(password_end, password_start)
        while password_end < size and text[password_end] != "@" and not text[password_end].isspace():
            password_end += 1
        if password_end in (password_start, size) or text[password_end] != "@":
            continue
        host_start = password_end + 1
        host_end = max(host_end, host_start)
        while host_end < size and text[host_end] not in "\"'" and not text[host_end].isspace():
            host_end += 1
        if host_end > host_start:
            spans.append((match.start(), host_end, "database_uri_secret"))
    return spans


def redact_json_value(value: Any) -> tuple[Any, int]:
    """Recursively redact strings inside a parsed JSON structure."""
    return _redact_json_value(value, authorization_context=False)


def _redact_json_value(value: Any, *, authorization_context: bool) -> tuple[Any, int]:
    total = 0
    if isinstance(value, str):
        res = _redact_edge_text(value, authorization_context=authorization_context)
        return res.redacted_text, res.redacted_count
    if isinstance(value, list):
        out_list: list[Any] = []
        for item in value:
            cleaned, cnt = _redact_json_value(item, authorization_context=authorization_context)
            out_list.append(cleaned)
            total += cnt
        return out_list, total
    if isinstance(value, dict):
        out_dict: dict[str, Any] = {}
        next_suffix: dict[str, int] = {}
        for k, v in value.items():
            key_result = redact_edge_text(str(k))
            cleaned_key = key_result.redacted_text
            key_candidate = cleaned_key
            if key_candidate in out_dict:
                suffix = next_suffix.get(cleaned_key, 1)
                while f"{cleaned_key}#{suffix}" in out_dict:
                    suffix += 1
                key_candidate = f"{cleaned_key}#{suffix}"
                next_suffix[cleaned_key] = suffix + 1
            cleaned_v, cnt = _redact_json_value(v, authorization_context=str(k).casefold() == "authorization")
            out_dict[key_candidate] = cleaned_v
            total += cnt + key_result.redacted_count
        return out_dict, total
    return value, 0


class AuditReplaySandbox:
    """Bounded TTL idempotency ledger isolating audit replays from process state."""

    def __init__(self, ttl_seconds: int = 300, max_entries: int = MAX_REPLAY_ENTRIES) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[float, str]] = OrderedDict()

    def _evict_expired(self, now: float) -> None:
        expired = [k for k, (ts, _) in self._entries.items() if now - ts > self._ttl_seconds]
        for k in expired:
            self._entries.pop(k, None)

    def check_or_record(self, idempotency_key: str, payload_digest: str, *, record: bool = True) -> dict[str, Any]:
        """Verify whether an idempotency key was already seen or record a new isolated replay."""
        cleaned_key = idempotency_key.strip()
        if not cleaned_key or len(cleaned_key) > 128:
            raise ReplaySandboxError("Idempotency key must be 1..128 characters")
        now = time.monotonic()
        with self._lock:
            self._evict_expired(now)
            existing = self._entries.get(cleaned_key)
            if existing is not None:
                _, prev_digest = existing
                status = "idempotent_hit" if prev_digest == payload_digest else "payload_conflict"
                if status == "payload_conflict":
                    raise ReplaySandboxError("Idempotency key already bound to a different payload digest")
                return {
                    "sandbox_mode": "audit_sandbox",
                    "idempotency_key": cleaned_key,
                    "status": status,
                    "recorded": False,
                    "active_entries": len(self._entries),
                }
            if record:
                if len(self._entries) >= self._max_entries:
                    self._entries.popitem(last=False)
                self._entries[cleaned_key] = (now, payload_digest)
            return {
                "sandbox_mode": "audit_sandbox",
                "idempotency_key": cleaned_key,
                "status": "recorded" if record else "dry_check",
                "recorded": record,
                "active_entries": len(self._entries),
            }


def payload_sha256(text: str) -> str:
    """Return deterministic SHA-256 hex digest of normalized payload text."""
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
