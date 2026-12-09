"""Typed domain exceptions for pyee-pi-event-bus."""

from __future__ import annotations


class PiEventBusError(Exception):
    """Base error with safe client-facing code and message."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class UpstreamBaselineError(PiEventBusError):
    """Raised when pinned jfhbrook/pyee baseline provenance fails."""

    def __init__(self, message: str) -> None:
        super().__init__("UPSTREAM_BASELINE_ERROR", message, status_code=500)


class PayloadValidationError(PiEventBusError):
    """Raised on pickle, malformed UTF-8, or non-RFC-8259 JSON admission failures."""

    def __init__(self, message: str, code: str = "PAYLOAD_VALIDATION_ERROR") -> None:
        super().__init__(code, message, status_code=400)


class PolicyBoundsError(PiEventBusError):
    """Raised when Raspberry Pi 4B RAM, thermal, or queue policy bounds are exceeded."""

    def __init__(self, message: str) -> None:
        super().__init__("POLICY_BOUNDS_ERROR", message, status_code=422)


class ReplaySandboxError(PiEventBusError):
    """Raised when an idempotent replay key collides or exceeds sandbox quota."""

    def __init__(self, message: str) -> None:
        super().__init__("REPLAY_SANDBOX_ERROR", message, status_code=409)


class SecurityRedactionError(PiEventBusError):
    """Raised when security redaction or prompt-injection inspection encounters invalid input."""

    def __init__(self, message: str) -> None:
        super().__init__("SECURITY_REDACTION_ERROR", message, status_code=400)


class BenchmarkProvenanceError(PiEventBusError):
    """Raised when benchmark provenance or sealed manifest verification fails closed."""

    def __init__(self, message: str) -> None:
        super().__init__("BENCHMARK_PROVENANCE_ERROR", message, status_code=500)
