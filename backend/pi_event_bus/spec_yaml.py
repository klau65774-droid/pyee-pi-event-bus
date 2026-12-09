"""Safe AsyncAPI / Pi Event Bus YAML policy compiler."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

import yaml

from .errors import PayloadValidationError, PolicyBoundsError


@dataclass(frozen=True)
class PiEventPolicy:
    """Bounded Raspberry Pi 4B (4 GB RAM) event bus runtime policy."""

    total_ram_mb: int = 4096
    os_reserve_mb: int = 1536
    max_ai_ram_mb: int = 2560
    thermal_warn_c: float = 75.0
    thermal_critical_c: float = 80.0
    max_queue_depth: int = 512
    max_listeners_per_event: int = 32
    listener_timeout_ms: float = 50.0
    breaker_failure_threshold: int = 3
    breaker_reset_ms: float = 5000.0
    shed_telemetry_on_warn: bool = True
    throttle_inference_on_critical: bool = True
    require_strict_json: bool = True
    redact_payloads: bool = True
    enable_wal_journal: bool = True


@dataclass(frozen=True)
class CompiledEventBusSpec:
    """Compiled policy and channel descriptors from an AsyncAPI or edge YAML spec."""

    title: str
    spec_version: str
    channels: tuple[str, ...]
    policy: PiEventPolicy
    features: tuple[str, ...]


def validate_policy_bounds(policy: PiEventPolicy) -> PiEventPolicy:
    """Validate Raspberry Pi 4B RAM, thermal, and queue safety invariants."""
    for value in (
        policy.total_ram_mb,
        policy.os_reserve_mb,
        policy.max_ai_ram_mb,
        policy.max_queue_depth,
        policy.max_listeners_per_event,
        policy.breaker_failure_threshold,
    ):
        if not isinstance(value, int) or isinstance(value, bool):
            raise PolicyBoundsError("Policy RAM, queue and listener limits must be integers")
    if policy.total_ram_mb < 512 or policy.total_ram_mb > 4096 or policy.os_reserve_mb < 256:
        raise PolicyBoundsError("Total or reserved RAM is outside Pi 4B bounds")
    if policy.os_reserve_mb >= policy.total_ram_mb:
        raise PolicyBoundsError("OS reserve RAM must be strictly less than total RAM")
    if policy.max_ai_ram_mb <= 0 or policy.max_ai_ram_mb > min(2560, policy.total_ram_mb - policy.os_reserve_mb):
        raise PolicyBoundsError(
            "max_ai_ram_mb must be positive and no more than 2560 MB and available RAM"
        )
    for numeric in (policy.thermal_warn_c, policy.thermal_critical_c, policy.listener_timeout_ms, policy.breaker_reset_ms):
        if isinstance(numeric, bool) or not isinstance(numeric, (int, float)) or not math.isfinite(numeric):
            raise PolicyBoundsError("Thermal and timing values must be finite numbers")
    if policy.thermal_critical_c <= policy.thermal_warn_c:
        raise PolicyBoundsError("thermal_critical_c must be strictly greater than thermal_warn_c")
    if policy.thermal_warn_c > 75 or policy.thermal_critical_c > 80:
        raise PolicyBoundsError("Thermal thresholds must not exceed the 75 C warning and 80 C critical limits")
    if policy.max_queue_depth < 1 or policy.max_queue_depth > 8192:
        raise PolicyBoundsError("max_queue_depth must be within 1..8192")
    if policy.max_listeners_per_event < 1 or policy.max_listeners_per_event > 256:
        raise PolicyBoundsError("max_listeners_per_event must be within 1..256")
    if not 0.0 < policy.listener_timeout_ms <= 5000.0:
        raise PolicyBoundsError("listener_timeout_ms must be within (0, 5000]")
    if policy.breaker_failure_threshold < 1 or policy.breaker_failure_threshold > 20:
        raise PolicyBoundsError("breaker_failure_threshold must be within 1..20")
    if not 0.0 < policy.breaker_reset_ms <= 60000.0:
        raise PolicyBoundsError("breaker_reset_ms must be within (0, 60000]")
    return policy


def compile_event_bus_spec(raw: bytes | str) -> CompiledEventBusSpec:
    """Compile AsyncAPI or Pi Event Bus YAML into a bounded PiEventPolicy."""
    raw_bytes = raw.encode("utf-8", errors="surrogatepass") if isinstance(raw, str) else raw
    if b"!!python/" in raw_bytes:
        raise PayloadValidationError("Unsafe YAML !!python tag rejected", code="UNSAFE_YAML_TAG")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
        doc: Any = yaml.safe_load(text)
    except UnicodeDecodeError as exc:
        raise PayloadValidationError("Invalid UTF-8 YAML specification", code="INVALID_UTF8") from exc
    except yaml.YAMLError as exc:
        raise PayloadValidationError("Malformed YAML specification", code="MALFORMED_YAML") from exc

    if not isinstance(doc, dict):
        raise PolicyBoundsError("Event bus specification root must be a YAML mapping")

    raw_info = doc.get("info")
    info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
    title = str(info.get("title") or doc.get("title") or "edge-event-bus")
    version = str(doc.get("asyncapi") or info.get("version") or "1.0.0")

    raw_channels = doc.get("channels")
    if isinstance(raw_channels, dict):
        channels = tuple(str(k) for k in raw_channels)
    elif isinstance(raw_channels, list):
        channels = tuple(str(x) for x in raw_channels)
    else:
        channels = ()

    if not channels and "asyncapi" not in doc and "events" not in doc and "pi_bus_policy" not in doc:
        raise PolicyBoundsError("Specification lacks asyncapi, channels, events, or pi_bus_policy")

    raw_policy_block = doc.get("pi_bus_policy")
    policy_block: dict[str, Any] = raw_policy_block if isinstance(raw_policy_block, dict) else {}
    try:
        policy = validate_policy_bounds(
            PiEventPolicy(
            total_ram_mb=int(policy_block.get("total_ram_mb", 4096)),
            os_reserve_mb=int(policy_block.get("os_reserve_mb", 1536)),
            max_ai_ram_mb=int(policy_block.get("max_ai_ram_mb", 2560)),
            thermal_warn_c=float(policy_block.get("thermal_warn_c", 75.0)),
            thermal_critical_c=float(policy_block.get("thermal_critical_c", 80.0)),
            max_queue_depth=int(policy_block.get("max_queue_depth", 512)),
            max_listeners_per_event=int(policy_block.get("max_listeners_per_event", 32)),
            listener_timeout_ms=float(policy_block.get("listener_timeout_ms", 50.0)),
            breaker_failure_threshold=int(policy_block.get("breaker_failure_threshold", 3)),
            breaker_reset_ms=float(policy_block.get("breaker_reset_ms", 5000.0)),
            )
        )
    except (TypeError, ValueError, OverflowError) as exc:
        raise PolicyBoundsError("Invalid numeric value in event bus policy") from exc

    features = [
        "priority_lanes",
        "ram_4gb_backpressure",
        "thermal_shedding",
        "wal_journal",
        "rfc8259_admission",
        "listener_timeout_isolation",
        "credential_redaction",
    ]
    if channels:
        features.append("channel_bindings")
    return CompiledEventBusSpec(
        title=title,
        spec_version=version,
        channels=channels,
        policy=policy,
        features=tuple(features),
    )
