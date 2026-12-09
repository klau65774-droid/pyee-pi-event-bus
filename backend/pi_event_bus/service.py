"""Service layer orchestrating presets, inspections, lab simulations, security audits, and benchmarks."""

from __future__ import annotations

import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .benchmark_provenance import load_verified_benchmark_report
from .bus_runtime import (
    EdgeEventSpec,
    FaultProfile,
    ListenerSpec,
    SideRunSummary,
    execute_guard_bus_burst,
    execute_upstream_pyee_burst,
)
from .config import PiEventBusSettings, get_settings
from .errors import PolicyBoundsError
from .lab_simulator import (
    BurstSimulationConfig,
    WalJournalConfig,
    run_burst_thermal_simulation,
    run_interleaved_wal_journal_benchmark,
)
from .presets import PRESET_BY_ID, PRESETS, EventBusPreset
from .security import (
    SUPPORTED_REDACTION_CLASSES,
    AuditReplaySandbox,
    evaluate_payload_gate,
    payload_sha256,
    redact_edge_text,
)
from .spec_yaml import PiEventPolicy, validate_policy_bounds
from .upstream_bridge import verify_upstream_provenance

_REPLAY_SANDBOX = AuditReplaySandbox()


def _serialize_side_summary(summary: SideRunSummary) -> dict[str, Any]:
    data = asdict(summary)
    data["trace"] = [asdict(item) for item in summary.trace]
    return data


def _serialize_preset(preset: EventBusPreset) -> dict[str, Any]:
    return {
        "preset_id": preset.preset_id,
        "title": preset.title,
        "category": preset.category,
        "description": preset.description,
        "events": [asdict(e) for e in preset.events],
        "listeners": [asdict(li) for li in preset.listeners],
        "policy": asdict(preset.policy),
        "faults": asdict(preset.faults),
    }


def get_service_meta(settings: PiEventBusSettings | None = None) -> dict[str, Any]:
    """Return service metadata, pinned upstream provenance, and live Raspberry Pi 4B defaults."""
    cfg = settings or get_settings()
    prov = verify_upstream_provenance()
    return {
        "service": "pyee-pi-event-bus",
        "version": "0.1.0",
        "hardware_target": "Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64)",
        "upstream": {
            "repo": prov.repo,
            "commit": prov.commit,
            "license": prov.license,
            "owner_type": prov.owner_type,
            "file_count": prov.file_count,
            "total_bytes": prov.total_bytes,
            "meta_sha256": prov.meta_sha256,
            "verified": prov.verified,
            "root_mode": prov.root_mode,
        },
        "defaults": {
            "total_ram_mb": cfg.total_ram_mb,
            "os_reserve_mb": cfg.os_reserve_mb,
            "max_ai_ram_mb": cfg.max_ai_ram_mb,
            "thermal_warn_c": cfg.thermal_warn_c,
            "thermal_critical_c": cfg.thermal_critical_c,
            "max_queue_depth": cfg.max_queue_depth,
            "max_listeners_per_event": cfg.max_listeners_per_event,
            "listener_timeout_ms": cfg.listener_timeout_ms,
            "breaker_failure_threshold": cfg.breaker_failure_threshold,
            "breaker_reset_ms": cfg.breaker_reset_ms,
            "sqlite_busy_timeout_ms": cfg.sqlite_busy_timeout_ms,
            "max_request_bytes": cfg.max_request_bytes,
            "max_json_depth": cfg.max_json_depth,
            "replay_ttl_seconds": cfg.replay_ttl_seconds,
        },
    }


def list_presets() -> dict[str, Any]:
    """Return all 8 deterministic Raspberry Pi 4B event-bus presets."""
    return {"presets": [_serialize_preset(p) for p in PRESETS]}


def run_inspection(
    *,
    title: str,
    description: str,
    events: list[EdgeEventSpec],
    listeners: list[ListenerSpec],
    policy: PiEventPolicy,
    faults: FaultProfile,
    preset_id: str | None = None,
) -> dict[str, Any]:
    """Run side-by-side unmodified pyee vs hardened Pi bus inspection."""
    validate_policy_bounds(policy)
    upstream = execute_upstream_pyee_burst(events, listeners, policy, faults)
    with tempfile.TemporaryDirectory(prefix="pyee_inspect_wal_") as tmpdir:
        wal_path = Path(tmpdir) / "inspect.sqlite3" if policy.enable_wal_journal else None
        guard = execute_guard_bus_burst(events, listeners, policy, faults, wal_path=wal_path)

    critical_gain = round(guard.critical_delivery_pct - upstream.critical_delivery_pct, 2)
    ram_reduction = round(upstream.peak_ai_ram_mb - guard.peak_ai_ram_mb, 2)
    return {
        "preset_id": preset_id,
        "title": title,
        "description": description,
        "upstream": _serialize_side_summary(upstream),
        "guard": _serialize_side_summary(guard),
        "comparison": {
            "critical_delivery_gain_pct": critical_gain,
            "ram_peak_reduction_mb": ram_reduction,
            "secrets_redacted_count": guard.secrets_redacted,
            "secrets_leaked_upstream": upstream.secrets_leaked,
            "wal_recovered_count": guard.wal_recovered_events,
            "lost_on_power_loss_upstream": upstream.lost_on_power_loss,
            "malicious_blocked_count": guard.blocked_malicious,
            "quarantined_listeners": guard.quarantined_listeners,
            "crashes_prevented": upstream.unhandled_listener_crashes,
            "guard_verdict": guard.status,
            "upstream_verdict": upstream.status,
        },
    }


def inspect_preset_by_id(preset_id: str) -> dict[str, Any]:
    """Run preset inspection by preset_id."""
    preset = PRESET_BY_ID.get(preset_id)
    if preset is None:
        raise PolicyBoundsError(f"Unknown preset_id: {preset_id}")
    return run_inspection(
        preset_id=preset.preset_id,
        title=preset.title,
        description=preset.description,
        events=list(preset.events),
        listeners=list(preset.listeners),
        policy=preset.policy,
        faults=preset.faults,
    )


def run_lab_simulation(burst_cfg: BurstSimulationConfig, wal_cfg: WalJournalConfig) -> dict[str, Any]:
    """Execute Axis 1 burst/thermal/RAM simulation and Axis 2 SQLite WAL crash recovery."""
    burst = run_burst_thermal_simulation(burst_cfg)
    wal_journal = run_interleaved_wal_journal_benchmark(wal_cfg)
    return {"burst": burst, "wal_journal": wal_journal}


def run_security_audit(
    *,
    payload_text: str | None,
    log_text: str,
    idempotency_key: str | None = None,
    record_replay: bool = True,
) -> dict[str, Any]:
    """Evaluate anti-pickle / strict RFC-8259 gate, idempotent replay sandbox, and 15-class OOD redaction."""
    gate_target = payload_text if payload_text is not None else "{}"
    gate = evaluate_payload_gate(gate_target)
    redaction = redact_edge_text(log_text)
    if idempotency_key:
        replay = _REPLAY_SANDBOX.check_or_record(
            idempotency_key=idempotency_key,
            payload_digest=payload_sha256(gate_target),
            record=record_replay,
        )
    else:
        replay = {
            "sandbox_mode": "audit_sandbox",
            "idempotency_key": None,
            "status": "not_requested",
            "recorded": False,
            "active_entries": 0,
        }

    return {
        "payload_gate": {
            "accepted": gate.accepted,
            "reason": gate.reason,
            "rejected_rule": gate.rejected_rule,
            "byte_length": gate.byte_length,
            "max_depth": gate.max_depth,
            "injection_detected": gate.injection_detected,
        },
        "replay_fence": replay,
        "redaction": {
            "supported_classes": list(SUPPORTED_REDACTION_CLASSES),
            "redacted_text": redaction.redacted_text,
            "redacted_count": redaction.redacted_count,
            "classes_hit": list(redaction.classes_hit),
            "spans": [asdict(s) for s in redaction.spans],
        },
    }


def get_benchmarks_report() -> dict[str, Any]:
    """Load fail-closed provenance-verified 3-tier benchmark report."""
    return load_verified_benchmark_report()
