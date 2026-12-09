"""2-Axis Raspberry Pi 4B lab simulator: thermal/RAM burst shedding + SQLite WAL crash recovery."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .bus_runtime import (
    DurableEventJournalWAL,
    EdgeEventSpec,
    EventLane,
    FaultProfile,
    ListenerSpec,
    execute_guard_bus_burst,
    execute_upstream_pyee_burst,
)
from .spec_yaml import PiEventPolicy


@dataclass(frozen=True)
class BurstSimulationConfig:
    """Axis 1 parameters for burst, thermal ramp, and RAM backpressure simulation."""

    event_count: int = 16
    start_temp_c: float = 56.0
    end_temp_c: float = 83.0
    baseline_ai_ram_mb: float = 2120.0
    max_ai_ram_mb: int = 2560
    flaky_listener: bool = True


@dataclass(frozen=True)
class WalJournalConfig:
    """Axis 2 parameters for SQLite WAL synchronous=FULL crash-recovery simulation."""

    batch_size: int = 24
    crash_after_n: int = 10
    duplicate_replay_attempts: int = 4


def run_burst_thermal_simulation(cfg: BurstSimulationConfig) -> dict[str, Any]:
    """Simulate a rising thermal + RAM burst across unmodified pyee vs hardened Pi bus."""
    policy = PiEventPolicy(max_ai_ram_mb=cfg.max_ai_ram_mb, enable_wal_journal=False)
    listeners = [
        ListenerSpec("sub-crit", "safety.estop", "healthy", 1.0),
        ListenerSpec("sub-inf", "ai.infer", "raise" if cfg.flaky_listener else "healthy", 2.0),
        ListenerSpec("sub-inf-ok", "ai.infer", "healthy", 2.0),
        ListenerSpec("sub-tel", "sensor.stream", "healthy", 1.0),
    ]

    timeline: list[dict[str, Any]] = []
    up_crit_delivered = 0
    guard_crit_delivered = 0
    crit_total = 0
    up_oom_steps = 0
    guard_oom_steps = 0

    steps = max(4, min(64, cfg.event_count))
    for i in range(steps):
        frac = i / max(1, steps - 1)
        temp_c = round(cfg.start_temp_c + (cfg.end_temp_c - cfg.start_temp_c) * frac, 2)
        ram_mb = round(cfg.baseline_ai_ram_mb + i * 28.0, 2)
        lane: EventLane = "critical" if i % 4 == 0 else ("inference" if i % 4 == 1 else "telemetry")
        topic = "safety.estop" if lane == "critical" else ("ai.infer" if lane == "inference" else "sensor.stream")
        if lane == "critical":
            crit_total += 1

        ev = [EdgeEventSpec(f"sim-{i:02d}", topic, lane, f'{{"step":{i},"temp_c":{temp_c}}}', 56.0, f"sim-idem-{i}")]
        faults = FaultProfile(ambient_temp_c=temp_c, baseline_ai_ram_mb=ram_mb)

        up = execute_upstream_pyee_burst(ev, listeners, policy, faults)
        gd = execute_guard_bus_burst(ev, listeners, policy, faults)

        if up.ram_oom_breach:
            up_oom_steps += 1
        if gd.ram_oom_breach:
            guard_oom_steps += 1
        up_crit_delivered += up.critical_delivered
        guard_crit_delivered += gd.critical_delivered

        timeline.append(
            {
                "step": i + 1,
                "lane": lane,
                "temp_c": temp_c,
                "upstream_ram_mb": up.peak_ai_ram_mb,
                "guard_ram_mb": gd.peak_ai_ram_mb,
                "upstream_outcome": up.trace[0].outcome if up.trace else "none",
                "guard_outcome": gd.trace[0].outcome if gd.trace else "none",
                "thermal_shed_active": gd.thermal_shed_active,
            }
        )

    return {
        "steps": steps,
        "critical_total": crit_total,
        "upstream_critical_delivered": up_crit_delivered,
        "guard_critical_delivered": guard_crit_delivered,
        "upstream_oom_steps": up_oom_steps,
        "guard_oom_steps": guard_oom_steps,
        "timeline": timeline,
    }


def run_interleaved_wal_journal_benchmark(cfg: WalJournalConfig) -> dict[str, Any]:
    """Recover committed SQLite WAL rows after abrupt process exit, not physical power loss."""
    batch = max(4, min(200, cfg.batch_size))
    crash_at = max(1, min(batch - 1, cfg.crash_after_n))
    events: list[tuple[str, str, str, EventLane, str]] = []
    for i in range(batch):
        lane: EventLane = "critical" if i % 5 == 0 else ("inference" if i % 3 == 0 else "telemetry")
        topic = "safety.estop" if lane == "critical" else ("ai.infer" if lane == "inference" else "sensor.log")
        payload = json.dumps({"seq": i, "lane": lane, "value": round(21.5 + (i % 7) * 0.4, 2)}, sort_keys=True)
        events.append((f"wal-key-{i:04d}", f"ev-{i:04d}", topic, lane, payload))

    with tempfile.TemporaryDirectory(prefix="pyee_wal_lab_") as tmpdir:
        tmp = Path(tmpdir)
        clean_db = tmp / "clean.sqlite3"
        crash_db = tmp / "crash.sqlite3"

        # 1. Clean baseline run (all events committed in WAL)
        w_clean = DurableEventJournalWAL(clean_db)
        try:
            for k, eid, topic, lane, payload in events:
                w_clean.enqueue(idempotency_key=k, event_id=eid, topic=topic, lane=lane, payload_json=payload)
            for k, _, _, _, _ in w_clean.fetch_pending():
                w_clean.mark_dispatched(k)
            clean_fp = w_clean.fetch_dispatched_fingerprint()
        finally:
            w_clean.close()

        # The writer commits rows, then exits without closing its SQLite connection.
        # This exercises process-crash recovery, not power-loss durability of hardware.
        writer = """
import json, os, sys
sys.path.insert(0, sys.argv[1])
from pathlib import Path
from pi_event_bus.bus_runtime import DurableEventJournalWAL
events = json.loads(sys.stdin.read())
journal = DurableEventJournalWAL(Path(sys.argv[2]))
for key, event_id, topic, lane, payload in events:
    journal.enqueue(idempotency_key=key, event_id=event_id, topic=topic, lane=lane, payload_json=payload)
for key, _, _, _, _ in journal.fetch_pending()[:int(sys.argv[3])]:
    journal.mark_dispatched(key)
os._exit(37)
"""
        child = subprocess.run(  # noqa: S603
            [sys.executable, "-B", "-c", writer, str(Path(__file__).resolve().parents[1]), str(crash_db), str(crash_at)],
            input=json.dumps(events),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if child.returncode != 37:
            raise RuntimeError("WAL crash writer did not exit at the expected interruption point")

        # Re-open post-brownout WAL database and recover pending rows
        w_post = DurableEventJournalWAL(crash_db)
        try:
            dedup_rejected = 0
            for k, eid, topic, lane, payload in events[: cfg.duplicate_replay_attempts]:
                if not w_post.enqueue(idempotency_key=k, event_id=eid, topic=topic, lane=lane, payload_json=payload):
                    dedup_rejected += 1
            pending_after_crash = w_post.fetch_pending()
            recovered_count = len(pending_after_crash)
            for k, _, _, _, _ in pending_after_crash:
                w_post.mark_dispatched(k)
            crash_fp = w_post.fetch_dispatched_fingerprint()
            crash_counts = w_post.status_counts()
        finally:
            w_post.close()

    # Volatile pyee loses everything queued after crash_at
    upstream_survived = crash_at
    upstream_lost = batch - crash_at
    guard_survived = crash_counts["dispatched"]
    parity_match = (clean_fp == crash_fp) and (guard_survived == batch)

    return {
        "batch_size": batch,
        "crash_after_n": crash_at,
        "upstream_volatile": {
            "survived_events": upstream_survived,
            "lost_events": upstream_lost,
            "survival_pct": round((upstream_survived / batch) * 100.0, 2),
        },
        "guard_wal": {
            "synchronous_mode": "FULL",
            "journal_mode": "WAL",
            "recovered_after_crash": recovered_count,
            "survived_events": guard_survived,
            "lost_events": max(0, batch - guard_survived),
            "dedup_rejected": dedup_rejected,
            "survival_pct": round((guard_survived / batch) * 100.0, 2),
            "clean_parity_match": parity_match,
            "clean_fingerprint": clean_fp,
            "crash_fingerprint": crash_fp,
            "status_counts": crash_counts,
        },
    }
