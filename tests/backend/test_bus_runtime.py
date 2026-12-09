"""Tests for Raspberry Pi 4B event bus runtime, thermal/RAM shedding, WAL crash recovery, and YAML specs."""

from __future__ import annotations

from pathlib import Path

import pytest
from pi_event_bus.bus_runtime import (
    DurableEventJournalWAL,
    EdgeEventSpec,
    FaultProfile,
    ListenerSpec,
    execute_guard_bus_burst,
    execute_upstream_pyee_burst,
)
from pi_event_bus.errors import PolicyBoundsError
from pi_event_bus.lab_simulator import (
    BurstSimulationConfig,
    WalJournalConfig,
    run_burst_thermal_simulation,
    run_interleaved_wal_journal_benchmark,
)
from pi_event_bus.presets import PRESETS
from pi_event_bus.service import inspect_preset_by_id
from pi_event_bus.spec_yaml import PiEventPolicy, compile_event_bus_spec


def test_all_eight_presets_pass_hardened_guard() -> None:
    assert len(PRESETS) == 8
    for preset in PRESETS:
        result = inspect_preset_by_id(preset.preset_id)
        assert result["guard"]["status"] == "PASSED", preset.preset_id
        assert result["guard"]["ram_oom_breach"] is False
        assert result["guard"]["critical_delivery_pct"] == 100.0
        assert result["guard"]["secrets_leaked"] == 0
        assert result["guard"]["unhandled_listener_crashes"] == 0


def test_critical_lane_preempts_telemetry_under_thermal_80c() -> None:
    events = [
        EdgeEventSpec("t1", "sensor.t", "telemetry", '{"v":1}', 10.0, "k1"),
        EdgeEventSpec("i1", "ai.run", "inference", '{"v":2}', 40.0, "k2"),
        EdgeEventSpec("c1", "safety.stop", "critical", '{"stop":true}', 6.0, "k3"),
    ]
    listeners = [
        ListenerSpec("l-t", "sensor.t", "healthy"),
        ListenerSpec("l-i", "ai.run", "healthy"),
        ListenerSpec("l-c", "safety.stop", "healthy"),
    ]
    policy = PiEventPolicy(thermal_warn_c=75.0, thermal_critical_c=80.0, enable_wal_journal=False)
    faults = FaultProfile(ambient_temp_c=81.5, baseline_ai_ram_mb=1200.0)

    gd = execute_guard_bus_burst(events, listeners, policy, faults)
    assert gd.thermal_shed_active is True
    assert gd.shed_events == 2
    assert gd.critical_delivered == 1
    assert gd.critical_delivery_pct == 100.0
    assert gd.trace[0].event_id == "c1"


def test_flaky_and_slow_listeners_quarantined_without_dropping_healthy_siblings() -> None:
    events = [
        EdgeEventSpec(f"e-{i}", "ai.alert", "critical", f'{{"seq":{i}}}', 4.0, f"k-{i}")
        for i in range(5)
    ]
    listeners = [
        ListenerSpec("bad-raise", "ai.alert", "raise", 1.0),
        ListenerSpec("bad-slow", "ai.alert", "slow", 120.0),
        ListenerSpec("good-sub", "ai.alert", "healthy", 1.0),
    ]
    policy = PiEventPolicy(listener_timeout_ms=25.0, breaker_failure_threshold=2, enable_wal_journal=False)
    faults = FaultProfile()

    up = execute_upstream_pyee_burst(events, listeners, policy, faults)
    gd = execute_guard_bus_burst(events, listeners, policy, faults)
    assert up.unhandled_listener_crashes == 5
    assert gd.unhandled_listener_crashes == 0
    assert gd.quarantined_listeners == 2
    assert gd.critical_delivered == 5


def test_sqlite_wal_synchronous_full_crash_recovery_and_dedup(tmp_path: Path) -> None:
    db = tmp_path / "journal.sqlite3"
    wal = DurableEventJournalWAL(db, busy_timeout_ms=2000)
    try:
        mode = wal._conn.execute("PRAGMA journal_mode;").fetchone()[0]
        sync = wal._conn.execute("PRAGMA synchronous;").fetchone()[0]
        assert str(mode).lower() == "wal"
        assert int(sync) == 2  # FULL
    finally:
        wal.close()

    res = run_interleaved_wal_journal_benchmark(WalJournalConfig(batch_size=20, crash_after_n=8, duplicate_replay_attempts=3))
    assert res["upstream_volatile"]["lost_events"] == 12
    assert res["guard_wal"]["recovered_after_crash"] == 12
    assert res["guard_wal"]["lost_events"] == 0
    assert res["guard_wal"]["dedup_rejected"] == 3
    assert res["guard_wal"]["clean_parity_match"] is True


def test_lab_burst_simulation_preserves_critical_and_caps_ram() -> None:
    sim = run_burst_thermal_simulation(
        BurstSimulationConfig(event_count=16, start_temp_c=58.0, end_temp_c=84.0, baseline_ai_ram_mb=2100.0)
    )
    assert sim["guard_critical_delivered"] == sim["critical_total"]
    assert sim["guard_oom_steps"] == 0
    assert sim["upstream_oom_steps"] > 0


def test_compile_event_bus_spec_enforces_pi4b_ram_and_thermal_bounds() -> None:
    bad_ram = b"asyncapi: 3.0.0\npi_bus_policy:\n  total_ram_mb: 4096\n  os_reserve_mb: 1536\n  max_ai_ram_mb: 3500\n"
    with pytest.raises(PolicyBoundsError, match="max_ai_ram_mb"):
        compile_event_bus_spec(bad_ram)

    bad_therm = b"asyncapi: 3.0.0\npi_bus_policy:\n  thermal_warn_c: 82.0\n  thermal_critical_c: 80.0\n"
    with pytest.raises(PolicyBoundsError, match="thermal_critical_c"):
        compile_event_bus_spec(bad_therm)
