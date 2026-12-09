"""Tests for Raspberry Pi 4B event bus runtime, thermal/RAM shedding, WAL crash recovery, and YAML specs."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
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


def test_upstream_thermal_lane_has_no_false_green() -> None:
    event = EdgeEventSpec("temp", "sensor", "telemetry", '{"v":1}')
    policy = PiEventPolicy(enable_wal_journal=False)
    result = execute_upstream_pyee_burst([event], [ListenerSpec("s", "sensor")], policy, FaultProfile(ambient_temp_c=80))
    assert result.status == "VULNERABLE"


def test_insufficient_critical_ram_is_not_clipped_into_success() -> None:
    event = EdgeEventSpec("critical", "stop", "critical", '{"v":1}', 20)
    result = execute_guard_bus_burst(
        [event], [ListenerSpec("s", "stop")], PiEventPolicy(enable_wal_journal=False),
        FaultProfile(baseline_ai_ram_mb=2550),
    )
    assert result.status == "FAILED"
    assert result.critical_delivered == 0
    assert result.trace[0].outcome == "rejected_ram_pressure"
    assert result.peak_ai_ram_mb == 2550


def test_lab_does_not_hide_an_already_over_budget_baseline() -> None:
    result = run_burst_thermal_simulation(BurstSimulationConfig(event_count=4, baseline_ai_ram_mb=2600))
    assert result["guard_oom_steps"] == 4
    assert result["timeline"][0]["guard_ram_mb"] >= 2600


def test_wal_replays_pending_and_deduplicates_across_runs(tmp_path: Path) -> None:
    db = tmp_path / "durable.sqlite3"
    journal = DurableEventJournalWAL(db)
    try:
        assert journal.enqueue(idempotency_key="pending", event_id="p", topic="stop", lane="critical", payload_json='{"v":1}')
    finally:
        journal.close()
    policy = PiEventPolicy(enable_wal_journal=True)
    listeners = [ListenerSpec("s", "stop")]
    recovered = execute_guard_bus_burst([], listeners, policy, FaultProfile(), wal_path=db)
    assert recovered.wal_recovered_events == 1
    assert recovered.critical_delivered == 1
    assert recovered.trace[0].outcome == "wal_replayed"
    duplicate = EdgeEventSpec("p", "stop", "critical", '{"v":1}', idempotency_key="pending")
    repeated = execute_guard_bus_burst([duplicate], listeners, policy, FaultProfile(), wal_path=db)
    assert repeated.dispatched_events == 0
    assert repeated.trace[0].outcome == "deduplicated"
    assert repeated.trace[0].listeners_invoked == 0


def test_wal_replay_preserves_original_ram_cost(tmp_path: Path) -> None:
    db = tmp_path / "pending.sqlite3"
    journal = DurableEventJournalWAL(db)
    try:
        assert journal.enqueue(
            idempotency_key="pending", event_id="p", topic="stop", lane="critical",
            payload_json='{"v":1}', ram_cost_mb=600,
        )
    finally:
        journal.close()
    result = execute_guard_bus_burst(
        [], [ListenerSpec("s", "stop")], PiEventPolicy(), FaultProfile(baseline_ai_ram_mb=2000), wal_path=db,
    )
    assert result.status == "FAILED"
    assert result.critical_delivered == 0
    assert result.trace[0].outcome == "rejected_ram_pressure"


@pytest.mark.parametrize("bad_ram", [float("nan"), float("inf"), -1.0])
def test_invalid_workload_ram_is_rejected(bad_ram: float) -> None:
    event = EdgeEventSpec("e", "stop", "critical", '{"v":1}', bad_ram)
    with pytest.raises(PolicyBoundsError, match="ram_cost_mb"):
        execute_guard_bus_burst([event], [], PiEventPolicy(enable_wal_journal=False), FaultProfile())


def test_no_journal_does_not_claim_power_loss_recovery() -> None:
    events = [EdgeEventSpec(f"e{i}", "stop", "critical", '{"v":1}', idempotency_key=f"k{i}") for i in range(2)]
    result = execute_guard_bus_burst(
        events, [ListenerSpec("s", "stop")], PiEventPolicy(enable_wal_journal=False),
        FaultProfile(power_loss_after_n=1),
    )
    assert result.status == "FAILED"
    assert result.wal_recovered_events == 0
    assert result.lost_on_power_loss == 1
    assert result.trace[-1].outcome == "lost_power_loss"


def test_all_failing_subscribers_are_not_counted_as_delivery() -> None:
    event = EdgeEventSpec("c", "stop", "critical", '{"v":1}')
    result = execute_guard_bus_burst(
        [event], [ListenerSpec("bad", "stop", "raise")], PiEventPolicy(enable_wal_journal=False), FaultProfile(),
    )
    assert result.status == "FAILED"
    assert result.critical_delivered == 0
    assert result.trace[0].outcome == "delivery_failed"


def test_duplicate_does_not_consume_simulated_ram() -> None:
    events = [EdgeEventSpec(f"e{i}", "stop", "critical", '{"v":1}', 100, "same") for i in range(2)]
    result = execute_guard_bus_burst(
        events, [ListenerSpec("s", "stop")], PiEventPolicy(enable_wal_journal=False),
        FaultProfile(baseline_ai_ram_mb=1000),
    )
    assert result.trace[-1].outcome == "deduplicated"
    assert result.peak_ai_ram_mb == 1100


def test_disabled_redaction_does_not_claim_zero_leaks() -> None:
    token = "".join(["AKIA", "1234567890", "ABCDEF"])
    event = EdgeEventSpec("e", "stop", "critical", '{"value":"' + token + '"}')
    result = execute_guard_bus_burst(
        [event], [ListenerSpec("s", "stop")], PiEventPolicy(redact_payloads=False, enable_wal_journal=False),
        FaultProfile(),
    )
    assert result.secrets_leaked > 0
    assert result.status == "FAILED"


def test_persisted_secret_is_counted_even_when_listener_fails(tmp_path: Path) -> None:
    token = "".join(["AKIA", "1234567890", "ABCDEF"])
    event = EdgeEventSpec("e", "stop", "critical", '{"value":"' + token + '"}')
    result = execute_guard_bus_burst(
        [event], [ListenerSpec("bad", "stop", "raise")], PiEventPolicy(redact_payloads=False),
        FaultProfile(), wal_path=tmp_path / "pending.sqlite3",
    )
    assert result.secrets_leaked > 0
    assert result.status == "FAILED"
    assert result.trace[0].wal_state == "pending"


def test_queue_pressure_defers_inference_after_critical() -> None:
    events = [
        EdgeEventSpec("i", "inference", "inference", '{"v":1}'),
        EdgeEventSpec("c", "stop", "critical", '{"v":1}'),
    ]
    result = execute_guard_bus_burst(
        events, [ListenerSpec("s", "stop"), ListenerSpec("i", "inference")],
        PiEventPolicy(max_queue_depth=1, enable_wal_journal=False), FaultProfile(),
    )
    assert result.critical_delivered == 1
    assert result.trace[1].outcome == "shed_critical_thermal_ram"


def test_concurrent_recovery_dispatches_pending_key_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "concurrent.sqlite3"
    journal = DurableEventJournalWAL(db)
    try:
        assert journal.enqueue(
            idempotency_key="pending", event_id="event", topic="stop", lane="critical",
            payload_json='{"v":1}', ram_cost_mb=8,
        )
    finally:
        journal.close()

    barrier = threading.Barrier(2)
    original = DurableEventJournalWAL.fetch_pending_with_ram

    def simultaneous_snapshot(self: DurableEventJournalWAL) -> list[tuple[str, str, str, str, str, float | None]]:
        rows = original(self)
        barrier.wait(timeout=10)
        return rows

    monkeypatch.setattr(DurableEventJournalWAL, "fetch_pending_with_ram", simultaneous_snapshot)

    def run() -> int:
        summary = execute_guard_bus_burst(
            [], [ListenerSpec("s", "stop")], PiEventPolicy(), FaultProfile(), wal_path=db,
        )
        return summary.dispatched_events

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: run(), range(2)))
    assert sum(results) == 1


def test_concurrent_new_idempotency_key_is_enqueued_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "concurrent-new.sqlite3"
    journal = DurableEventJournalWAL(db)
    journal.close()
    barrier = threading.Barrier(2)
    state = threading.local()
    original = DurableEventJournalWAL.get_status

    def simultaneous_check(self: DurableEventJournalWAL, key: str) -> str | None:
        result = original(self, key)
        if not getattr(state, "first_check_done", False):
            state.first_check_done = True
            barrier.wait(timeout=10)
        return result

    monkeypatch.setattr(DurableEventJournalWAL, "get_status", simultaneous_check)
    event = EdgeEventSpec("e", "stop", "critical", '{"v":1}', idempotency_key="key")

    def run() -> int:
        summary = execute_guard_bus_burst(
            [event], [ListenerSpec("s", "stop")], PiEventPolicy(), FaultProfile(), wal_path=db,
        )
        return summary.dispatched_events

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: run(), range(2)))
    assert sum(results) == 1


def test_abrupt_claim_owner_exit_leaves_pending_for_recovery(tmp_path: Path) -> None:
    db = tmp_path / "claim-crash.sqlite3"
    journal = DurableEventJournalWAL(db)
    try:
        assert journal.enqueue(
            idempotency_key="pending", event_id="event", topic="stop", lane="critical",
            payload_json='{"v":1}', ram_cost_mb=8,
        )
    finally:
        journal.close()
    child = """
import os, sys
from pathlib import Path
from pi_event_bus.bus_runtime import DurableEventJournalWAL
journal = DurableEventJournalWAL(Path(sys.argv[1]))
assert journal.claim_pending('pending')
os._exit(37)
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "backend")
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-B", "-c", child, str(db)], env=env, capture_output=True, text=True, timeout=15, check=False,
    )
    assert result.returncode == 37
    replay = execute_guard_bus_burst(
        [], [ListenerSpec("s", "stop")], PiEventPolicy(), FaultProfile(), wal_path=db,
    )
    assert replay.wal_recovered_events == 1
    assert replay.dispatched_events == 1
