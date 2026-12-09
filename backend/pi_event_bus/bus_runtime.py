"""Hardened Raspberry Pi 4B event bus runtime + SQLite WAL journal + unmodified pyee runner."""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .errors import PolicyBoundsError
from .security import evaluate_payload_gate, redact_json_value
from .spec_yaml import PiEventPolicy, validate_policy_bounds
from .upstream_bridge import load_unmodified_pyee

EventLane = Literal["critical", "inference", "telemetry"]
_LANE_ORDER: dict[EventLane, int] = {"critical": 0, "inference": 1, "telemetry": 2}


@dataclass(frozen=True)
class EdgeEventSpec:
    """Single event scheduled onto the edge AI bus."""

    event_id: str
    topic: str
    lane: EventLane
    payload_raw: str
    ram_cost_mb: float = 12.0
    idempotency_key: str | None = None


@dataclass(frozen=True)
class ListenerSpec:
    """Subscriber attached to a topic."""

    listener_id: str
    topic: str
    mode: Literal["healthy", "raise", "slow"] = "healthy"
    simulated_duration_ms: float = 2.0


@dataclass(frozen=True)
class FaultProfile:
    """Deterministic Raspberry Pi 4B fault & environmental profile."""

    ambient_temp_c: float = 52.0
    baseline_ai_ram_mb: float = 820.0
    power_loss_after_n: int = 0
    inject_duplicate_delivery: bool = False


@dataclass(frozen=True)
class EventTraceEntry:
    """Per-event dispatch trace row."""

    event_id: str
    topic: str
    lane: EventLane
    outcome: str
    reason: str
    redacted_secrets: int
    listeners_invoked: int
    listeners_quarantined: int
    wal_state: str
    latency_ms: float
    ai_ram_mb: float
    temp_c: float


@dataclass(frozen=True)
class SideRunSummary:
    """Aggregated outcome for either unmodified pyee or hardened Pi bus."""

    engine: Literal["upstream_pyee", "hardened_pi_bus"]
    total_events: int
    dispatched_events: int
    critical_total: int
    critical_delivered: int
    critical_delivery_pct: float
    shed_events: int
    blocked_malicious: int
    secrets_redacted: int
    secrets_leaked: int
    unhandled_listener_crashes: int
    quarantined_listeners: int
    wal_recovered_events: int
    lost_on_power_loss: int
    duplicate_deliveries: int
    peak_ai_ram_mb: float
    ram_oom_breach: bool
    thermal_shed_active: bool
    p95_latency_ms: float
    status: Literal["PASSED", "VULNERABLE", "FAILED"]
    trace: tuple[EventTraceEntry, ...]


class DurableEventJournalWAL:
    """Crash-safe SQLite WAL (synchronous=FULL) event journal with idempotency ledger."""

    def __init__(self, db_path: Path, busy_timeout_ms: int = 2000) -> None:
        self._db_path = db_path
        self._busy_timeout_ms = busy_timeout_ms
        self._conn = self._open_conn()
        self._init_schema()

    def _open_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=self._busy_timeout_ms / 1000.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute(f"PRAGMA busy_timeout={int(self._busy_timeout_ms)};")
        conn.execute("PRAGMA temp_store=MEMORY;")
        return conn

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS event_journal (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    event_id TEXT NOT NULL,
                    topic TEXT NOT NULL,
                    lane TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    ram_cost_mb REAL,
                    status TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    error_code TEXT,
                    created_ms REAL NOT NULL,
                    updated_ms REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_journal_status_lane ON event_journal(status, lane, seq)"
            )
            columns = {str(row[1]) for row in self._conn.execute("PRAGMA table_info(event_journal)")}
            if "ram_cost_mb" not in columns:
                self._conn.execute("ALTER TABLE event_journal ADD COLUMN ram_cost_mb REAL")

    def enqueue(
        self,
        *,
        idempotency_key: str,
        event_id: str,
        topic: str,
        lane: EventLane,
        payload_json: str,
        ram_cost_mb: float = 12.0,
    ) -> bool:
        """Persist event before dispatch; returns False if idempotency_key already exists."""
        now = time.monotonic() * 1000.0
        with self._conn:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO event_journal
                    (idempotency_key, event_id, topic, lane, payload_json, ram_cost_mb,
                     status, attempt_count, created_ms, updated_ms)
                VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?)
                """,
                (idempotency_key, event_id, topic, lane, payload_json, ram_cost_mb, now, now),
            )
        return cur.rowcount == 1

    def mark_dispatched(self, idempotency_key: str) -> None:
        now = time.monotonic() * 1000.0
        with self._conn:
            self._conn.execute(
                """
                UPDATE event_journal
                SET status = 'dispatched', attempt_count = attempt_count + 1, updated_ms = ?
                WHERE idempotency_key = ?
                """,
                (now, idempotency_key),
            )

    def mark_dead_letter(self, idempotency_key: str, error_code: str) -> None:
        now = time.monotonic() * 1000.0
        with self._conn:
            self._conn.execute(
                """
                UPDATE event_journal
                SET status = 'dead_letter', attempt_count = attempt_count + 1, error_code = ?, updated_ms = ?
                WHERE idempotency_key = ?
                """,
                (error_code, now, idempotency_key),
            )

    def fetch_pending(self) -> list[tuple[str, str, str, str, str]]:
        """Return pending rows ordered by critical -> inference -> telemetry, then FIFO seq."""
        rows = self._conn.execute(
            """
            SELECT idempotency_key, event_id, topic, lane, payload_json
            FROM event_journal
            WHERE status = 'pending'
            ORDER BY CASE lane WHEN 'critical' THEN 0 WHEN 'inference' THEN 1 ELSE 2 END, seq ASC
            """
        ).fetchall()
        return [(str(r[0]), str(r[1]), str(r[2]), str(r[3]), str(r[4])) for r in rows]

    def get_status(self, idempotency_key: str) -> str | None:
        row = self._conn.execute(
            "SELECT status FROM event_journal WHERE idempotency_key = ?", (idempotency_key,)
        ).fetchone()
        return str(row[0]) if row is not None else None

    def claim_pending(self, idempotency_key: str) -> bool:
        """Hold the SQLite write lock until delivery is committed or rolled back.

        A concurrent dispatcher must recheck status after acquiring this lock;
        reading a pending snapshot alone does not give it the right to dispatch.
        SQLite rolls back the transaction if the dispatcher process terminates.
        """
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            status = self.get_status(idempotency_key)
            if status != "pending":
                self._conn.rollback()
                return False
            return True
        except BaseException:
            self._conn.rollback()
            raise

    def release_pending_claim(self) -> None:
        """Leave an undelivered event pending for a subsequent recovery."""
        self._conn.rollback()

    def fetch_pending_with_ram(self) -> list[tuple[str, str, str, str, str, float | None]]:
        rows = self._conn.execute(
            """
            SELECT idempotency_key, event_id, topic, lane, payload_json, ram_cost_mb
            FROM event_journal WHERE status = 'pending'
            ORDER BY CASE lane WHEN 'critical' THEN 0 WHEN 'inference' THEN 1 ELSE 2 END, seq ASC
            """
        ).fetchall()
        return [
            (str(r[0]), str(r[1]), str(r[2]), str(r[3]), str(r[4]), None if r[5] is None else float(r[5]))
            for r in rows
        ]

    def fetch_dispatched_fingerprint(self) -> str:
        """Deterministic SHA-256 over all dispatched idempotency keys and canonical payloads."""
        rows = self._conn.execute(
            "SELECT idempotency_key, topic, lane, payload_json FROM event_journal WHERE status = 'dispatched' ORDER BY seq ASC"
        ).fetchall()
        h = hashlib.sha256()
        for r in rows:
            h.update(f"{r[0]}|{r[1]}|{r[2]}|{r[3]}\n".encode())
        return h.hexdigest()

    def status_counts(self) -> dict[str, int]:
        rows = self._conn.execute("SELECT status, COUNT(*) FROM event_journal GROUP BY status").fetchall()
        counts = {"pending": 0, "dispatched": 0, "dead_letter": 0}
        for st, cnt in rows:
            counts[str(st)] = int(cnt)
        return counts

    def close(self) -> None:
        self._conn.close()


def _nearest_rank_p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, int(0.95 * len(ordered) + 0.999999) - 1)
    return round(ordered[min(idx, len(ordered) - 1)], 3)


def _count_secrets_in_text(text: str) -> int:
    from .security import redact_edge_text

    return redact_edge_text(text).redacted_count


def _validate_workload(events: list[EdgeEventSpec], faults: FaultProfile) -> None:
    if not math.isfinite(faults.baseline_ai_ram_mb) or faults.baseline_ai_ram_mb < 0:
        raise PolicyBoundsError("baseline_ai_ram_mb must be finite and nonnegative")
    if not math.isfinite(faults.ambient_temp_c):
        raise PolicyBoundsError("ambient_temp_c must be finite")
    if any(not math.isfinite(event.ram_cost_mb) or event.ram_cost_mb < 0 for event in events):
        raise PolicyBoundsError("event ram_cost_mb must be finite and nonnegative")


def execute_upstream_pyee_burst(
    events: list[EdgeEventSpec],
    listeners: list[ListenerSpec],
    policy: PiEventPolicy,
    faults: FaultProfile,
) -> SideRunSummary:
    """Execute burst through unmodified jfhbrook/pyee.EventEmitter without Pi 4B hardening."""
    _validate_workload(events, faults)
    pyee_mod = load_unmodified_pyee()
    emitter = pyee_mod.EventEmitter()

    delivered_counter: dict[str, int] = {}
    for listener in listeners:
        def _make_handler(spec: ListenerSpec) -> Any:
            def _handler(payload: Any) -> None:
                if spec.mode == "raise":
                    raise RuntimeError(f"listener_failure:{spec.listener_id}")
                delivered_counter[spec.listener_id] = delivered_counter.get(spec.listener_id, 0) + 1
            return _handler
        emitter.on(listener.topic, _make_handler(listener))

    trace: list[EventTraceEntry] = []
    latencies: list[float] = []
    dispatched = 0
    critical_total = sum(1 for e in events if e.lane == "critical")
    critical_delivered = 0
    secrets_leaked = 0
    unhandled_crashes = 0
    lost_on_power_loss = 0
    duplicate_deliveries = 0
    current_ram = faults.baseline_ai_ram_mb
    peak_ram = current_ram

    for idx, ev in enumerate(events):
        t0 = time.perf_counter()
        # Upstream pyee does not flush volatile queues across power loss
        if faults.power_loss_after_n > 0 and idx >= faults.power_loss_after_n:
            lost_on_power_loss += 1
            trace.append(
                EventTraceEntry(
                    event_id=ev.event_id,
                    topic=ev.topic,
                    lane=ev.lane,
                    outcome="lost_power_loss",
                    reason="Volatile in-memory pyee queue wiped on power loss",
                    redacted_secrets=0,
                    listeners_invoked=0,
                    listeners_quarantined=0,
                    wal_state="none",
                    latency_ms=0.0,
                    ai_ram_mb=round(current_ram, 2),
                    temp_c=faults.ambient_temp_c,
                )
            )
            continue

        current_ram += ev.ram_cost_mb
        if current_ram > peak_ram:
            peak_ram = current_ram

        secrets_leaked += _count_secrets_in_text(ev.payload_raw)

        # Simulate upstream pyee naive dispatch (unprotected exceptions abort sibling listeners)
        before_hits = sum(delivered_counter.values())
        crashed = False
        try:
            emitter.emit(ev.topic, ev.payload_raw)
        except RuntimeError:
            crashed = True
            unhandled_crashes += 1
        after_hits = sum(delivered_counter.values())
        invoked = max(0, after_hits - before_hits)

        if faults.inject_duplicate_delivery and ev.idempotency_key:
            duplicate_deliveries += 1

        if not crashed and (invoked > 0 or len([li for li in listeners if li.topic == ev.topic]) == 0):
            dispatched += 1
            if ev.lane == "critical":
                critical_delivered += 1
        elif ev.lane == "critical" and not crashed:
            critical_delivered += 1

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        latencies.append(elapsed_ms)
        trace.append(
            EventTraceEntry(
                event_id=ev.event_id,
                topic=ev.topic,
                lane=ev.lane,
                outcome="listener_crash" if crashed else "dispatched_unbounded",
                reason=(
                    "Unhandled listener exception aborted emit"
                    if crashed
                    else "Accepted without thermal/RAM/admission guard"
                ),
                redacted_secrets=0,
                listeners_invoked=invoked,
                listeners_quarantined=0,
                wal_state="none",
                latency_ms=elapsed_ms,
                ai_ram_mb=round(current_ram, 2),
                temp_c=faults.ambient_temp_c,
            )
        )

    ram_oom = peak_ram > policy.max_ai_ram_mb
    crit_pct = 100.0 if critical_total == 0 else round((critical_delivered / critical_total) * 100.0, 2)
    vulnerable = (
        ram_oom
        or secrets_leaked > 0
        or unhandled_crashes > 0
        or lost_on_power_loss > 0
        or duplicate_deliveries > 0
        or (critical_total > 0 and critical_delivered < critical_total)
        or any(not evaluate_payload_gate(e.payload_raw).accepted for e in events)
        or any(
            (faults.ambient_temp_c >= policy.thermal_warn_c and e.lane == "telemetry")
            or (faults.ambient_temp_c >= policy.thermal_critical_c and e.lane == "inference")
            for e in events
        )
    )
    return SideRunSummary(
        engine="upstream_pyee",
        total_events=len(events),
        dispatched_events=dispatched,
        critical_total=critical_total,
        critical_delivered=critical_delivered,
        critical_delivery_pct=crit_pct,
        shed_events=0,
        blocked_malicious=0,
        secrets_redacted=0,
        secrets_leaked=secrets_leaked,
        unhandled_listener_crashes=unhandled_crashes,
        quarantined_listeners=0,
        wal_recovered_events=0,
        lost_on_power_loss=lost_on_power_loss,
        duplicate_deliveries=duplicate_deliveries,
        peak_ai_ram_mb=round(peak_ram, 2),
        ram_oom_breach=ram_oom,
        thermal_shed_active=False,
        p95_latency_ms=_nearest_rank_p95(latencies),
        status="VULNERABLE" if vulnerable else "PASSED",
        trace=tuple(trace),
    )


def execute_guard_bus_burst(
    events: list[EdgeEventSpec],
    listeners: list[ListenerSpec],
    policy: PiEventPolicy,
    faults: FaultProfile,
    *,
    wal_path: Path | None = None,
) -> SideRunSummary:
    """Execute burst through hardened Raspberry Pi 4B event bus with lane shedding, WAL, and admission firewall."""
    validate_policy_bounds(policy)
    _validate_workload(events, faults)

    wal: DurableEventJournalWAL | None = (
        DurableEventJournalWAL(wal_path) if (policy.enable_wal_journal and wal_path is not None) else None
    )
    try:
        initial_pending = wal.fetch_pending_with_ram() if wal is not None else []
        pending_keys = {row[0] for row in initial_pending}
        planned: list[tuple[int, EdgeEventSpec]] = []
        for idx, (key, event_id, topic, lane, payload, ram_cost_mb) in enumerate(initial_pending):
            if lane not in _LANE_ORDER or ram_cost_mb is None or not math.isfinite(ram_cost_mb) or ram_cost_mb < 0:
                raise PolicyBoundsError("Persisted event has invalid lane or missing RAM cost")
            planned.append((idx - len(initial_pending), EdgeEventSpec(event_id, topic, lane, payload, ram_cost_mb, key)))
        planned.extend((idx, ev) for idx, ev in enumerate(events) if ev.idempotency_key not in pending_keys)
        prioritized = sorted(planned, key=lambda pair: (_LANE_ORDER[pair[1].lane], pair[0]))

        # The simulated interruption applies to already-persisted input. Admission and
        # redaction happen before persistence, just as they do in normal dispatch.
        staged_keys = set(pending_keys)
        if wal is not None and faults.power_loss_after_n > 0:
            for orig_idx, ev in prioritized:
                key = ev.idempotency_key or f"{ev.event_id}:{orig_idx}"
                if key in staged_keys:
                    continue
                if policy.require_strict_json:
                    staged_gate = evaluate_payload_gate(ev.payload_raw)
                    if not staged_gate.accepted:
                        continue
                    staged_payload = staged_gate.parsed_value
                else:
                    staged_payload = ev.payload_raw
                if policy.redact_payloads:
                    staged_payload, _ = redact_json_value(staged_payload)
                encoded = json.dumps(staged_payload, sort_keys=True, separators=(",", ":"))
                if wal.enqueue(
                    idempotency_key=key, event_id=ev.event_id, topic=ev.topic, lane=ev.lane,
                    payload_json=encoded, ram_cost_mb=ev.ram_cost_mb,
                ):
                    staged_keys.add(key)
    except BaseException:
        if wal is not None:
            wal.close()
        raise

    recovered_keys = set(pending_keys)
    interruption_reopened = False
    seen_idempotency: set[str] = set()
    failure_counts: dict[str, int] = {}
    quarantined_ids: set[str] = set()

    trace: list[EventTraceEntry] = []
    latencies: list[float] = []
    dispatched = 0
    critical_total = sum(1 for _, e in prioritized if e.lane == "critical")
    critical_delivered = 0
    shed_events = 0
    blocked_malicious = 0
    secrets_redacted = 0
    wal_recovered = 0
    lost_on_power_loss = 0
    secrets_leaked = 0
    failed_deliveries = 0
    duplicate_deliveries = 0

    current_ram = faults.baseline_ai_ram_mb
    peak_ram = current_ram
    thermal_warn = faults.ambient_temp_c >= policy.thermal_warn_c
    thermal_crit = faults.ambient_temp_c >= policy.thermal_critical_c
    thermal_shed_active = thermal_warn or thermal_crit

    try:
        for order_idx, (orig_idx, ev) in enumerate(prioritized):
            t0 = time.perf_counter()

            if faults.power_loss_after_n > 0 and order_idx >= faults.power_loss_after_n:
                if wal is None:
                    lost_on_power_loss += 1
                    trace.append(EventTraceEntry(
                        ev.event_id, ev.topic, ev.lane, "lost_power_loss",
                        "No persistent journal was available for recovery", 0, 0,
                        len(quarantined_ids), "none", 0.0, round(current_ram, 2), faults.ambient_temp_c,
                    ))
                    continue
                if not interruption_reopened:
                    wal.close()
                    assert wal_path is not None
                    wal = DurableEventJournalWAL(wal_path)
                    recovered_keys.update(row[0] for row in wal.fetch_pending())
                    interruption_reopened = True

            # 1. Anti-pickle & Strict RFC-8259 JSON + Prompt-Injection Firewall
            if policy.require_strict_json:
                gate = evaluate_payload_gate(ev.payload_raw)
                if not gate.accepted:
                    blocked_malicious += 1
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                    latencies.append(elapsed_ms)
                    trace.append(
                        EventTraceEntry(
                            event_id=ev.event_id,
                            topic=ev.topic,
                            lane=ev.lane,
                            outcome="blocked_admission",
                            reason=gate.reason,
                            redacted_secrets=0,
                            listeners_invoked=0,
                            listeners_quarantined=len(quarantined_ids),
                            wal_state="rejected",
                            latency_ms=elapsed_ms,
                            ai_ram_mb=round(current_ram, 2),
                            temp_c=faults.ambient_temp_c,
                        )
                    )
                    continue
                parsed_payload = gate.parsed_value
            else:
                parsed_payload = ev.payload_raw

            # 2. 15-Class OOD Redaction pre-WAL & pre-dispatch
            redacted_count = 0
            if policy.redact_payloads:
                clean_payload, redacted_count = redact_json_value(parsed_payload)
                secrets_redacted += redacted_count
            else:
                clean_payload = parsed_payload
            canonical_payload = json.dumps(clean_payload, sort_keys=True, separators=(",", ":"))

            # A durable key already dispatched by a prior run must not invoke
            # listeners again. Pending keys are replayed from the journal itself.
            idem_key = ev.idempotency_key or f"{ev.event_id}:{orig_idx}"
            existing_status = wal.get_status(idem_key) if wal is not None else None
            duplicate = idem_key in seen_idempotency or (
                existing_status is not None and idem_key not in staged_keys
            )
            if duplicate:
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                latencies.append(elapsed_ms)
                trace.append(EventTraceEntry(
                    ev.event_id, ev.topic, ev.lane, "deduplicated",
                    "Idempotency ledger prevented duplicate delivery", redacted_count, 0,
                    len(quarantined_ids), "dedup", elapsed_ms, round(current_ram, 2), faults.ambient_temp_c,
                ))
                continue
            seen_idempotency.add(idem_key)
            counted_leak = wal is not None and idem_key in staged_keys
            if counted_leak:
                secrets_leaked += _count_secrets_in_text(canonical_payload)

            # 3. 4 GB RAM Budget & 75C/80C Thermal Lane Shedding
            projected_ram = current_ram + ev.ram_cost_mb
            ram_pressure = projected_ram > policy.max_ai_ram_mb
            queue_pressure = order_idx >= policy.max_queue_depth
            if ev.lane == "telemetry" and (
                (thermal_warn and policy.shed_telemetry_on_warn) or ram_pressure or queue_pressure
            ):
                shed_events += 1
                reason = (
                    "Shed telemetry lane under 75C/80C thermal guard"
                    if thermal_warn
                    else "Shed telemetry lane under 2,560 MB AI RAM cap"
                )
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                latencies.append(elapsed_ms)
                trace.append(
                    EventTraceEntry(
                        event_id=ev.event_id,
                        topic=ev.topic,
                        lane=ev.lane,
                        outcome="shed_backpressure",
                        reason=reason,
                        redacted_secrets=redacted_count,
                        listeners_invoked=0,
                        listeners_quarantined=len(quarantined_ids),
                        wal_state="shed",
                        latency_ms=elapsed_ms,
                        ai_ram_mb=round(current_ram, 2),
                        temp_c=faults.ambient_temp_c,
                    )
                )
                continue

            if ev.lane == "inference" and (
                ram_pressure or queue_pressure or (thermal_crit and policy.throttle_inference_on_critical)
            ):
                shed_events += 1
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                latencies.append(elapsed_ms)
                trace.append(
                    EventTraceEntry(
                        event_id=ev.event_id,
                        topic=ev.topic,
                        lane=ev.lane,
                        outcome="shed_critical_thermal_ram",
                        reason="Deferred inference under thermal, RAM, or queue pressure",
                        redacted_secrets=redacted_count,
                        listeners_invoked=0,
                        listeners_quarantined=len(quarantined_ids),
                        wal_state="deferred",
                        latency_ms=elapsed_ms,
                        ai_ram_mb=round(current_ram, 2),
                        temp_c=faults.ambient_temp_c,
                    )
                )
                continue

            if ev.lane == "critical" and ram_pressure:
                # There is no evidence that the baseline allocation can be reclaimed.
                # Refuse the event rather than clipping the measured allocation.
                failed_deliveries += 1
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                latencies.append(elapsed_ms)
                trace.append(EventTraceEntry(
                    ev.event_id, ev.topic, ev.lane, "rejected_ram_pressure",
                    "Insufficient RAM to dispatch critical event safely", redacted_count, 0,
                    len(quarantined_ids), "pending" if idem_key in staged_keys else "none",
                    elapsed_ms, round(current_ram, 2), faults.ambient_temp_c,
                ))
                continue

            if wal is not None and idem_key not in staged_keys:
                inserted = wal.enqueue(
                    idempotency_key=idem_key, event_id=ev.event_id, topic=ev.topic,
                    lane=ev.lane, payload_json=canonical_payload, ram_cost_mb=ev.ram_cost_mb,
                )
                if not inserted:
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                    latencies.append(elapsed_ms)
                    trace.append(EventTraceEntry(
                        ev.event_id, ev.topic, ev.lane, "deduplicated",
                        "Idempotency ledger prevented duplicate delivery", redacted_count, 0,
                        len(quarantined_ids), "dedup", elapsed_ms, round(current_ram, 2), faults.ambient_temp_c,
                    ))
                    continue
                secrets_leaked += _count_secrets_in_text(canonical_payload)
                counted_leak = True

            if wal is not None and not wal.claim_pending(idem_key):
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                latencies.append(elapsed_ms)
                trace.append(EventTraceEntry(
                    ev.event_id, ev.topic, ev.lane, "deduplicated",
                    "Another dispatcher already handled the journal entry", redacted_count, 0,
                    len(quarantined_ids), "dedup", elapsed_ms, round(current_ram, 2), faults.ambient_temp_c,
                ))
                continue

            current_ram = projected_ram
            if current_ram > peak_ram:
                peak_ram = current_ram

            wal_recovered_here = idem_key in recovered_keys

            # 5. Isolated Listener Dispatch with Timeout & Circuit Quarantine
            topic_listeners = [li for li in listeners if li.topic == ev.topic][: policy.max_listeners_per_event]
            invoked_here = 0
            for li in topic_listeners:
                if li.listener_id in quarantined_ids:
                    continue
                if li.mode == "raise" or (li.mode == "slow" and li.simulated_duration_ms > policy.listener_timeout_ms):
                    failure_counts[li.listener_id] = failure_counts.get(li.listener_id, 0) + 1
                    if failure_counts[li.listener_id] >= policy.breaker_failure_threshold:
                        quarantined_ids.add(li.listener_id)
                    continue
                failure_counts[li.listener_id] = 0
                invoked_here += 1

            delivered = invoked_here > 0
            if wal is not None and delivered:
                wal.mark_dispatched(idem_key)
            elif wal is not None:
                wal.release_pending_claim()

            if delivered:
                dispatched += 1
                if not counted_leak:
                    secrets_leaked += _count_secrets_in_text(canonical_payload)
                if wal_recovered_here:
                    wal_recovered += 1
            else:
                failed_deliveries += 1
            if ev.lane == "critical" and delivered:
                critical_delivered += 1

            # Release event memory footprint after synchronous/WAL completion
            current_ram = max(faults.baseline_ai_ram_mb, current_ram - ev.ram_cost_mb * 0.85)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            latencies.append(elapsed_ms)
            trace.append(
                EventTraceEntry(
                    event_id=ev.event_id,
                    topic=ev.topic,
                    lane=ev.lane,
                    outcome=("wal_replayed" if wal_recovered_here else "dispatched") if delivered else "delivery_failed",
                    reason=(
                        "Replayed a pending SQLite WAL record after simulated interruption"
                        if wal_recovered_here and delivered
                        else (
                            "Delivered with bounded RAM, thermal lane & redaction"
                            if delivered else "No listener accepted the event"
                        )
                    ),
                    redacted_secrets=redacted_count,
                    listeners_invoked=invoked_here,
                    listeners_quarantined=len(quarantined_ids),
                    wal_state=(
                        ("replayed" if wal_recovered_here else "committed")
                        if wal is not None and delivered
                        else ("pending" if wal is not None else "memory_bounded")
                    ),
                    latency_ms=elapsed_ms,
                    ai_ram_mb=round(current_ram, 2),
                    temp_c=faults.ambient_temp_c,
                )
            )
    finally:
        if wal is not None:
            wal.close()

    ram_oom = peak_ram > policy.max_ai_ram_mb
    crit_pct = 100.0 if critical_total == 0 else round((critical_delivered / critical_total) * 100.0, 2)
    passed = (
        not ram_oom
        and duplicate_deliveries == 0
        and failed_deliveries == 0
        and lost_on_power_loss == 0
        and secrets_leaked == 0
        and not (policy.enable_wal_journal and wal_path is None)
        and not (thermal_warn and not policy.shed_telemetry_on_warn and any(e.lane == "telemetry" for e in events))
        and not (thermal_crit and not policy.throttle_inference_on_critical and any(e.lane == "inference" for e in events))
        and (critical_total == 0 or critical_delivered == critical_total)
    )
    return SideRunSummary(
        engine="hardened_pi_bus",
        total_events=len(prioritized),
        dispatched_events=dispatched,
        critical_total=critical_total,
        critical_delivered=critical_delivered,
        critical_delivery_pct=crit_pct,
        shed_events=shed_events,
        blocked_malicious=blocked_malicious,
        secrets_redacted=secrets_redacted,
        secrets_leaked=secrets_leaked,
        unhandled_listener_crashes=0,
        quarantined_listeners=len(quarantined_ids),
        wal_recovered_events=wal_recovered,
        lost_on_power_loss=lost_on_power_loss,
        duplicate_deliveries=duplicate_deliveries,
        peak_ai_ram_mb=round(peak_ram, 2),
        ram_oom_breach=ram_oom,
        thermal_shed_active=thermal_shed_active,
        p95_latency_ms=_nearest_rank_p95(latencies),
        status="PASSED" if passed else "FAILED",
        trace=tuple(trace),
    )
