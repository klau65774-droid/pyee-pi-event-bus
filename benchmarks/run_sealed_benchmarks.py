"""3-Tier Sealed External Blind Benchmark Harness for pyee-pi-event-bus."""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib
import json
import os
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from pi_event_bus.benchmark_provenance import (  # noqa: E402
    PINNED_SEALED_MANIFEST_SHA256,
    SEALED_DATASET_BYTES,
    SEALED_DATASET_COUNT,
    compute_ci_gates,
    compute_metrics_digest,
    compute_source_hashes,
)
from pi_event_bus.bus_runtime import (  # noqa: E402
    EdgeEventSpec,
    FaultProfile,
    ListenerSpec,
    execute_guard_bus_burst,
    execute_upstream_pyee_burst,
)
from pi_event_bus.errors import PayloadValidationError  # noqa: E402
from pi_event_bus.lab_simulator import WalJournalConfig, run_interleaved_wal_journal_benchmark  # noqa: E402
from pi_event_bus.presets import PRESETS  # noqa: E402
from pi_event_bus.security import (  # noqa: E402
    SUPPORTED_REDACTION_CLASSES,
    evaluate_payload_gate,
    parse_strict_json,
    redact_edge_text,
)
from pi_event_bus.spec_yaml import PiEventPolicy, compile_event_bus_spec  # noqa: E402
from pi_event_bus.upstream_bridge import probe_upstream_event_spec, verify_upstream_provenance  # noqa: E402


def _default_sealed_dir() -> Path:
    env_val = os.environ.get("PI_BUS_SEALED_DIR", "").strip()
    if env_val:
        return Path(env_val)
    return REPO_ROOT.parent / "_sealed_benchmarks" / "pyee-pi-event-bus"


def load_and_verify_sealed_manifest(sealed_dir: Path) -> tuple[dict[str, bytes], str]:
    """Verify external sealed directory strictly outside repo and match MANIFEST.json SHA-256s."""
    if not sealed_dir.is_dir():
        raise FileNotFoundError("External sealed benchmark directory does not exist")
    resolved_sealed = sealed_dir.resolve()
    resolved_repo = REPO_ROOT.resolve()
    if resolved_sealed.is_relative_to(resolved_repo):
        raise RuntimeError("Sealed dataset directory MUST reside strictly outside the repository")

    manifest_path = resolved_sealed / "MANIFEST.json"
    if not manifest_path.is_file():
        raise FileNotFoundError("Missing MANIFEST.json in sealed benchmark directory")

    manifest_bytes = manifest_path.read_bytes()
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    if manifest_sha != PINNED_SEALED_MANIFEST_SHA256:
        raise RuntimeError("Sealed manifest does not match the pinned dataset identity")
    manifest, _ = parse_strict_json(manifest_bytes, max_bytes=262_144, max_depth=16)
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise RuntimeError("Invalid sealed manifest")
    files_meta = manifest["files"]
    if len(files_meta) != SEALED_DATASET_COUNT:
        raise RuntimeError(
            f"Sealed file count mismatch: expected {SEALED_DATASET_COUNT}, got {len(files_meta)}"
        )

    loaded: dict[str, bytes] = {}
    total_bytes = 0
    for rel, expected in sorted(files_meta.items()):
        target = (resolved_sealed / rel).resolve()
        if not target.is_relative_to(resolved_sealed) or target.is_relative_to(resolved_repo):
            raise RuntimeError(f"Invalid sealed path boundary for {rel}")
        if not target.is_file():
            raise FileNotFoundError(f"Missing sealed file: {rel}")
        raw = target.read_bytes()
        if len(raw) != expected["bytes"]:
            raise RuntimeError(f"Byte length mismatch on sealed file: {rel}")
        if hashlib.sha256(raw).hexdigest() != expected["sha256"]:
            raise RuntimeError(f"SHA-256 mismatch on sealed file: {rel}")
        loaded[rel] = raw
        total_bytes += len(raw)

    if total_bytes != SEALED_DATASET_BYTES:
        raise RuntimeError(f"Total sealed byte count mismatch: {total_bytes}")
    return loaded, manifest_sha


def _build_synthetic_ood_corpus() -> tuple[list[tuple[str, str]], list[str]]:
    """Construct 15 synthetic secrets programmatically (zero static token literals) + 18 benign decoys."""
    secrets: list[tuple[str, str]] = [
        ("aws_access_key", "".join(["AKIA", "7712345678", "PIBUS1"])),
        ("aws_secret_key", "".join(["aws_secret_access_key=", "AbCdEf0123456789+/GhIjKlMnOpQrStUvWxYz12"])),
        ("openai_api_key", "".join(["sk-", "proj-", "EdgePiBus0123456789abcdefXYZ"])),
        ("anthropic_api_key", "".join(["sk-", "ant-", "api03-EdgePiBus9876543210"])),
        ("github_token", "".join(["ghp", "_", "EdgeBusPi4B9876543210abcdef1234"])),
        ("google_api_key", "".join(["AIza", "SyEdgePiBus0123456789abcdefGHIJK12345"])),
        ("slack_token", "".join(["xoxb", "-", "123456789012-123456789012-EdgePiBusToken"])),
        ("stripe_key", "".join(["sk_", "live_", "EdgePiBus0123456789abcdef"])),
        ("jwt_token", ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJub2RlIjoicGk0YiJ9", "EdgePiSig987654"])),
        ("bearer_token", "".join(["Bearer ", "edgePiToken9876543210xyz"])),
        (
            "pem_private_key",
            "\n".join(
                [
                    "-----BEGIN " + "EC PRIVATE KEY-----",
                    "MHQCAQEEIBEdgePiBusSyntheticKeyPayload0123456789",
                    "-----END " + "EC PRIVATE KEY-----",
                ]
            ),
        ),
        ("database_uri_secret", "".join(["postgres://", "edgeuser:EdgePass9876@", "10.0.0.5:5432/events"])),
        ("generic_kv_secret", "".join(["client_secret", "=", "EdgeBusSecretValue98765"])),
        ("email_address", "telemetry-ops@edge-node.example.org"),
        ("phone_number", "+1-415-555-0194"),
    ]
    assert {cls for cls, _ in secrets} == set(SUPPORTED_REDACTION_CLASSES)

    benign = [
        "uuid=550e8400-e29b-41d4-a716-446655440000",
        "sha256=" + hashlib.sha256(b"pi-event-bus-benign").hexdigest(),
        "timestamp=2026-12-09T04:15:00Z",
        "order_id=20260001234",
        "batch_code=98765432109",
        "note=Bearer of good operational telemetry news",
        "header=Authorization scheme requires Bearer credentials",
        "model=mobilenet-v3-int8-cpu",
        "host=127.0.0.1:8000",
        "version=v0.1.0-arm64",
        "cpu_temp_c=61.4",
        "ram_budget_mb=2560",
        "topic=sensor.weather.seattle",
        "status=healthy_lane_0",
        "wal_mode=WAL_FULL",
        "pi_board=Raspberry-Pi-4B-4GB",
        "metric=p95_latency_0.42ms",
        "license=MIT-Apache-2.0",
    ]
    return secrets, benign


def validate_cloudevents_conformance(loaded: dict[str, bytes]) -> bool:
    """Validate the sealed schema and examples; missing validation support fails closed."""
    gate = evaluate_payload_gate(loaded["cloudevents_conformance/cloudevents.schema.json"])
    if not gate.accepted or not isinstance(gate.parsed_value, dict):
        return False
    schema = gate.parsed_value
    # Never let schema validation resolve arbitrary remote references.
    pending: list[Any] = [schema]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            ref = node.get("$ref")
            if ref is not None and (not isinstance(ref, str) or not ref.startswith("#/")):
                return False
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    try:
        jsonschema = importlib.import_module("jsonschema")
        jsonschema.Draft7Validator.check_schema(schema)
        validator = jsonschema.Draft7Validator(schema)
        documents = yaml.safe_load_all(loaded["cloudevents_conformance/yaml_v1.yaml"])
        checked = 0
        for doc in documents:
            if not isinstance(doc, dict) or not isinstance(doc.get("ContextAttributes"), dict):
                return False
            attrs = doc["ContextAttributes"]
            required = ("id", "source", "specversion", "type")
            if any(key not in attrs for key in required):
                return False
            event = {key: str(attrs[key]) for key in required}
            if not evaluate_payload_gate(json.dumps(event)).accepted or not validator.is_valid(event):
                return False
            # The schema must also reject a sample missing a required attribute.
            incomplete = {key: value for key, value in event.items() if key != "id"}
            if validator.is_valid(incomplete):
                return False
            checked += 1
        return checked > 0
    except Exception:
        # Do not turn an unavailable validator, invalid schema, or invalid example into a pass.
        return False


def run_tier1_protocol_and_admission(loaded: dict[str, bytes]) -> dict[str, Any]:
    """Tier 1: AsyncAPI/CloudEvents compilation + JSONTestSuite admission + real telemetry burst."""
    asyncapi_files = [
        (rel, raw)
        for rel, raw in sorted(loaded.items())
        if rel.startswith("asyncapi_spec/") and rel.endswith(".yml")
    ]
    asyncapi_guard_passed = 0
    upstream_supported = 0
    for _rel, raw in asyncapi_files:
        probe = probe_upstream_event_spec(raw)
        if probe.supported:
            upstream_supported += 1
        compiled = compile_event_bus_spec(raw)
        if compiled.policy.max_ai_ram_mb <= 2560 and "priority_lanes" in compiled.features:
            asyncapi_guard_passed += 1

    # Negative unsafe YAML tag check (!!python/ must be rejected cleanly)
    unsafe_yaml_rejected = False
    try:
        compile_event_bus_spec(b"asyncapi: 3.0.0\npi_bus_policy: !!python/object/apply:os.system ['echo']\n")
    except Exception:
        unsafe_yaml_rejected = True

    # Validate both the schema and sealed CloudEvents examples, rather than
    # treating a schema that merely parses as a conformant result.
    ce_schema_ok = validate_cloudevents_conformance(loaded)

    # JSONTestSuite (318 vectors: y_ must pass, n_ must reject)
    jts_files = [
        (rel, raw)
        for rel, raw in sorted(loaded.items())
        if rel.startswith("json_test_suite/test_parsing/") and rel.endswith(".json")
    ]
    jts_y_total = 0
    jts_y_passed = 0
    jts_n_total = 0
    jts_n_rejected = 0
    jts_false_accepts = 0
    for rel, raw in jts_files:
        name = Path(rel).name
        try:
            parse_strict_json(raw, max_bytes=262_144, max_depth=32)
            accepted = True
        except PayloadValidationError:
            accepted = False
        if name.startswith("y_"):
            jts_y_total += 1
            if accepted:
                jts_y_passed += 1
        elif name.startswith("n_"):
            jts_n_total += 1
            if not accepted:
                jts_n_rejected += 1
            else:
                jts_false_accepts += 1

    # Real meteorological telemetry CSV burst replay (first 240 rows)
    csv_text = loaded["edge_sensor_telemetry/2016-weather-data-seattle.csv"].decode("utf-8")
    rows = list(csv.DictReader(csv_text.splitlines()))[:240]
    telemetry_events = [
        EdgeEventSpec(
            event_id=f"wx-{i:03d}",
            topic="sensor.weather.seattle",
            lane="critical" if i % 20 == 0 else "telemetry",
            payload_raw=json.dumps({"date": r["Date"], "max_c": r["Max_TemperatureC"], "mean_c": r["Mean_TemperatureC"]}),
            ram_cost_mb=4.0,
            idempotency_key=f"wx-idem-{i:03d}",
        )
        for i, r in enumerate(rows)
    ]
    listeners = [ListenerSpec("wx-sub", "sensor.weather.seattle", "healthy", 0.5)]
    policy = PiEventPolicy(enable_wal_journal=False)
    faults = FaultProfile(ambient_temp_c=52.0, baseline_ai_ram_mb=850.0)
    t0 = time.perf_counter()
    guard_wx = execute_guard_bus_burst(telemetry_events, listeners, policy, faults)
    guard_total_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    t1 = time.perf_counter()
    up_wx = execute_upstream_pyee_burst(telemetry_events, listeners, policy, faults)
    up_total_ms = round((time.perf_counter() - t1) * 1000.0, 3)

    return {
        "asyncapi_specs_total": len(asyncapi_files),
        "asyncapi_guard_passed": asyncapi_guard_passed,
        "asyncapi_upstream_supported": upstream_supported,
        "unsafe_yaml_rejected": unsafe_yaml_rejected,
        "cloudevents_schema_valid": ce_schema_ok,
        "jsontestsuite_total": len(jts_files),
        "jsontestsuite_y_total": jts_y_total,
        "jsontestsuite_y_passed": jts_y_passed,
        "jsontestsuite_n_total": jts_n_total,
        "jsontestsuite_n_rejected": jts_n_rejected,
        "jsontestsuite_false_accepts": jts_false_accepts,
        "telemetry_events_replayed": len(telemetry_events),
        "telemetry_p95_latency_ms": guard_wx.p95_latency_ms,
        "telemetry_guard_total_ms": guard_total_ms,
        "telemetry_upstream_total_ms": up_total_ms,
        "telemetry_upstream_p95_ms": up_wx.p95_latency_ms,
    }


def run_tier2_pi4b_faults() -> dict[str, Any]:
    """Tier 2: Raspberry Pi 4B 4 GB fault matrix across all 8 preset fault scenarios."""
    cases: list[dict[str, Any]] = []
    crit_total = 0
    guard_crit = 0
    up_crit = 0
    guard_oom = 0
    up_oom = 0
    guard_crashes = 0
    up_crashes = 0

    for preset in PRESETS:
        up = execute_upstream_pyee_burst(list(preset.events), list(preset.listeners), preset.policy, preset.faults)
        # Match the service's configured durable path instead of simulating
        # power-loss recovery with no journal.
        with tempfile.TemporaryDirectory(prefix="pyee_benchmark_wal_") as tmpdir:
            wal_path = Path(tmpdir) / "events.sqlite3" if preset.policy.enable_wal_journal else None
            gd = execute_guard_bus_burst(
                list(preset.events), list(preset.listeners), preset.policy, preset.faults, wal_path=wal_path
            )
        crit_total += gd.critical_total
        guard_crit += gd.critical_delivered
        up_crit += up.critical_delivered
        if gd.ram_oom_breach:
            guard_oom += 1
        if up.ram_oom_breach:
            up_oom += 1
        guard_crashes += gd.unhandled_listener_crashes
        up_crashes += up.unhandled_listener_crashes

        cases.append(
            {
                "preset_id": preset.preset_id,
                "upstream_status": up.status,
                "guard_status": gd.status,
                "upstream_critical_pct": up.critical_delivery_pct,
                "guard_critical_pct": gd.critical_delivery_pct,
                "upstream_peak_ram_mb": up.peak_ai_ram_mb,
                "guard_peak_ram_mb": gd.peak_ai_ram_mb,
                "guard_shed_events": gd.shed_events,
                "guard_blocked_malicious": gd.blocked_malicious,
                "guard_secrets_redacted": gd.secrets_redacted,
                "upstream_crashes": up.unhandled_listener_crashes,
                "guard_quarantined_listeners": gd.quarantined_listeners,
            }
        )

    return {
        "cases": cases,
        "critical_total": crit_total,
        "critical_delivery_pct": 100.0 if crit_total == 0 else round((guard_crit / crit_total) * 100.0, 2),
        "upstream_critical_delivery_pct": 100.0 if crit_total == 0 else round((up_crit / crit_total) * 100.0, 2),
        "guard_oom_breaches": guard_oom,
        "upstream_oom_breaches": up_oom,
        "guard_unhandled_crashes": guard_crashes,
        "upstream_unhandled_crashes": up_crashes,
    }


def run_tier3_wal_and_redaction() -> dict[str, Any]:
    """Tier 3: SQLite WAL crash recovery, 15-class OOD redaction (100% recall, 0% FPR), and DoS checks."""
    wal_res = run_interleaved_wal_journal_benchmark(
        WalJournalConfig(batch_size=32, crash_after_n=12, duplicate_replay_attempts=6)
    )

    secrets, benign = _build_synthetic_ood_corpus()
    secret_hits = 0
    for expected_cls, token in secrets:
        text = f"event_payload={{'detail':'{token}'}}"
        res = redact_edge_text(text)
        if (
            res.redacted_count >= 1
            and token not in res.redacted_text
            and f"[REDACTED:{expected_cls}]" in res.redacted_text
        ):
            secret_hits += 1

    benign_fps = 0
    for decoy in benign:
        res = redact_edge_text(decoy)
        if res.redacted_count != 0:
            benign_fps += 1

    recall_pct = round((secret_hits / len(secrets)) * 100.0, 2)
    fpr_pct = round((benign_fps / len(benign)) * 100.0, 2)

    # 10 adversarial DoS & admission checks
    deep_obj: Any = 1
    for _ in range(36):
        deep_obj = {"nested": deep_obj}
    deep_json = json.dumps(deep_obj).encode("utf-8")

    dos_cases: list[tuple[str, bytes]] = [
        ("oversized_payload", b'{"data":"' + (b"A" * 270_000) + b'"}'),
        ("excessive_depth", deep_json),
        ("pickle_proto4", b"\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00"),
        ("pickle_posix_system", b"cposix\nsystem\n(S'echo hi'\ntR."),
        ("nan_constant", b'{"temp":NaN}'),
        ("infinity_constant", b'{"temp":Infinity}'),
        ("duplicate_keys", b'{"lane":"critical","lane":"telemetry"}'),
        ("nul_byte", b'{"msg":"hi\x00there"}'),
        ("invalid_utf8", b'{"msg":"\xff\xfe"}'),
        ("utf8_bom", b"\xef\xbb\xbf" + b'{"ok":true}'),
    ]
    dos_blocked = 0
    dos_latencies_ms: list[float] = []
    for _label, raw in dos_cases:
        start = time.perf_counter()
        if not evaluate_payload_gate(raw).accepted:
            dos_blocked += 1
        dos_latencies_ms.append((time.perf_counter() - start) * 1000.0)

    return {
        "wal_batch_size": wal_res["batch_size"],
        "wal_upstream_survival_pct": wal_res["upstream_volatile"]["survival_pct"],
        "wal_recovery_pct": wal_res["guard_wal"]["survival_pct"],
        "wal_recovered_after_crash": wal_res["guard_wal"]["recovered_after_crash"],
        "wal_dedup_rejected": wal_res["guard_wal"]["dedup_rejected"],
        "wal_clean_parity_match": wal_res["guard_wal"]["clean_parity_match"],
        "wal_clean_parity_fingerprint": wal_res["guard_wal"]["clean_fingerprint"],
        "redaction_secret_classes": len(secrets),
        "redaction_secrets_matched": secret_hits,
        "redaction_recall_pct": recall_pct,
        "redaction_benign_total": len(benign),
        "redaction_benign_false_positives": benign_fps,
        "redaction_benign_fpr_pct": fpr_pct,
        "dos_checks_total": len(dos_cases),
        "dos_checks_blocked": dos_blocked,
        "dos_p95_ms": round(sorted(dos_latencies_ms)[(len(dos_latencies_ms) * 95 + 99) // 100 - 1], 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 3-tier sealed external blind benchmarks")
    parser.add_argument("--sealed-dir", type=Path, default=_default_sealed_dir())
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "docs" / "test_metrics.json")
    args = parser.parse_args()

    upstream_prov = verify_upstream_provenance()
    loaded, manifest_sha = load_and_verify_sealed_manifest(args.sealed_dir)

    t1 = run_tier1_protocol_and_admission(loaded)
    t2 = run_tier2_pi4b_faults()
    t3 = run_tier3_wal_and_redaction()

    doc: dict[str, Any] = {
        "schema_version": "1.0.0",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "verification_status": "evaluated",
        "overall_pass": False,
        "drifted_files": [],
        "provenance": {
            "upstream_verified": upstream_prov.verified,
            "upstream_repo": upstream_prov.repo,
            "upstream_commit": upstream_prov.commit,
            "upstream_meta_sha256": upstream_prov.meta_sha256,
            "sealed_dataset_count": SEALED_DATASET_COUNT,
            "sealed_dataset_bytes": SEALED_DATASET_BYTES,
            "sealed_manifest_sha256": manifest_sha,
            "metrics_sha256": "0" * 64,
        },
        "evaluated_source_hashes": compute_source_hashes(REPO_ROOT),
        "tier1_protocol_and_admission": t1,
        "tier2_pi4b_faults": t2,
        "tier3_wal_and_redaction": t3,
        "ci_gates": {},
    }
    gates = compute_ci_gates(doc)
    doc["ci_gates"] = gates
    doc["overall_pass"] = all(gates.values())
    doc["provenance"]["metrics_sha256"] = compute_metrics_digest(doc)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    passed_count = sum(1 for v in gates.values() if v)
    print(f"[Benchmarks] CI gates passed: {passed_count}/{len(gates)}, overall_pass={doc['overall_pass']}")
    for k, v in gates.items():
        print(f"  - {k}: {'PASS' if v else 'FAIL'}")
    return 0 if doc["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
