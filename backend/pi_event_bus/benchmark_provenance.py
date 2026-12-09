"""Fail-closed provenance verification for docs/test_metrics.json."""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
from typing import Any, cast

from .security import SUPPORTED_REDACTION_CLASSES, parse_strict_json
from .upstream_bridge import verify_upstream_provenance

MAX_METRICS_BYTES = 262_144
SEALED_DATASET_COUNT = 347
SEALED_DATASET_BYTES = 968_098

EXPECTED_CI_GATES: tuple[str, ...] = (
    "upstream_baseline_provenance_verified",
    "tier1_asyncapi_cloudevents_100pct_guard_pass",
    "tier1_jsontestsuite_0pct_false_accept",
    "tier2_pi4b_critical_lane_100pct_delivery",
    "tier2_pi4b_ram_4gb_zero_oom_breach",
    "tier2_upstream_failure_reproduced",
    "tier3_wal_100pct_crash_recovery",
    "tier3_wal_clean_parity_100pct",
    "tier3_redaction_100pct_recall_0pct_fpr",
    "tier3_dos_and_admission_100pct_blocked",
)

TRACKED_BENCHMARK_SOURCES: tuple[str, ...] = (
    "backend/pyproject.toml",
    "backend/pi_event_bus/api.py",
    "backend/pi_event_bus/benchmark_provenance.py",
    "backend/pi_event_bus/bus_runtime.py",
    "backend/pi_event_bus/config.py",
    "backend/pi_event_bus/errors.py",
    "backend/pi_event_bus/lab_simulator.py",
    "backend/pi_event_bus/presets.py",
    "backend/pi_event_bus/security.py",
    "backend/pi_event_bus/service.py",
    "backend/pi_event_bus/spec_yaml.py",
    "backend/pi_event_bus/upstream_bridge.py",
    "benchmarks/run_sealed_benchmarks.py",
)

# Pin the manifest recorded in the initial, version-controlled benchmark report.
# This checks dataset identity; it is not a signature of the benchmark results.
PINNED_SEALED_MANIFEST_SHA256 = "060a5fc08559718a0e8323a2aefc5fd24b6c207d6e93d1cd2c15279690b7b2fe"
TRUSTED_METRICS_ENV = "PI_BUS_TRUSTED_METRICS_SHA256"


def resolve_repo_root() -> Path | None:
    """Locate repository root when running from a source checkout."""
    candidate = Path(__file__).resolve().parents[2]
    if (candidate / "docs").is_dir() and (candidate / "backend" / "pi_event_bus").is_dir():
        return candidate
    return None


def compute_source_hashes(repo_root: Path) -> dict[str, str]:
    """Compute SHA-256 hashes over all tracked backend source files."""
    hashes: dict[str, str] = {}
    for rel in TRACKED_BENCHMARK_SOURCES:
        target = (repo_root / rel).resolve()
        if not target.is_file():
            raise FileNotFoundError(f"Missing tracked source file: {rel}")
        hashes[rel] = hashlib.sha256(target.read_bytes()).hexdigest()
    return hashes


def compute_metrics_digest(doc: dict[str, Any]) -> str:
    """Compute canonical SHA-256 over benchmark report excluding provenance.metrics_sha256."""
    copy_doc = json.loads(json.dumps(doc))
    prov = copy_doc.get("provenance")
    if isinstance(prov, dict):
        prov = dict(prov)
        prov.pop("metrics_sha256", None)
        copy_doc["provenance"] = prov
    canonical = json.dumps(copy_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _is_bool(val: Any) -> bool:
    return isinstance(val, bool)


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_num(val: Any) -> bool:
    if not isinstance(val, (int, float)) or isinstance(val, bool):
        return False
    return not isinstance(val, float) or math.isfinite(val)


def _is_hex64(val: Any) -> bool:
    if not isinstance(val, str) or len(val) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in val)


def _empty_safe_report(status: str, reason: str, drifted: list[str] | None = None) -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "verification_status": status,
        "overall_pass": False,
        "drifted_files": drifted or [],
        "ci_gates": {gate: False for gate in EXPECTED_CI_GATES},
        "provenance": {
            "status": status,
            "reason": reason,
            "sealed_dataset_count": 0,
            "sealed_dataset_bytes": 0,
        },
        "tier1_protocol_and_admission": {},
        "tier2_pi4b_faults": {},
        "tier3_wal_and_redaction": {},
    }


def _validate_report_shape(doc: Any) -> str | None:
    if not isinstance(doc, dict):
        return "Benchmark report root must be a JSON object"
    if doc.get("schema_version") != "1.0.0":
        return "Unsupported benchmark schema_version"
    if not _is_bool(doc.get("overall_pass")):
        return "Invalid overall_pass type"

    gates = doc.get("ci_gates")
    if not isinstance(gates, dict) or set(gates.keys()) != set(EXPECTED_CI_GATES):
        return "ci_gates keys mismatch"
    if not all(_is_bool(v) for v in gates.values()):
        return "ci_gates values must be strict booleans"

    prov = doc.get("provenance")
    if not isinstance(prov, dict):
        return "Missing provenance block"
    if not _is_int(prov.get("sealed_dataset_count")) or prov["sealed_dataset_count"] != SEALED_DATASET_COUNT:
        return "sealed_dataset_count mismatch"
    if not _is_int(prov.get("sealed_dataset_bytes")) or prov["sealed_dataset_bytes"] != SEALED_DATASET_BYTES:
        return "sealed_dataset_bytes mismatch"
    if not _is_hex64(prov.get("sealed_manifest_sha256")):
        return "Invalid sealed_manifest_sha256"
    if not _is_hex64(prov.get("metrics_sha256")):
        return "Invalid metrics_sha256"
    if not _is_bool(prov.get("upstream_verified")):
        return "Invalid upstream_verified"
    for key in ("upstream_repo", "upstream_commit", "upstream_meta_sha256"):
        if not isinstance(prov.get(key), str):
            return f"Invalid provenance field: {key}"

    t1 = doc.get("tier1_protocol_and_admission")
    if not isinstance(t1, dict):
        return "Missing tier1_protocol_and_admission"
    for k in (
        "asyncapi_specs_total", "asyncapi_guard_passed", "jsontestsuite_total",
        "jsontestsuite_false_accepts", "jsontestsuite_n_total", "jsontestsuite_n_rejected",
        "jsontestsuite_y_total", "jsontestsuite_y_passed",
    ):
        if not _is_int(t1.get(k)) or t1[k] < 0:
            return f"Invalid tier1 integer field: {k}"
    if not _is_bool(t1.get("cloudevents_schema_valid")) or not _is_bool(t1.get("unsafe_yaml_rejected")):
        return "Invalid tier1 boolean field"
    if (t1["asyncapi_guard_passed"] > t1["asyncapi_specs_total"]
            or t1["jsontestsuite_y_passed"] > t1["jsontestsuite_y_total"]
            or t1["jsontestsuite_n_rejected"] + t1["jsontestsuite_false_accepts"] != t1["jsontestsuite_n_total"]
            or t1["jsontestsuite_n_total"] + t1["jsontestsuite_y_total"] > t1["jsontestsuite_total"]):
        return "Inconsistent tier1 counts"
    if not _is_num(t1.get("telemetry_p95_latency_ms")):
        return "Invalid telemetry_p95_latency_ms"

    t2 = doc.get("tier2_pi4b_faults")
    if not isinstance(t2, dict) or not isinstance(t2.get("cases"), list):
        return "Missing tier2_pi4b_faults cases"
    for k in ("critical_delivery_pct", "upstream_critical_delivery_pct"):
        if not _is_num(t2.get(k)) or not 0 <= t2[k] <= 100:
            return f"Invalid tier2 numeric field: {k}"
    for k in (
        "critical_total", "guard_oom_breaches", "upstream_oom_breaches",
        "guard_unhandled_crashes", "upstream_unhandled_crashes",
    ):
        if not _is_int(t2.get(k)) or t2[k] < 0:
            return f"Invalid tier2 integer field: {k}"
    for case in t2["cases"]:
        if (not isinstance(case, dict) or not _is_num(case.get("guard_peak_ram_mb"))
                or case["guard_peak_ram_mb"] < 0 or case.get("guard_status") not in ("PASSED", "FAILED")
                or case.get("upstream_status") not in ("PASSED", "VULNERABLE", "FAILED")):
            return "Invalid tier2 case"

    t3 = doc.get("tier3_wal_and_redaction")
    if not isinstance(t3, dict):
        return "Missing tier3_wal_and_redaction"
    for k in (
        "dos_checks_total", "dos_checks_blocked", "redaction_secret_classes", "redaction_secrets_matched",
        "redaction_benign_total", "redaction_benign_false_positives", "wal_batch_size",
        "wal_recovered_after_crash", "wal_dedup_rejected",
    ):
        if not _is_int(t3.get(k)) or t3[k] < 0:
            return f"Invalid tier3 integer field: {k}"
    for k in ("wal_recovery_pct", "redaction_recall_pct", "redaction_benign_fpr_pct"):
        if not _is_num(t3.get(k)) or not 0 <= t3[k] <= 100:
            return f"Invalid tier3 numeric field: {k}"
    if not _is_bool(t3.get("wal_clean_parity_match")):
        return "Invalid wal_clean_parity_match"
    if (t3["dos_checks_blocked"] > t3["dos_checks_total"]
            or t3["redaction_secrets_matched"] > t3["redaction_secret_classes"]
            or t3["redaction_benign_false_positives"] > t3["redaction_benign_total"]
            or t3["wal_recovered_after_crash"] > t3["wal_batch_size"]):
        return "Inconsistent tier3 counts"
    if not _is_hex64(t3.get("wal_clean_parity_fingerprint")):
        return "Invalid wal_clean_parity_fingerprint"

    return None


def compute_ci_gates(doc: dict[str, Any]) -> dict[str, bool]:
    """Compute exact 10 fail-closed CI gates directly from measured tier metrics."""
    t1 = doc["tier1_protocol_and_admission"]
    t2 = doc["tier2_pi4b_faults"]
    t3 = doc["tier3_wal_and_redaction"]
    return {
        "upstream_baseline_provenance_verified": doc["provenance"].get("upstream_verified") is True,
        "tier1_asyncapi_cloudevents_100pct_guard_pass": (
            t1["asyncapi_specs_total"] > 0 and t1["asyncapi_guard_passed"] == t1["asyncapi_specs_total"]
            and t1.get("cloudevents_schema_valid") is True and t1.get("unsafe_yaml_rejected") is True
        ),
        "tier1_jsontestsuite_0pct_false_accept": (
            t1["jsontestsuite_n_total"] > 0 and t1["jsontestsuite_y_total"] > 0
            and t1["jsontestsuite_n_rejected"] == t1["jsontestsuite_n_total"]
            and t1["jsontestsuite_false_accepts"] == 0
        ),
        "tier2_pi4b_critical_lane_100pct_delivery": (
            t2["critical_total"] > 0 and float(t2["critical_delivery_pct"]) == 100.0
            and bool(t2["cases"]) and all(case["guard_status"] == "PASSED" for case in t2["cases"])
        ),
        "tier2_pi4b_ram_4gb_zero_oom_breach": (
            bool(t2["cases"]) and t2["guard_oom_breaches"] == 0
            and all(case["guard_peak_ram_mb"] <= 2560 for case in t2["cases"])
        ),
        "tier2_upstream_failure_reproduced": (
            t2["upstream_oom_breaches"] > 0 or t2["upstream_unhandled_crashes"] > 0
        ),
        "tier3_wal_100pct_crash_recovery": (
            t3["wal_batch_size"] > 0 and t3["wal_recovered_after_crash"] > 0
            and t3["wal_dedup_rejected"] > 0 and float(t3["wal_recovery_pct"]) == 100.0
        ),
        "tier3_wal_clean_parity_100pct": t3.get("wal_clean_parity_match") is True,
        "tier3_redaction_100pct_recall_0pct_fpr": (
            t3["redaction_secret_classes"] == len(SUPPORTED_REDACTION_CLASSES)
            and t3["redaction_secrets_matched"] == t3["redaction_secret_classes"]
            and t3["redaction_benign_total"] > 0 and t3["redaction_benign_false_positives"] == 0
            and float(t3["redaction_recall_pct"]) == 100.0 and float(t3["redaction_benign_fpr_pct"]) == 0.0
        ),
        "tier3_dos_and_admission_100pct_blocked": (
            t3["dos_checks_total"] > 0 and t3["dos_checks_blocked"] == t3["dos_checks_total"]
        ),
    }


def load_verified_benchmark_report(
    metrics_path: Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Load docs/test_metrics.json fail-closed against schema, canonical digest, and live source hashes."""
    resolved_root = resolve_repo_root()
    if resolved_root is None:
        return _empty_safe_report("unverified", "Source checkout unavailable for live attestation")

    try:
        upstream_prov = verify_upstream_provenance()
    except Exception:
        return _empty_safe_report("unverified", "Upstream baseline provenance verification failed")

    if upstream_prov.root_mode != "checkout":
        return _empty_safe_report("unverified", "Benchmark attestation requires checkout root mode")

    if repo_root is not None and repo_root.resolve() != resolved_root.resolve():
        return _empty_safe_report("unverified", "Explicit repo_root does not match checkout root")

    target_path = metrics_path if metrics_path is not None else (resolved_root / "docs" / "test_metrics.json")
    if not target_path.is_file():
        return _empty_safe_report("unverified", "Benchmark metrics report does not exist")

    try:
        raw = target_path.read_bytes()
        parsed, _ = parse_strict_json(raw, max_bytes=MAX_METRICS_BYTES, max_depth=16)
    except Exception:
        return _empty_safe_report("tampered", "Benchmark metrics failed strict RFC-8259 admission")

    shape_error = _validate_report_shape(parsed)
    if shape_error is not None:
        return _empty_safe_report("tampered", f"Benchmark schema check failed: {shape_error}")

    expected_digest = parsed["provenance"]["metrics_sha256"]
    actual_digest = compute_metrics_digest(parsed)
    if expected_digest != actual_digest:
        return _empty_safe_report("tampered", "Benchmark metrics_sha256 digest mismatch")

    prov = parsed["provenance"]
    if (prov["sealed_manifest_sha256"] != PINNED_SEALED_MANIFEST_SHA256
            or prov["upstream_repo"] != upstream_prov.repo
            or prov["upstream_commit"] != upstream_prov.commit
            or prov["upstream_meta_sha256"] != upstream_prov.meta_sha256):
        return _empty_safe_report("tampered", "Benchmark provenance does not match the pinned inputs")

    src_hashes = parsed.get("evaluated_source_hashes")
    try:
        live_hashes = compute_source_hashes(resolved_root)
    except OSError:
        return _empty_safe_report("unverified", "Benchmark source files are unavailable")
    drifted: list[str] = []
    if not isinstance(src_hashes, dict):
        drifted = list(TRACKED_BENCHMARK_SOURCES)
    else:
        for rel, live_sha in live_hashes.items():
            if src_hashes.get(rel) != live_sha:
                drifted.append(rel)
        if set(src_hashes) != set(live_hashes) and not drifted:
            return _empty_safe_report("tampered", "Benchmark source file list mismatch")
    if drifted:
        return _empty_safe_report("stale", "Benchmark source files changed since benchmark run", drifted=drifted)

    expected_gates = compute_ci_gates(parsed)
    if parsed["ci_gates"] != expected_gates or parsed["overall_pass"] != all(expected_gates.values()):
        return _empty_safe_report("tampered", "Benchmark CI gate summary inconsistent with measured metrics")

    # A self-reported hash detects accidental corruption but cannot attest its own
    # origin. Require a digest supplied independently by the operator or CI.
    trusted_digest = os.environ.get(TRUSTED_METRICS_ENV, "").strip().lower()
    if not _is_hex64(trusted_digest):
        return _empty_safe_report("unverified", "Independent trusted benchmark digest is not configured")
    if trusted_digest != actual_digest:
        return _empty_safe_report("tampered", "Benchmark digest does not match the trusted digest")

    parsed["verification_status"] = "evaluated"
    parsed["drifted_files"] = []
    return cast(dict[str, Any], parsed)
