"""Fail-closed provenance verification tests for docs/test_metrics.json."""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from pi_event_bus import benchmark_provenance
from pi_event_bus.benchmark_provenance import (
    EXPECTED_CI_GATES,
    MAX_METRICS_BYTES,
    TRUSTED_METRICS_ENV,
    compute_ci_gates,
    compute_metrics_digest,
    compute_source_hashes,
    load_verified_benchmark_report,
)
from pi_event_bus.upstream_bridge import verify_upstream_provenance

from benchmarks.run_sealed_benchmarks import validate_cloudevents_conformance

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_valid_doc() -> dict[str, Any]:
    doc: dict[str, Any] = json.loads((REPO_ROOT / "docs" / "test_metrics.json").read_bytes())
    doc["evaluated_source_hashes"] = compute_source_hashes(REPO_ROOT)
    doc["provenance"]["metrics_sha256"] = compute_metrics_digest(doc)
    return doc


def _write_fixture(path: Path, doc: dict[str, Any]) -> Path:
    doc["provenance"]["metrics_sha256"] = compute_metrics_digest(doc)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_valid_report_evaluates_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    doc = _make_valid_doc()
    path = _write_fixture(tmp_path / "metrics.json", doc)
    monkeypatch.setenv(TRUSTED_METRICS_ENV, doc["provenance"]["metrics_sha256"])
    out = load_verified_benchmark_report(metrics_path=path, repo_root=REPO_ROOT)
    assert out["verification_status"] == "evaluated"
    assert out["overall_pass"] is True
    assert out["drifted_files"] == []


def test_self_reported_digest_requires_independent_trust(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    doc = _make_valid_doc()
    path = _write_fixture(tmp_path / "metrics.json", doc)
    monkeypatch.delenv(TRUSTED_METRICS_ENV, raising=False)
    out = load_verified_benchmark_report(metrics_path=path)
    assert out["verification_status"] == "unverified"
    assert out["overall_pass"] is False
    assert not any(out["ci_gates"].values())

    monkeypatch.setenv(TRUSTED_METRICS_ENV, "0" * 64)
    assert load_verified_benchmark_report(metrics_path=path)["verification_status"] == "tampered"


def test_tampered_digest_fails_closed(tmp_path: Path) -> None:
    doc = _make_valid_doc()
    doc["overall_pass"] = False
    path = tmp_path / "tampered.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    out = load_verified_benchmark_report(metrics_path=path)
    assert out["verification_status"] == "tampered"
    assert out["overall_pass"] is False


@pytest.mark.parametrize(
    ("section", "field", "value"),
    (
        ("ci_gates", EXPECTED_CI_GATES[0], "yes"),
        ("ci_gates", "unknown_gate", True),
        ("provenance", "sealed_dataset_count", 99),
        ("provenance", "upstream_verified", "yes"),
        ("tier1_protocol_and_admission", "asyncapi_specs_total", True),
        ("tier1_protocol_and_admission", "cloudevents_schema_valid", "yes"),
        ("tier2_pi4b_faults", "cases", {}),
        ("tier3_wal_and_redaction", "wal_clean_parity_match", "yes"),
        ("tier3_wal_and_redaction", "wal_clean_parity_fingerprint", "bad-hex"),
    ),
)
def test_digest_alone_does_not_bypass_schema_validation(
    tmp_path: Path, section: str, field: str, value: object
) -> None:
    doc = _make_valid_doc()
    doc[section][field] = value
    path = _write_fixture(tmp_path / "bad.json", doc)
    out = load_verified_benchmark_report(metrics_path=path)
    assert out["verification_status"] == "tampered"
    assert out["overall_pass"] is False
    assert not any(out["ci_gates"].values())


def test_source_drift_degrades_to_stale(tmp_path: Path) -> None:
    doc = _make_valid_doc()
    doc["evaluated_source_hashes"]["backend/pi_event_bus/api.py"] = "0" * 64
    path = _write_fixture(tmp_path / "stale.json", doc)
    out = load_verified_benchmark_report(metrics_path=path)
    assert out["verification_status"] == "stale"
    assert out["overall_pass"] is False
    assert "backend/pi_event_bus/api.py" in out["drifted_files"]


def test_benchmark_runner_is_in_source_fingerprint() -> None:
    assert "benchmarks/run_sealed_benchmarks.py" in compute_source_hashes(REPO_ROOT)


def test_cloudevents_validation_fails_closed_without_schema_validator(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "jsonschema", None)
    loaded = {
        "cloudevents_conformance/cloudevents.schema.json": b'{"type":"object"}',
        "cloudevents_conformance/yaml_v1.yaml": b"ContextAttributes: {}",
    }
    assert validate_cloudevents_conformance(loaded) is False


def test_cloudevents_validation_rejects_remote_schema_references() -> None:
    loaded = {"cloudevents_conformance/cloudevents.schema.json": b'{"$ref":"https://example.invalid/schema"}'}
    assert validate_cloudevents_conformance(loaded) is False


def test_pinned_manifest_mismatch_is_tampered(tmp_path: Path) -> None:
    doc = _make_valid_doc()
    doc["provenance"]["sealed_manifest_sha256"] = "0" * 64
    path = _write_fixture(tmp_path / "metrics.json", doc)
    out = load_verified_benchmark_report(metrics_path=path)
    assert out["verification_status"] == "tampered"


@pytest.mark.parametrize(
    ("section", "field", "value", "gate"),
    (
        ("provenance", "upstream_verified", "yes", "upstream_baseline_provenance_verified"),
        ("tier1_protocol_and_admission", "cloudevents_schema_valid", False, "tier1_asyncapi_cloudevents_100pct_guard_pass"),
        ("tier1_protocol_and_admission", "jsontestsuite_n_total", 0, "tier1_jsontestsuite_0pct_false_accept"),
        ("tier2_pi4b_faults", "critical_total", 0, "tier2_pi4b_critical_lane_100pct_delivery"),
        ("tier3_wal_and_redaction", "wal_recovered_after_crash", 0, "tier3_wal_100pct_crash_recovery"),
        ("tier3_wal_and_redaction", "wal_clean_parity_match", "yes", "tier3_wal_clean_parity_100pct"),
        ("tier3_wal_and_redaction", "redaction_secrets_matched", 0, "tier3_redaction_100pct_recall_0pct_fpr"),
        ("tier3_wal_and_redaction", "dos_checks_total", 0, "tier3_dos_and_admission_100pct_blocked"),
    ),
)
def test_ci_gates_fail_closed_for_missing_or_invalid_evidence(
    section: str, field: str, value: object, gate: str
) -> None:
    doc = _make_valid_doc()
    doc[section][field] = value
    assert compute_ci_gates(doc)[gate] is False


def test_critical_gate_requires_each_guard_case_to_pass() -> None:
    doc = _make_valid_doc()
    doc["tier2_pi4b_faults"]["cases"][0]["guard_status"] = "FAILED"
    assert compute_ci_gates(doc)["tier2_pi4b_critical_lane_100pct_delivery"] is False


def test_wheel_mode_or_missing_root_degrades_to_unverified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write_fixture(tmp_path / "metrics.json", _make_valid_doc())
    monkeypatch.setattr(benchmark_provenance, "resolve_repo_root", lambda: None)
    assert load_verified_benchmark_report(metrics_path=path)["verification_status"] == "unverified"

    monkeypatch.setattr(benchmark_provenance, "resolve_repo_root", lambda: REPO_ROOT)
    wheel = replace(verify_upstream_provenance(), root_mode="wheel")
    monkeypatch.setattr(benchmark_provenance, "verify_upstream_provenance", lambda: wheel)
    assert load_verified_benchmark_report(metrics_path=path)["verification_status"] == "unverified"


@pytest.mark.parametrize(
    "raw",
    (b'{"a":1,"a":2}', b'{"v":NaN}', b" " * (MAX_METRICS_BYTES + 1)),
)
def test_inadmissible_metrics_file_returns_safe_empty_shape(tmp_path: Path, raw: bytes) -> None:
    path = tmp_path / "metrics.json"
    path.write_bytes(raw)
    out = load_verified_benchmark_report(metrics_path=path)
    assert out["verification_status"] == "tampered"
    assert set(out["ci_gates"]) == set(EXPECTED_CI_GATES)
    assert not any(out["ci_gates"].values())
