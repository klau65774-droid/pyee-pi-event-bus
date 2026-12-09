"""Fail-closed provenance verification tests for docs/test_metrics.json."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from pi_event_bus import benchmark_provenance
from pi_event_bus.benchmark_provenance import (
    EXPECTED_CI_GATES,
    MAX_METRICS_BYTES,
    compute_metrics_digest,
    compute_source_hashes,
    load_verified_benchmark_report,
)
from pi_event_bus.upstream_bridge import verify_upstream_provenance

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


def test_valid_report_evaluates_cleanly(tmp_path: Path) -> None:
    path = _write_fixture(tmp_path / "metrics.json", _make_valid_doc())
    out = load_verified_benchmark_report(metrics_path=path, repo_root=REPO_ROOT)
    assert out["verification_status"] == "evaluated"
    assert out["overall_pass"] is True
    assert out["drifted_files"] == []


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
        ("tier1_protocol_and_admission", "asyncapi_specs_total", True),
        ("tier2_pi4b_faults", "cases", {}),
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
