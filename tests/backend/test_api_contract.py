"""FastAPI 8-route REST contract, OpenAPI parity, X-Request-Id, and streaming body-cap tests."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
from pi_event_bus.api import create_app
from pi_event_bus.config import PiEventBusSettings

REPO_ROOT = Path(__file__).resolve().parents[2]
OPENAPI_PATH = REPO_ROOT / "backend" / "docs" / "openapi.json"


def test_openapi_schema_matches_committed_json_byte_for_byte() -> None:
    app = create_app()
    live = json.dumps(app.openapi(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    committed = OPENAPI_PATH.read_text(encoding="utf-8")
    assert live == committed


def test_all_eight_routes_and_request_id_headers() -> None:
    client = TestClient(create_app())

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json() == {"status": "ok"}
    assert "x-request-id" in r_health.headers

    r_preflight = client.options(
        "/api/v1/meta",
        headers={"Origin": "http://127.0.0.1:5173", "Access-Control-Request-Method": "GET"},
    )
    assert r_preflight.status_code == 200
    assert "x-request-id" in r_preflight.headers

    r_meta = client.get("/api/v1/meta")
    assert r_meta.status_code == 200
    assert r_meta.json()["upstream"]["file_count"] == 20

    r_presets = client.get("/api/v1/presets")
    assert r_presets.status_code == 200
    presets = r_presets.json()["presets"]
    assert len(presets) == 8

    r_inspect = client.post("/api/v1/inspect/preset", json={"preset_id": presets[0]["preset_id"]})
    assert r_inspect.status_code == 200
    assert r_inspect.json()["guard"]["status"] == "PASSED"

    r_custom = client.post(
        "/api/v1/inspect/custom",
        json={
            "title": "Custom Test",
            "events": [
                {
                    "event_id": "c1",
                    "topic": "safety.stop",
                    "lane": "critical",
                    "payload_raw": '{"stop":true}',
                    "ram_cost_mb": 6.0,
                }
            ],
            "listeners": [{"listener_id": "sub1", "topic": "safety.stop", "mode": "healthy"}],
        },
    )
    assert r_custom.status_code == 200
    assert r_custom.json()["guard"]["critical_delivery_pct"] == 100.0

    r_lab = client.post("/api/v1/lab/simulate", json={})
    assert r_lab.status_code == 200
    assert r_lab.json()["wal_journal"]["guard_wal"]["clean_parity_match"] is True

    r_sec = client.post(
        "/api/v1/security/audit",
        json={
            "payload_text": '{"ok":true}',
            "log_text": "alert ops@edge-bus.example.org",
            "idempotency_key": "audit-test-1",
        },
    )
    assert r_sec.status_code == 200
    assert r_sec.json()["payload_gate"]["accepted"] is True
    assert r_sec.json()["redaction"]["redacted_count"] == 1

    r_bench = client.get("/api/v1/benchmarks")
    assert r_bench.status_code == 200
    assert r_bench.json()["overall_pass"] is True


def test_body_size_cap_and_safe_error_envelope() -> None:
    app = create_app(PiEventBusSettings(max_request_bytes=1024))
    client = TestClient(app)

    r_big = client.post(
        "/api/v1/security/audit",
        content=b'{"log_text":"' + b"a" * 2048 + b'"}',
        headers={"Content-Type": "application/json"},
    )
    assert r_big.status_code == 413
    body = r_big.json()
    assert body["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert "x-request-id" in r_big.headers

    r_bad_cl = client.post(
        "/api/v1/security/audit",
        content=b"{}",
        headers={"Content-Type": "application/json", "Content-Length": "not-an-int"},
    )
    assert r_bad_cl.status_code == 400
    assert r_bad_cl.json()["error"]["code"] == "INVALID_CONTENT_LENGTH"

    r_unknown = client.post("/api/v1/inspect/preset", json={"preset_id": "does_not_exist"})
    assert r_unknown.status_code == 422
    assert r_unknown.json()["error"]["code"] == "POLICY_BOUNDS_ERROR"
