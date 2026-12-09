"""FastAPI 8-route REST contract, OpenAPI parity, X-Request-Id, and streaming body-cap tests."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pi_event_bus.api import create_app
from pi_event_bus.config import PiEventBusSettings
from pydantic import ValidationError

REPO_ROOT = Path(__file__).resolve().parents[2]
OPENAPI_PATH = REPO_ROOT / "backend" / "docs" / "openapi.json"


def test_openapi_schema_matches_committed_json_byte_for_byte() -> None:
    app = create_app()
    live = json.dumps(app.openapi(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    assert live.encode("utf-8") == OPENAPI_PATH.read_bytes()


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
    if r_bench.json()["verification_status"] != "evaluated":
        assert r_bench.json()["overall_pass"] is False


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


def test_unknown_paths_preflight_and_server_errors_have_safe_envelopes() -> None:
    app = create_app()

    @app.get("/_test_error", include_in_schema=False)
    async def fail() -> None:
        raise RuntimeError("sensitive internal detail")

    client = TestClient(app, raise_server_exceptions=False)
    responses = [
        client.get("/missing"),
        client.put("/health"),
        client.get("/_test_error"),
        client.options("/health", headers={
            "Origin": "http://127.0.0.1:5173", "Access-Control-Request-Method": "DELETE"
        }),
    ]
    assert [response.status_code for response in responses] == [404, 405, 500, 400]
    for response in responses:
        assert response.headers["x-request-id"] == response.json()["error"]["request_id"]
        assert "sensitive internal detail" not in response.text
        assert "Traceback" not in response.text


def test_asgi_streaming_limit_applies_without_content_length() -> None:
    app = create_app(PiEventBusSettings(max_request_bytes=1024))
    sent: list[dict[str, object]] = []
    chunks = iter([
        {"type": "http.request", "body": b"a" * 700, "more_body": True},
        {"type": "http.request", "body": b"b" * 700, "more_body": False},
    ])

    async def receive() -> dict[str, object]:
        return next(chunks)

    async def send(message: dict[str, object]) -> None:
        sent.append(message)

    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": "POST", "scheme": "http", "path": "/api/v1/security/audit",
        "raw_path": b"/api/v1/security/audit", "query_string": b"",
        "headers": [(b"origin", b"http://127.0.0.1:5173")],
        "server": ("localhost", 80), "client": ("localhost", 1234),
    }
    asyncio.run(app(scope, receive, send))  # type: ignore[arg-type]
    assert sent[0]["status"] == 413
    headers = dict(sent[0]["headers"])  # type: ignore[arg-type]
    payload = json.loads(sent[1]["body"])  # type: ignore[arg-type]
    assert payload["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert headers[b"x-request-id"].decode() == payload["error"]["request_id"]
    assert headers[b"access-control-allow-origin"] == b"http://127.0.0.1:5173"


def test_settings_and_api_reject_unsafe_hardware_limits() -> None:
    with pytest.raises(ValidationError):
        PiEventBusSettings(max_ai_ram_mb=2561)
    with pytest.raises(ValidationError):
        PiEventBusSettings(thermal_warn_c=76)
    assert PiEventBusSettings(thermal_warn_c=70, thermal_critical_c=78).thermal_warn_c == 70

    response = TestClient(create_app()).post("/api/v1/inspect/custom", json={
        "events": [{"event_id": "e", "topic": "safety", "lane": "critical", "payload_raw": "{}"}],
        "policy": {"max_ai_ram_mb": 2561},
    })
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "REQUEST_VALIDATION_ERROR"


@pytest.mark.parametrize(
    "content",
    [
        b'{"log_text":"a","log_text":"b"}',
        b'{"log_text":"ok","ignored":NaN}',
        b'{"log_text":"ok","ignored":Infinity}',
        b'{"log_text":"ok","ignored":1e400}',
        b'{"log_text":"ok","ignored":' + b"[" * 33 + b"0" + b"]" * 33 + b"}",
        b"\xef\xbb\xbf" + b'{"log_text":"ok"}',
        b'{"log_text":"\xff"}',
        b'{"log_text":"x\x00y"}',
        b'{"log_text":"\\ud800"}',
    ],
)
def test_outer_json_envelope_rejects_inadmissible_documents(content: bytes) -> None:
    response = TestClient(create_app()).post(
        "/api/v1/security/audit", content=content, headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 400
    assert response.headers["x-request-id"] == response.json()["error"]["request_id"]


def test_outer_json_allows_diagnostic_payload_containing_unsafe_yaml_text() -> None:
    unsafe = "!!python/" + "object/apply:os.system"
    response = TestClient(create_app()).post(
        "/api/v1/security/audit", json={"payload_text": unsafe, "log_text": unsafe}
    )
    assert response.status_code == 200
    assert response.json()["payload_gate"]["accepted"] is False
    assert response.json()["payload_gate"]["rejected_rule"] == "PICKLE_REJECTED"


@pytest.mark.parametrize("media_type", ["application/vnd.test+json", ""])
def test_outer_json_also_guards_json_suffix_and_absent_content_type(media_type: str) -> None:
    headers = {"Content-Type": media_type} if media_type else {}
    response = TestClient(create_app()).post(
        "/api/v1/security/audit", content=b'{"log_text":"a","log_text":"b"}', headers=headers
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "DUPLICATE_JSON_KEY"


def test_outer_json_depth_limit_and_more_conservative_configuration() -> None:
    request_at_limit = b'{"log_text":"ok","ignored":' + b"[" * 31 + b"0" + b"]" * 31 + b"}"
    response = TestClient(create_app()).post(
        "/api/v1/security/audit", content=request_at_limit, headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 200
    limited = TestClient(create_app(PiEventBusSettings(max_json_depth=4))).post(
        "/api/v1/security/audit", content=request_at_limit, headers={"Content-Type": "application/json"}
    )
    assert limited.status_code == 400
    assert limited.json()["error"]["code"] == "DEPTH_LIMIT_EXCEEDED"
    with pytest.raises(ValidationError):
        PiEventBusSettings(max_json_depth=33)
