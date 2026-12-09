"""FastAPI 8-route REST API with streaming request size cap, X-Request-Id, and safe error envelope."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Awaitable, Callable
from typing import Any, Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .bus_runtime import EdgeEventSpec, EventLane, FaultProfile, ListenerSpec
from .config import PiEventBusSettings, get_settings
from .errors import PayloadValidationError, PiEventBusError
from .lab_simulator import BurstSimulationConfig, WalJournalConfig
from .security import parse_json_envelope
from .service import (
    get_benchmarks_report,
    get_service_meta,
    inspect_preset_by_id,
    list_presets,
    run_inspection,
    run_lab_simulation,
    run_security_audit,
)
from .spec_yaml import PiEventPolicy


class HealthResponse(BaseModel):
    status: str = "ok"


class UpstreamProvenanceModel(BaseModel):
    repo: str
    commit: str
    license: str
    owner_type: str
    file_count: int
    total_bytes: int
    meta_sha256: str
    verified: bool
    root_mode: str


class PiDefaultsModel(BaseModel):
    total_ram_mb: int
    os_reserve_mb: int
    max_ai_ram_mb: int
    thermal_warn_c: float
    thermal_critical_c: float
    max_queue_depth: int
    max_listeners_per_event: int
    listener_timeout_ms: float
    breaker_failure_threshold: int
    breaker_reset_ms: float
    sqlite_busy_timeout_ms: int
    max_request_bytes: int
    max_json_depth: int
    replay_ttl_seconds: int


class MetaResponse(BaseModel):
    service: str
    version: str
    hardware_target: str
    upstream: UpstreamProvenanceModel
    defaults: PiDefaultsModel


class EventSpecModel(BaseModel):
    event_id: str = Field(min_length=1, max_length=64)
    topic: str = Field(min_length=1, max_length=96)
    lane: EventLane
    payload_raw: str = Field(min_length=1, max_length=65536)
    ram_cost_mb: float = Field(default=12.0, ge=0.0, le=2048.0)
    idempotency_key: str | None = Field(default=None, max_length=128)


class ListenerSpecModel(BaseModel):
    listener_id: str = Field(min_length=1, max_length=64)
    topic: str = Field(min_length=1, max_length=96)
    mode: Literal["healthy", "raise", "slow"] = "healthy"
    simulated_duration_ms: float = Field(default=2.0, ge=0.0, le=5000.0)


class PolicyModel(BaseModel):
    total_ram_mb: int = Field(default=4096, ge=512, le=4096)
    os_reserve_mb: int = Field(default=1536, ge=256, le=8192)
    max_ai_ram_mb: int = Field(default=2560, ge=256, le=2560)
    thermal_warn_c: float = Field(default=75.0, ge=45.0, le=75.0)
    thermal_critical_c: float = Field(default=80.0, ge=50.0, le=80.0)
    max_queue_depth: int = Field(default=512, ge=1, le=8192)
    max_listeners_per_event: int = Field(default=32, ge=1, le=256)
    listener_timeout_ms: float = Field(default=50.0, gt=0.0, le=5000.0)
    breaker_failure_threshold: int = Field(default=3, ge=1, le=20)
    breaker_reset_ms: float = Field(default=5000.0, ge=100.0, le=60000.0)
    shed_telemetry_on_warn: bool = True
    throttle_inference_on_critical: bool = True
    require_strict_json: bool = True
    redact_payloads: bool = True
    enable_wal_journal: bool = True


class FaultProfileModel(BaseModel):
    ambient_temp_c: float = Field(default=52.0, ge=0.0, le=125.0)
    baseline_ai_ram_mb: float = Field(default=820.0, ge=0.0, le=32768.0)
    power_loss_after_n: int = Field(default=0, ge=0, le=512)
    inject_duplicate_delivery: bool = False


class PresetItemModel(BaseModel):
    preset_id: str
    title: str
    category: str
    description: str
    events: list[EventSpecModel]
    listeners: list[ListenerSpecModel]
    policy: PolicyModel
    faults: FaultProfileModel


class PresetListResponse(BaseModel):
    presets: list[PresetItemModel]


class PresetInspectRequest(BaseModel):
    preset_id: str = Field(min_length=1, max_length=64)


class CustomInspectRequest(BaseModel):
    title: str = Field(default="Custom Edge Bus Scenario", min_length=1, max_length=128)
    description: str = Field(default="User-defined Raspberry Pi 4B event burst", max_length=512)
    events: list[EventSpecModel] = Field(min_length=1, max_length=64)
    listeners: list[ListenerSpecModel] = Field(default_factory=list, max_length=32)
    policy: PolicyModel = Field(default_factory=PolicyModel)
    faults: FaultProfileModel = Field(default_factory=FaultProfileModel)


class EventTraceEntryModel(BaseModel):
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


class SideRunSummaryModel(BaseModel):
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
    trace: list[EventTraceEntryModel]


class ComparisonSummaryModel(BaseModel):
    critical_delivery_gain_pct: float
    ram_peak_reduction_mb: float
    secrets_redacted_count: int
    secrets_leaked_upstream: int
    wal_recovered_count: int
    lost_on_power_loss_upstream: int
    malicious_blocked_count: int
    quarantined_listeners: int
    crashes_prevented: int
    guard_verdict: str
    upstream_verdict: str


class InspectResponse(BaseModel):
    preset_id: str | None = None
    title: str
    description: str
    upstream: SideRunSummaryModel
    guard: SideRunSummaryModel
    comparison: ComparisonSummaryModel


class BurstSimulationInput(BaseModel):
    event_count: int = Field(default=16, ge=4, le=64)
    start_temp_c: float = Field(default=56.0, ge=20.0, le=95.0)
    end_temp_c: float = Field(default=83.0, ge=25.0, le=105.0)
    baseline_ai_ram_mb: float = Field(default=2120.0, ge=128.0, le=4096.0)
    max_ai_ram_mb: int = Field(default=2560, ge=256, le=2560)
    flaky_listener: bool = True


class WalJournalInput(BaseModel):
    batch_size: int = Field(default=24, ge=4, le=200)
    crash_after_n: int = Field(default=10, ge=1, le=199)
    duplicate_replay_attempts: int = Field(default=4, ge=0, le=50)


class LabSimulateRequest(BaseModel):
    burst: BurstSimulationInput = Field(default_factory=BurstSimulationInput)
    wal_journal: WalJournalInput = Field(default_factory=WalJournalInput)


class BurstTimelineStepModel(BaseModel):
    step: int
    lane: EventLane
    temp_c: float
    upstream_ram_mb: float
    guard_ram_mb: float
    upstream_outcome: str
    guard_outcome: str
    thermal_shed_active: bool


class BurstResultModel(BaseModel):
    steps: int
    critical_total: int
    upstream_critical_delivered: int
    guard_critical_delivered: int
    upstream_oom_steps: int
    guard_oom_steps: int
    timeline: list[BurstTimelineStepModel]


class WalUpstreamResultModel(BaseModel):
    survived_events: int
    lost_events: int
    survival_pct: float


class WalGuardResultModel(BaseModel):
    synchronous_mode: str
    journal_mode: str
    recovered_after_crash: int
    survived_events: int
    lost_events: int
    dedup_rejected: int
    survival_pct: float
    clean_parity_match: bool
    clean_fingerprint: str
    crash_fingerprint: str
    status_counts: dict[str, int]


class WalJournalResultModel(BaseModel):
    batch_size: int
    crash_after_n: int
    upstream_volatile: WalUpstreamResultModel
    guard_wal: WalGuardResultModel


class LabSimulateResponse(BaseModel):
    burst: BurstResultModel
    wal_journal: WalJournalResultModel


class SecurityAuditRequest(BaseModel):
    payload_text: str | None = Field(default=None, max_length=131072)
    log_text: str = Field(min_length=1, max_length=131072)
    idempotency_key: str | None = Field(default=None, max_length=128)
    record_replay: bool = True


class PayloadGateModel(BaseModel):
    accepted: bool
    reason: str
    rejected_rule: str | None = None
    byte_length: int
    max_depth: int
    injection_detected: bool


class ReplayFenceModel(BaseModel):
    sandbox_mode: str
    idempotency_key: str | None = None
    status: str
    recorded: bool
    active_entries: int


class RedactionSpanModel(BaseModel):
    rule_class: str
    start: int
    end: int
    replacement: str


class RedactionResultModel(BaseModel):
    supported_classes: list[str]
    redacted_text: str
    redacted_count: int
    classes_hit: list[str]
    spans: list[RedactionSpanModel]


class SecurityAuditResponse(BaseModel):
    payload_gate: PayloadGateModel
    replay_fence: ReplayFenceModel
    redaction: RedactionResultModel


class BenchmarksResponse(BaseModel):
    schema_version: str
    verification_status: str
    overall_pass: bool
    drifted_files: list[str]
    ci_gates: dict[str, bool]
    provenance: dict[str, Any]
    tier1_protocol_and_admission: dict[str, Any]
    tier2_pi4b_faults: dict[str, Any]
    tier3_wal_and_redaction: dict[str, Any]


class RequestGuardMiddleware:
    """ASGI middleware enforcing X-Request-Id and streaming request body size cap."""

    def __init__(self, app: ASGIApp, max_request_bytes: int, max_json_depth: int, cors_origins: list[str]) -> None:
        self.app = app
        self.max_request_bytes = max_request_bytes
        self.max_json_depth = max_json_depth
        self.cors_origins = set(cors_origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_headers = [(k.lower(), v) for k, v in scope.get("headers", [])]
        headers = dict(raw_headers)
        raw_req_id = headers.get(b"x-request-id", b"").decode("ascii", errors="ignore").strip()
        request_id = raw_req_id if re.fullmatch(r"[A-Za-z0-9._-]{1,64}", raw_req_id) else uuid.uuid4().hex[:16]
        scope.setdefault("state", {})["request_id"] = request_id
        origin = headers.get(b"origin", b"").decode("latin-1")
        preflight = scope.get("method") == "OPTIONS" and b"access-control-request-method" in headers and bool(origin)
        started = False
        replacing_preflight = False

        async def _send_json_error(status_code: int, code: str, message: str) -> None:
            payload = json.dumps(
                {"error": {"code": code, "message": message, "request_id": request_id}}
            ).encode("utf-8")
            response_headers = [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(payload)).encode("ascii")),
                (b"x-request-id", request_id.encode("ascii")),
            ]
            if origin in self.cors_origins:
                response_headers.extend([
                    (b"access-control-allow-origin", origin.encode("latin-1")),
                    (b"access-control-expose-headers", b"X-Request-Id"),
                    (b"vary", b"Origin"),
                ])
            await send(
                {
                    "type": "http.response.start",
                    "status": status_code,
                    "headers": response_headers,
                }
            )
            await send({"type": "http.response.body", "body": payload})

        content_lengths = [value for name, value in raw_headers if name == b"content-length"]
        if len(content_lengths) > 1 or (content_lengths and b"transfer-encoding" in headers):
            await _send_json_error(400, "INVALID_CONTENT_LENGTH", "Ambiguous request body length")
            return
        raw_cl = content_lengths[0] if content_lengths else None
        content_len: int | None = None
        if raw_cl is not None:
            if not raw_cl or len(raw_cl) > 20 or not raw_cl.isdigit():
                await _send_json_error(400, "INVALID_CONTENT_LENGTH", "Malformed Content-Length header")
                return
            content_len = int(raw_cl)
            if content_len > self.max_request_bytes:
                await _send_json_error(
                    413,
                    "PAYLOAD_TOO_LARGE",
                    f"Request body exceeds {self.max_request_bytes} byte limit",
                )
                return

        # Consume and count the stream before invoking FastAPI: exceptions raised from
        # receive() inside its body parser otherwise become a generic 400 response.
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                await _send_json_error(400, "INVALID_REQUEST_BODY", "Malformed request body stream")
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > self.max_request_bytes:
                await _send_json_error(413, "PAYLOAD_TOO_LARGE", f"Request body exceeds {self.max_request_bytes} byte limit")
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        if content_len is not None and content_len != len(body):
            await _send_json_error(400, "INVALID_CONTENT_LENGTH", "Request body length does not match Content-Length")
            return
        media_type = headers.get(b"content-type", b"").split(b";", 1)[0].strip().lower()
        is_json = media_type in (b"", b"application/json") or (
            media_type.startswith(b"application/") and media_type.endswith(b"+json")
        )
        if body and is_json:
            try:
                parse_json_envelope(bytes(body), max_bytes=self.max_request_bytes, max_depth=self.max_json_depth)
            except PayloadValidationError as exc:
                await _send_json_error(400, exc.code, "Request body failed strict JSON validation")
                return
        delivered = False

        async def _guarded_receive() -> Message:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        async def _tagged_send(message: Message) -> None:
            nonlocal started, replacing_preflight
            if replacing_preflight:
                return
            if message["type"] == "http.response.start":
                started = True
                if preflight and message["status"] >= 400:
                    replacing_preflight = True
                    await _send_json_error(message["status"], "CORS_PREFLIGHT_REJECTED", "CORS preflight rejected")
                    return
                resp_headers = list(message.get("headers", []))
                resp_headers = [(k, v) for k, v in resp_headers if k.lower() != b"x-request-id"]
                resp_headers.append((b"x-request-id", request_id.encode("ascii")))
                message = {**message, "headers": resp_headers}
            await send(message)

        try:
            await self.app(scope, _guarded_receive, _tagged_send)
        except Exception:
            if started:
                raise
            await _send_json_error(500, "INTERNAL_SERVER_ERROR", "Internal service error")


def _req_id(request: Request) -> str:
    return str(getattr(request.state, "request_id", None) or request.headers.get("x-request-id") or "req-unknown")


def create_app(settings: PiEventBusSettings | None = None) -> FastAPI:
    """Create the locked 8-route FastAPI application."""
    cfg = settings or get_settings()
    app = FastAPI(
        title="pyee-pi-event-bus",
        version="0.1.0",
        description="Hardened Raspberry Pi 4B (4 GB RAM) edge AI event bus built atop unmodified jfhbrook/pyee",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "X-Request-Id"],
        expose_headers=["X-Request-Id"],
    )
    app.add_middleware(
        RequestGuardMiddleware,
        max_request_bytes=cfg.max_request_bytes,
        max_json_depth=cfg.max_json_depth,
        cors_origins=cfg.cors_origins,
    )

    @app.exception_handler(PiEventBusError)
    async def _domain_err_handler(request: Request, exc: PiEventBusError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": exc.code, "message": exc.message, "request_id": _req_id(request)}},
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_err_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "REQUEST_VALIDATION_ERROR",
                    "message": "Request payload failed schema validation",
                    "request_id": _req_id(request),
                }
            },
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_err_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            headers=exc.headers,
            content={"error": {"code": "HTTP_ERROR", "message": "Request could not be served", "request_id": _req_id(request)}},
        )

    @app.exception_handler(Exception)
    async def _fallback_err_handler(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_SERVER_ERROR",
                    "message": "Internal service error",
                    "request_id": _req_id(request),
                }
            },
        )

    @app.get("/health", response_model=HealthResponse)
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/meta", response_model=MetaResponse)
    async def meta() -> dict[str, Any]:
        return get_service_meta(cfg)

    @app.get("/api/v1/presets", response_model=PresetListResponse)
    async def presets() -> dict[str, Any]:
        return list_presets()

    @app.post("/api/v1/inspect/preset", response_model=InspectResponse)
    async def inspect_preset(body: PresetInspectRequest) -> dict[str, Any]:
        return inspect_preset_by_id(body.preset_id)

    @app.post("/api/v1/inspect/custom", response_model=InspectResponse)
    async def inspect_custom(body: CustomInspectRequest) -> dict[str, Any]:
        return run_inspection(
            title=body.title,
            description=body.description,
            events=[EdgeEventSpec(**e.model_dump()) for e in body.events],
            listeners=[ListenerSpec(**li.model_dump()) for li in body.listeners],
            policy=PiEventPolicy(**body.policy.model_dump()),
            faults=FaultProfile(**body.faults.model_dump()),
        )

    @app.post("/api/v1/lab/simulate", response_model=LabSimulateResponse)
    async def lab_simulate(body: LabSimulateRequest) -> dict[str, Any]:
        return run_lab_simulation(
            BurstSimulationConfig(**body.burst.model_dump()),
            WalJournalConfig(**body.wal_journal.model_dump()),
        )

    @app.post("/api/v1/security/audit", response_model=SecurityAuditResponse)
    async def security_audit(body: SecurityAuditRequest) -> dict[str, Any]:
        return run_security_audit(
            payload_text=body.payload_text,
            log_text=body.log_text,
            idempotency_key=body.idempotency_key,
            record_replay=body.record_replay,
        )

    @app.get("/api/v1/benchmarks", response_model=BenchmarksResponse)
    async def benchmarks() -> dict[str, Any]:
        return get_benchmarks_report()

    return app


def get_asgi_app() -> FastAPI:
    return create_app()


app = create_app()
_unused: Callable[[Request, PiEventBusError], Awaitable[JSONResponse]] | None = None
