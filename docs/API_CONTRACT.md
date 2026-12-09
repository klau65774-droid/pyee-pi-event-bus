# REST API Contract (`pyee-pi-event-bus`)

All routes are served by FastAPI (`pi_event_bus.api:create_app`) and locked byte-for-byte in `backend/docs/openapi.json`.

## 1. Global Transport Guarantees

- **Backend Base URL**: `http://127.0.0.1:8000`
- **Frontend Dev URL**: `http://127.0.0.1:5173` (proxy `/api` and `/health` -> `http://127.0.0.1:8000`)
- **Health Probe**: `GET /health` -> `200 OK` `{"status": "ok"}`
- **Request ID**: Every response (including CORS preflight, 4xx, and 5xx) carries `X-Request-Id`.
- **Body Size Cap**: Strict ASGI streaming byte cap (`PI_BUS_MAX_REQUEST_BYTES`, default `262144` bytes). Oversized or malformed `Content-Length` / chunked payloads return `413 Payload Too Large` or `400 Bad Request` cleanly without leaking stack traces.
- **Error Envelope**: `{"error": {"code": "<CODE>", "message": "<SAFE_MESSAGE>", "request_id": "<ID>"}}`.

## 2. Locked Routes (8)

| Method | Route | Request Body | Response Schema |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | — | `HealthResponse` (`{"status": "ok"}`) |
| `GET` | `/api/v1/meta` | — | `MetaResponse` (service metadata, 20-file `jfhbrook/pyee@3ce201ac` provenance, live `PI_BUS_*` Pi 4B defaults) |
| `GET` | `/api/v1/presets` | — | `PresetListResponse` (`8` deterministic Raspberry Pi 4B event-bus presets) |
| `POST` | `/api/v1/inspect/preset` | `{"preset_id": "<id>"}` | `InspectResponse` (unmodified `jfhbrook/pyee` vs hardened bus side-by-side metrics, lane delivery, breaker quarantines, WAL journal, trace) |
| `POST` | `/api/v1/inspect/custom` | `CustomInspectRequest` (`events`, `policy`, `faults`, `title?`, `description?`) | `InspectResponse` |
| `POST` | `/api/v1/lab/simulate` | `LabSimulateRequest` (`burst`, `wal_journal`) | `LabSimulateResponse` (Axis 1 burst/thermal/RAM lane shedding + Axis 2 interleaved SQLite WAL `synchronous=FULL` event crash recovery & clean parity) |
| `POST` | `/api/v1/security/audit` | `SecurityAuditRequest` (`payload_text?`, `log_text`, `idempotency_key?`, `record_replay?`) | `SecurityAuditResponse` (anti-pickle / RFC-8259 gate, isolated `audit_sandbox` replay fence, 15-class OOD full-span redaction) |
| `GET` | `/api/v1/benchmarks` | — | `BenchmarksResponse` (fail-closed provenance-verified 3-tier external blind metrics + verbatim 10 `ci_gates`) |

## 3. Non-Sensitive Environment Variables (`.env.example`)

`PI_BUS_TOTAL_RAM_MB`, `PI_BUS_OS_RESERVE_MB`, `PI_BUS_MAX_AI_RAM_MB`, `PI_BUS_THERMAL_WARN_C`, `PI_BUS_THERMAL_CRITICAL_C`, `PI_BUS_MAX_QUEUE_DEPTH`, `PI_BUS_MAX_LISTENERS_PER_EVENT`, `PI_BUS_LISTENER_TIMEOUT_MS`, `PI_BUS_BREAKER_FAILURE_THRESHOLD`, `PI_BUS_BREAKER_RESET_MS`, `PI_BUS_SQLITE_BUSY_TIMEOUT_MS`, `PI_BUS_MAX_REQUEST_BYTES`, `PI_BUS_MAX_JSON_DEPTH`, `PI_BUS_REPLAY_TTL_SECONDS`, `PI_BUS_CORS_ORIGINS`, `PI_BUS_SEALED_DIR`, `PI_BUS_TRUSTED_METRICS_SHA256`.

Benchmark status is `evaluated` only when the source and dataset fingerprints match and the canonical metrics digest also matches `PI_BUS_TRUSTED_METRICS_SHA256`, supplied through an independently trusted channel. A digest copied from the same untrusted report does not authenticate it. Without an independent digest the status is `unverified`; changed sources are `stale`, and inconsistent or mismatched data is `tampered`. The digest and manifest pin establish identity and integrity relative to their trust sources, not authorship or proof of physical hardware execution.
