# Topic Proposal — `pyee-pi-event-bus`

## 1. Selected Indie Upstream Library (Orthogonal Gap Analysis)

- **Repository**: [`jfhbrook/pyee`](https://github.com/jfhbrook/pyee) (`owner.type == "User"`, MIT License)
- **Pinned Commit**: `3ce201ace9dd09955e77b7c8d3267428a25395fe` (20 files, 89,036 canonical LF bytes)
- **Why Orthogonal**: Existing Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64) portfolio pillars cover task queue DAGs (`huey-pi-ai-workflow`), safety FSMs (`statemachine-pi-safety-fsm`), retry/circuit-breakers (`tenacity-pi-edge-resilience`), and bounded caches (`cachetools-pi-edge-cache`). `pyee-pi-event-bus` fills the missing **Reactive Edge Event Bus, Priority Lane Backpressure & Crash-Durable Telemetry Dispatch** layer.

## 2. Three Evaluated Indie Candidates (All `User`-Owned, MIT/Apache-2.0, < 3 MB, Active >= 2025-01-01)

| Candidate | Owner Type | License | Size | Pushed | Decision & Rationale |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`jfhbrook/pyee`** | `User` | MIT | 889 KB | 2026-11-24 | **Selected** — Pure-Python reactive EventEmitter (`sync` + `asyncio` + `executor`); exposes clear unbounded fan-out, thermal starvation, volatile RAM loss, and unredacted payload defects on Pi 4B 4 GB. |
| `florimondmanca/aiometer` | `User` | MIT | 76 KB | 2025-04-04 | Rejected — Asyncio rate/concurrency throttling overlaps with `llm-quota-throttle-gateway`. |
| `keleshev/schema` | `User` | MIT | 399 KB | 2026-06-20 | Rejected — Structural dict validation overlaps with `json-repair-lab`. |

## 3. Reproducible Upstream Failure Modes on Raspberry Pi 4B (4 GB RAM)

1. **Unbounded Fan-Out & RAM Exhaustion**: `EventEmitter` / `AsyncIOEventEmitter` accepts arbitrary burst events with zero queue cap or 2,560 MB AI RAM ceiling.
2. **Thermal Starvation (75°C / 80°C)**: No priority lanes (`critical` safety vs `inference` vs `telemetry`), allowing low-priority telemetry floods to delay emergency actuators during Cortex-A72 thermal throttling.
3. **Brownout Event Loss**: Volatile in-memory listener queues lose 100% of pending events on power loss without SQLite WAL (`synchronous=FULL`) durability and idempotency keys.
4. **Flaky Listener Cascade**: Synchronous or unhandled listener faults block or abort subsequent subscribers without timeout budgets or circuit quarantine.
5. **Unfiltered Payload & Credential Leakage**: No anti-pickle / strict RFC-8259 JSON admission firewall or 15-class OOD credential/PII redaction before dispatch and logging.

## 4. Sealed External Public Datasets (Outside Repo)

1. `asyncapi/spec` (Apache-2.0): AsyncAPI v2/v3 event-driven channel & message specifications.
2. `cloudevents/spec` + `cloudevents/conformance` (Apache-2.0): CloudEvents JSON schema & protocol conformance fixtures.
3. `nst/JSONTestSuite` (MIT): 318 official RFC-8259 parser acceptance/rejection torture vectors.
4. `plotly/datasets` (MIT): Real meteorological sensor CSV (`2016-weather-data-seattle.csv`, 24,381 rows) for deterministic telemetry stream replay.
