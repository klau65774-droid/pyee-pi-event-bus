# pyee-pi-event-bus

[中文说明 (README.zh.md)](./README.zh.md) · [Usage Guide](./docs/USAGE_GUIDE.md) · [API Contract](./docs/API_CONTRACT.md) · [Topic Proposal](./docs/01_TOPIC_PROPOSAL.md) · [Datasets](./datasets/README.md)

**Memory-bounded, thermally adaptive, crash-durable, and admission-firewalled Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64) edge AI event bus built atop unmodified [`jfhbrook/pyee`](https://github.com/jfhbrook/pyee).**

> 100% CPU-local execution (zero GPU, zero Docker, zero Redis, zero paid LLM APIs) with **10/10** fail-closed sealed CI gates passing and **7/7** live visual audit screenshots verified.

---

## Architecture Overview

```mermaid
flowchart LR
  In["Sensor / AI Event Burst"] --> Gate["1. Admission Firewall<br/>(Anti-Pickle & RFC-8259)"]
  Gate --> Redact["2. 15-Class OOD Redactor<br/>(100% Recall / 0% FPR)"]
  Redact --> Lanes["3. Priority Lane Scheduler<br/>(critical > inference > telemetry)"]
  Lanes --> Guard["4. 4 GB RAM & 75C/80C Guard<br/>(2,560 MB AI Cap & Shedding)"]
  Guard --> WAL["5. SQLite WAL Journal<br/>(synchronous=FULL + Dedup)"]
  WAL --> Iso["6. Listener Timeout & Circuit Quarantine"]
  Base["Pinned Upstream jfhbrook/pyee<br/>(20 files, 89,036 B, 0 .pyc)"] -. "Side-by-Side Comparison" .-> Iso
```

## Console Preview (Apple macOS Sequoia / iOS 18 HIG)

| Desktop Light (Inspect) | Desktop Dark (Thermal Shedding) |
| :---: | :---: |
| ![Inspect Desktop Light](./docs/screenshots/01-inspect-desktop-light.png) | ![Inspect Desktop Dark](./docs/screenshots/02-inspect-desktop-dark.png) |

| 2-Axis Thermal & WAL Lab | Admission & 15-Class Redaction |
| :---: | :---: |
| ![Lab Desktop Light](./docs/screenshots/03-lab-desktop-light.png) | ![Security Desktop Light](./docs/screenshots/04-security-desktop-light.png) |

| Sealed 3-Tier Benchmarks | Tablet 768px & Mobile 375px |
| :---: | :---: |
| ![Benchmarks Desktop Light](./docs/screenshots/05-benchmarks-desktop-light.png) | ![Tablet 768px](./docs/screenshots/06-tablet-768-light.png) |

![Mobile 375px Dark](./docs/screenshots/07-mobile-375-dark.png)

---

## Why Hardening Is Required Over Unmodified `jfhbrook/pyee`

| Raspberry Pi 4B Failure Mode | Unmodified `jfhbrook/pyee` | Hardened `pyee-pi-event-bus` |
| :--- | :--- | :--- |
| **4 GB RAM Burst Storm** | Unbounded dispatch; reaches **2,624.0 MB** (OOM breach over 2,560 MB AI cap) | Priority shedding keeps peak AI RAM at **2,477.8 MB** (**0** OOM breaches) |
| **75°C / 80°C Thermal Throttle** | No priority lanes; telemetry can starve safety stops | Sheds `telemetry` at 75°C and defers `inference` at 80°C; **100%** `critical` delivery |
| **Brownout / Power Loss** | Volatile RAM queue loses **62.5%** of a 32-event batch (`37.5%` survival) | SQLite WAL `synchronous=FULL` recovers **100.0%** (`20/20` uncommitted) with `6` dedup blocks |
| **Flaky / Slow Subscribers** | Unhandled exceptions crash `emit()` (**5** crashes, **0%** critical delivery) | Per-listener timeout + 3-fault circuit quarantine (**0** crashes, **100%** sibling delivery) |
| **Poison Payloads & Secrets** | Passes pickle opcodes, `NaN`, duplicate keys, and raw secrets to listeners | Anti-pickle + strict RFC-8259 gate + **15-class OOD redaction** (`100%` recall, `0%` FPR) |

---

## Verified 3-Tier Sealed External Blind Benchmarks

All evaluations run deterministically on local CPU against **347** sealed external permissive-licensed files (**968,098 bytes**) stored strictly outside this repository (`docs/test_metrics.json`, fail-closed provenance SHA-256 verified):

| Tier & Benchmark Suite | Unmodified `jfhbrook/pyee` | Hardened `pyee-pi-event-bus` | CI Gate |
| :--- | :--- | :--- | :--- |
| **Tier 1: AsyncAPI v2/v3 Specs (`asyncapi/spec`)** | `0/19` supported | **`19/19`** compiled (`!!python/` rejected) | `PASS` |
| **Tier 1: `nst/JSONTestSuite` (`318` vectors)** | Naive pass-through | **`188/188`** invalid `n_*` rejected (`0` false accepts) | `PASS` |
| **Tier 1: Telemetry CSV Burst (`240` rows)** | `0.022 ms` P95 (`21.68 ms` total) | **`0.074 ms` P95 (`17.764 ms` total)** | `PASS` |
| **Tier 2: Pi 4B 8-Preset Fault Matrix** | `60.0%` critical (`9/15`), `1` OOM, `5` crashes | **`100.0%` critical (`15/15`), `0` OOM, `0` crashes** | `PASS` |
| **Tier 3: SQLite WAL `synchronous=FULL` Recovery** | `37.5%` survival | **`100.0%` recovery (`20/20`), `100%` parity** | `PASS` |
| **Tier 3: 15-Class OOD Redaction + `18` Decoys** | `0%` redacted (leaks raw tokens) | **`100.0%` recall (`15/15`), `0.0%` benign FPR (`0/18`)** | `PASS` |
| **Tier 3: Adversarial DoS & Admission Budgets** | Unbounded | **`10/10` blocked** (`0.06 ms` P95) | `PASS` |

---

## Locked REST API (8 Endpoints)

| Method | Route | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Health probe (`{"status": "ok"}`) |
| `GET` | `/api/v1/meta` | Service metadata, pinned 20-file `jfhbrook/pyee` provenance, and `PI_BUS_*` defaults |
| `GET` | `/api/v1/presets` | List 8 deterministic Raspberry Pi 4B fault & conformance presets |
| `POST` | `/api/v1/inspect/preset` | Run side-by-side unmodified `pyee` vs hardened Pi bus inspection |
| `POST` | `/api/v1/inspect/custom` | Run custom event burst, priority lane, and fault profile inspection |
| `POST` | `/api/v1/lab/simulate` | 2-axis thermal/RAM ramp simulator + SQLite WAL crash-recovery lab |
| `POST` | `/api/v1/security/audit` | Anti-pickle / RFC-8259 gate, `audit_sandbox` replay fence, and 15-class redaction |
| `GET` | `/api/v1/benchmarks` | Fail-closed provenance-verified 3-tier benchmark metrics and 10 CI gates |

---

## 3-Step Quickstart (100% CPU-Local)

1. **Create Python 3.12 environment & verify backend**:
   ```powershell
   uv venv .venv --python 3.12
   uv pip install --python .venv\Scripts\python.exe fastapi "uvicorn[standard]" pydantic pydantic-settings PyYAML typing-extensions types-PyYAML pytest pytest-asyncio httpx ruff mypy hatchling build
   $env:PYTHONPATH = "backend"
   .venv\Scripts\python.exe -B -m uvicorn pi_event_bus.api:app --host 127.0.0.1 --port 8000
   ```
2. **Build & launch the React 19 Apple HIG console**:
   ```powershell
   cd frontend
   npm install
   npm run build
   npm run preview
   ```
   Open `http://127.0.0.1:4173/` (or `npm run dev` on `http://127.0.0.1:5173/`).
3. **Run full verification gates**:
   ```powershell
   .venv\Scripts\python.exe -m ruff check backend benchmarks tests\backend
   .venv\Scripts\python.exe -m mypy --config-file backend\pyproject.toml backend\pi_event_bus benchmarks\run_sealed_benchmarks.py
   .venv\Scripts\python.exe -B -m pytest tests\backend -v
   ```

---

## Upstream Attribution & License

- **Pinned Upstream Baseline**: `backend/upstream_baseline/` contains 20 unmodified canonical-LF files (`89,036` bytes) from [`jfhbrook/pyee`](https://github.com/jfhbrook/pyee) at commit `3ce201ace9dd09955e77b7c8d3267428a25395fe`.
- **License**: MIT License — preserving original upstream copyright `Copyright (c) 2021 Josh Holbrook` in [`LICENSE`](./LICENSE).
