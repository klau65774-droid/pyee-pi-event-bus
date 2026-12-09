# Usage Guide — `pyee-pi-event-bus`

See also: [README.md](../README.md) · [README.zh.md](../README.zh.md) · [API_CONTRACT.md](./API_CONTRACT.md) · [01_TOPIC_PROPOSAL.md](./01_TOPIC_PROPOSAL.md) · [datasets/README.md](../datasets/README.md)

## 1. Local Development & Production Preview

1. **Backend API (`:8000`)**:
   ```powershell
   $env:PYTHONPATH = "backend"
   .venv\Scripts\python.exe -B -m uvicorn pi_event_bus.api:app --host 127.0.0.1 --port 8000
   ```
2. **Frontend Console (`:4173` production preview or `:5173` dev)**:
   ```powershell
   cd frontend
   npm run build
   npm run preview
   ```

## 2. Inspecting & Comparing Upstream `jfhbrook/pyee` vs Hardened Pi Bus

- Open the **Inspect** tab to run any of the 8 built-in Raspberry Pi 4B (4 GB RAM) fault presets immediately on click, or expand **Custom burst** to send your own JSON payload, priority lane (`critical` / `inference` / `telemetry`), SoC temperature, and baseline AI RAM footprint to `POST /api/v1/inspect/custom`.
- Unmodified `jfhbrook/pyee` runs inside an isolated module namespace (`backend/pi_event_bus/upstream_bridge.py`) verified against `backend/upstream_baseline/UPSTREAM_META.json` (`20` files, `89,036` bytes, `0` `.pyc`).

## 3. Running the 2-Axis Lab & Security Audit Console

- **Lab** tab (`POST /api/v1/lab/simulate`):
  - **Axis 1** ramps SoC temperature (`56°C -> 83°C`) and AI RAM pressure (`2,120 MB` upward) to verify `0` guard OOM breaches and `100%` critical lane delivery.
  - **Axis 2** executes an interleaved SQLite WAL (`synchronous=FULL`) power-loss recovery benchmark in a disposable temp database and validates SHA-256 clean-parity equivalence.
- **Security** tab (`POST /api/v1/security/audit`):
  - Validates payloads through the anti-pickle and strict RFC-8259 JSON admission firewall (`NaN`, `Infinity`, duplicate keys, excess depth, pickle opcodes, prompt-injection directives).
  - Scans telemetry logs across 15 OOD credential and PII classes (`100%` recall, `0%` benign FPR) and verifies `audit_sandbox` idempotency keys.

## 4. Re-Running Sealed External Blind Benchmarks

Point `PI_BUS_SEALED_DIR` to the external sealed dataset directory described in [`datasets/README.md`](../datasets/README.md) and run:

```powershell
.venv\Scripts\python.exe -B benchmarks\run_sealed_benchmarks.py --sealed-dir "$env:PI_BUS_SEALED_DIR"
```

The harness fails closed unless all 347 external files (`968,098` bytes) match their SHA-256 manifest, and writes `docs/test_metrics.json` with `evaluated_source_hashes` and `metrics_sha256`.
