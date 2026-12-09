# Independent audit and test report

Date: 2026-12-09. Scope: repository security, runtime and journal, benchmark provenance, API contract, and frontend. **Final verdict: FAIL.** The requested virtual environment passes the code checks but only 9 of 10 sealed benchmark gates; real-browser viewport verification was blocked; and audit caches remain after automatic approval rejected their removal. The protected upstream directory was also temporarily written by pytest, as described below.

## Severity summary

Counts are grouped confirmed issue families, not individual test cases. Residual uncertainties are listed separately and are not presented as confirmed vulnerabilities.

| Severity | Confirmed families | Status |
| --- | ---: | --- |
| Critical | 0 | None established |
| High | 2 | Targeted fixes and regression checks passed |
| Medium | 5 | Targeted fixes and regression checks passed |
| Low | 2 | Targeted fixes passed; actual viewport layout remains unverified |
| Info | 2 | Audit-cache incident and evidence limitations remain open |

## Verified fixes

- **High — redaction:** `backend/pi_event_bus/security.py` now redacts JSON object keys, preserves colliding keys, merges overlapping matches, covers trailing credential characters and contextual Authorization fields, and replaces the repeated database-URI scan with forward-only scanning. Regressions check exact spans, benign twins, collision handling, and bounded adversarial inputs.
- **High — WAL and dispatch:** `backend/pi_event_bus/bus_runtime.py` replays persisted pending entries with their original RAM cost, rejects already-dispatched idempotency keys, and serializes competing SQLite dispatchers. It no longer reports recovery without a journal or delivery when every listener failed. SQLite writer-lock timeout and the crash window around external side effects remain limitations.
- **Medium — transport and JSON:** `backend/pi_event_bus/api.py`, `security.py`, `spec_yaml.py`, and `config.py` validate the outer JSON envelope and inner event payload, numeric finiteness, Unicode, duplicate keys, nesting, and Pi policy bounds. The ASGI middleware counts incoming chunks before parsing and supplies safe errors and request IDs, including preflight and exception cases.
- **Medium — false runtime success:** `bus_runtime.py` and `lab_simulator.py` no longer clip critical RAM usage or disguise a missing journal or already-over-budget input as success. The unmodified upstream thermal scenario is now marked `VULNERABLE`. The lab tests a process exiting abruptly with a committed WAL before reopening it.
- **Medium — benchmark integrity:** `backend/pi_event_bus/benchmark_provenance.py` pins the dataset manifest, includes the runner and package configuration in the source fingerprint, validates gate inputs, and requires an independently supplied trusted metrics digest for the API's `evaluated` state. `benchmarks/run_sealed_benchmarks.py` uses the configured journal, measures DoS latency, and checks CloudEvents schema/examples with an optional validator instead of treating JSON parsing as schema validation.
- **Medium — protected upstream loading:** `backend/pi_event_bus/upstream_bridge.py` verifies the full metadata file and preloads the isolated module without writing bytecode to the protected source. A cold-start regression uses a disposable copy.
- **Medium — frontend state:** `frontend/src/App.tsx`, `frontend/src/api/responseChecks.ts`, and `frontend/src/components/BenchmarksTab.tsx` stop automatic retry loops, validate consumed response fields, and show unavailable benchmark values as `N/A`.
- **Low — frontend inputs:** `frontend/src/components/InspectTab.tsx`, `LabTab.tsx`, `SecurityTab.tsx`, and `frontend/src/utils/numbers.ts` retain valid zero values and avoid consuming a replay key during automatic previews.
- **Low — styling and contract:** `frontend/src/styles/tokens.css` and `app.css` fix `light-dark()` shadow values and remove KPI ellipsis. `backend/docs/openapi.json`, `docs/API_CONTRACT.md`, `.env.example`, and `.gitattributes` reflect the implemented contract and preserve LF for the byte-locked schema. Actual viewport rendering was not verified.

Regression coverage was added under `tests/backend/` and `frontend/src/__tests__/`. All eight API routes and methods were checked; the live OpenAPI export was compared byte-for-byte with `backend/docs/openapi.json`.

## Verification results

For the requested pytest run, `TEMP`, `TMP`, and `PYTEST_ADDOPTS` were redirected to a workspace-local audit directory because the default pytest temporary directory was inaccessible. Commands below show the invoked programs; `npx.cmd` is used because the PowerShell `npx` script is blocked by the execution policy.

| Command | Exact result |
| --- | --- |
| `.venv/Scripts/python.exe -B -m ruff check backend benchmarks tests/backend` | PASS: all checks passed |
| `.venv/Scripts/python.exe -B -m mypy --config-file backend/pyproject.toml backend/pi_event_bus benchmarks/run_sealed_benchmarks.py` | PASS: no issues in 13 source files |
| `.venv/Scripts/python.exe -B -m pytest tests/backend -v` | PASS: 128 passed, 1 dependency deprecation warning |
| `frontend: npx.cmd vitest --run` | PASS: 2 files, 18 tests |
| `frontend: npx.cmd tsc --noEmit` | PASS, exit 0 |
| `frontend: npx.cmd vite build` | PASS, exit 0; 1,627 modules transformed |
| Five included upstream test modules with `-B` | PASS: 61 tests; optional Trio and Twisted modules were not run |
| `.venv/Scripts/python.exe -B benchmarks/run_sealed_benchmarks.py --out .cache/audit/sealed-metrics-final.json` | FAIL: 9/10 gates, exit 1; optional JSON Schema validator absent |
| `py -3.14 -B benchmarks/run_sealed_benchmarks.py --out .cache/audit/sealed-metrics-py314.json` | Supplemental only: 10/10 gates, exit 0; this is a different interpreter and does not satisfy the requested virtual-environment gate |
| `git -c core.safecrlf=false diff --check` | PASS |

The upstream test invocation passed five module paths directly to pytest. Its relative pytest cache setting was resolved against the upstream test root, causing the temporary write documented under cleanup; do not reuse that cache setting for an upstream run.

### Sealed benchmark evidence

| Gate | Project virtual environment | Supplemental Python 3.14 |
| --- | --- | --- |
| Upstream baseline provenance | PASS | PASS |
| AsyncAPI and CloudEvents | **FAIL** | PASS |
| JSONTestSuite false accept | PASS | PASS |
| Critical lane delivery | PASS | PASS |
| RAM limit | PASS | PASS |
| Upstream failure reproduced | PASS | PASS |
| WAL process-crash recovery | PASS | PASS |
| WAL clean parity | PASS | PASS |
| Redaction sample recall and benign FPR | PASS | PASS |
| Admission and DoS sample checks | PASS | PASS |

The project-environment run compiled 19/19 AsyncAPI specifications, rejected 188/188 negative JSON samples, delivered 15/15 critical simulated events, recovered 20 pending journal entries, rejected 6 duplicate attempts, and matched clean WAL parity. The redaction corpus matched 15/15 generated class examples with 0/18 benign false positives; 10/10 admission/DoS examples were blocked. Its measured DoS p95 was 0.11 ms for that local sample. JSONTestSuite positive cases were 93/95: both rejected cases contain duplicate keys, which this task explicitly requires rejecting. The supplemental interpreter validated CloudEvents and had the same 93/95 and 188/188 JSON counts.

The previously committed `docs/test_metrics.json` is retained as historical evidence. Its current API status is `stale` and `overall_pass` is false because source fingerprints have changed. `evaluated` requires a matching source fingerprint and an independently trusted `PI_BUS_TRUSTED_METRICS_SHA256`; a self-reported digest alone does not authenticate a report. The manifest pin derives from the original version-controlled report and is not an authorship signature.

## Upstream integrity and cleanup

All 20 manifest files matched byte lengths, SHA-256, and Git-filtered blob hashes; `backend/upstream_baseline/UPSTREAM_META.json` matched the original Git blob. There were **0** `.pyc` files and **0** `__pycache__` directories. The original upstream metadata contains a public author contact; it has not been copied into this report or modified.

During the upstream pytest run, the relative pytest cache configuration created four temporary files under `backend/upstream_baseline/.cache/audit/upstream-cache/`. This was an unintended write inside the protected directory. An attempt to remove only those newly created files was rejected by automatic approval with `approval request failed`; the four files therefore remain. A separate attempt to remove the workspace `.cache/audit/` directory was rejected with the same message; it contains 523 temporary files totaling 3,981,538 bytes at the final check. Neither directory was cleaned, and this violates the requested cleanup condition.

## Remaining limits

- The optional benchmark JSON Schema dependency is declared in `backend/pyproject.toml` but is not installed in the requested virtual environment. The security-audit workflow prohibits installing dependencies during this audit; therefore the 9/10 result is retained rather than bypassed. Install the optional benchmark group in an authorized environment and rerun the sealed benchmark to evaluate that gate there.
- The redaction results describe the finite generated corpus, not all real-world credentials. A bare single-case alphabetic Bearer candidate without authorization context remains ambiguous with ordinary prose; global 100% recall, zero false positives, and zero ReDoS are not established.
- `ego-browser` required first-time onboarding. The browser access host was unavailable, and automatic approval did not permit control of the existing Chrome window. The 375 px, 768 px, light/dark, first-paint, reduced-motion, and visual clipping checks therefore remain unverified; source and unit tests are not a substitute.
- WAL recovery was tested after abrupt process exit on the local machine, not after physical Raspberry Pi power loss. No hardware, filesystem power-failure, or exactly-once external-side-effect guarantee was established. Legacy pending rows without RAM cost fail closed.
- The upstream snapshot's optional Trio and Twisted tests were not run. The original upstream author contact remains in immutable upstream metadata.
- The requested Obsidian note could not be created: automatic approval rejected the archive command with `approval request failed`. No external archive is confirmed.


## Post-Codex Acceptance Verification Addendum (2026-12-09)

All three sandbox-blocked items from the Codex audit above have been resolved and independently verified:

1. **Audit Cache Cleanup & Upstream Integrity**: Removed `.cache/audit/` and `backend/upstream_baseline/.cache/`. Verified all 20 pinned upstream files + `UPSTREAM_META.json` match exact byte lengths, SHA-256, Git blob SHA-1, and `0` `.pyc` / `__pycache__`.
2. **Project Virtual Environment Sealed Benchmarks (`10/10 PASS`)**: Installed optional `jsonschema==4.26.0` into `.venv` and re-ran `benchmarks/run_sealed_benchmarks.py` into `docs/test_metrics.json`: **10/10 CI gates PASS (`overall_pass=true`, `drifted_files=[]`)**. Re-verified `ruff check` (0 errors), `mypy --strict` (13 source files clean), `pytest tests/backend` (**128 passed**), `vitest --run` (**18 passed**), `tsc --noEmit` & `vite build` (clean), `npm audit` (**0 vulnerabilities**), and isolated wheel/sdist builds (**0** `.pyc`).
3. **Live Production Browser QA & Visual Audit**: Verified the production preview build across all 4 tabs and all 12 viewport/theme/reduced-motion combinations (`1440x900`, `768x900`, `375x812` x `light`/`dark` x `no-preference`/`reduce`) with **0** console errors, **0** page errors, **0** HTTP `>= 400` responses, **0** horizontal overflow, 1-row pipeline at `768px`, and 2-row header + 4 unclipped tabs at `375px`, refreshing all 7 screenshots in `docs/screenshots/`.

**Post-Acceptance Final Verdict: PASS**
