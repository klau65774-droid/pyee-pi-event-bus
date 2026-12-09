# Sealed External Benchmark Datasets (`pyee-pi-event-bus`)

All benchmark datasets are stored **strictly outside the Git repository** under an external sealed directory configured via `PI_BUS_SEALED_DIR` (verified at runtime by `benchmarks/run_sealed_benchmarks.py` against a pinned 347-file SHA-256 manifest, `968,098` total bytes).

## Dataset Inventory & Permissive Licenses

| Dataset Folder | Upstream Source | License | Files | Evaluation Role |
| :--- | :--- | :--- | ---: | :--- |
| `asyncapi_spec/` | [`asyncapi/spec`](https://github.com/asyncapi/spec) (`/examples/*.yml`) | Apache-2.0 | 20 | **Tier 1**: Real AsyncAPI v2/v3 event-driven channel & message specs compiled into bounded Raspberry Pi 4B priority-lane bus policies vs `pyee` capability probe. |
| `cloudevents_conformance/` | [`cloudevents/spec`](https://github.com/cloudevents/spec) & [`cloudevents/conformance`](https://github.com/cloudevents/conformance) | Apache-2.0 | 6 | **Tier 1**: CloudEvents v1.0 JSON schema & protocol conformance envelopes validated through strict event admission. |
| `json_test_suite/` | [`nst/JSONTestSuite`](https://github.com/nst/JSONTestSuite) (`/test_parsing/*.json`) | MIT | 319 | **Tier 1 / Tier 2**: All 318 official RFC-8259 parser acceptance/rejection torture vectors (`y_*`, `n_*`, `i_*`) benchmarking strict event admission against naive pass-through. |
| `edge_sensor_telemetry/` | [`plotly/datasets`](https://github.com/plotly/datasets) (`2016-weather-data-seattle.csv`) | MIT | 2 | **Tier 2 / Tier 3**: 24,381 real sensor time-series rows driving deterministic Raspberry Pi 4B thermal/RAM lane-shedding and SQLite WAL crash-recovery bursts. |

## Reproducing the External Sealed Directory

1. Create an external directory outside the repository (e.g. `../_sealed_benchmarks/pyee-pi-event-bus`) and export `PI_BUS_SEALED_DIR` pointing to it.
2. Sparse-checkout the four permissive upstream sources listed above into `asyncapi_spec/`, `cloudevents_conformance/`, `json_test_suite/`, and `edge_sensor_telemetry/`.
3. Run `python benchmarks/run_sealed_benchmarks.py --sealed-dir "$PI_BUS_SEALED_DIR"`. The harness verifies every file byte length and SHA-256 hash before executing Tier 1, Tier 2, and Tier 3 evaluations.
