import type { BenchmarksResponse } from "../types/api";

interface BenchmarksTabProps {
  data: BenchmarksResponse | null;
  loading: boolean;
  error: string | null;
}

export function BenchmarksTab({ data, loading, error }: BenchmarksTabProps) {
  if (loading && !data) {
    return <section className="card">Loading sealed benchmark provenance...</section>;
  }
  if (error) {
    return <section className="card inline-error">{error}</section>;
  }
  if (!data) {
    return <section className="card">No benchmark report loaded.</section>;
  }

  const t1 = data.tier1_protocol_and_admission as Record<string, unknown>;
  const t2 = data.tier2_pi4b_faults as Record<string, unknown>;
  const t3 = data.tier3_wal_and_redaction as Record<string, unknown>;
  const prov = data.provenance;
  const gateEntries = Object.entries(data.ci_gates);
  const passedCount = gateEntries.filter(([, ok]) => ok).length;

  return (
    <>
      <section className="kpi-grid" aria-label="Sealed benchmark summary">
        <div className="kpi-card">
          <div className="kpi-label">Provenance status</div>
          <div className="kpi-value">{data.verification_status.toUpperCase()}</div>
          <div className="kpi-sub">
            {String(prov.sealed_dataset_count ?? 0)} sealed files
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">CI gates</div>
          <div className="kpi-value tabular">
            {passedCount}/{gateEntries.length}
          </div>
          <div className="kpi-sub">{data.overall_pass ? "All gates green" : "Verification blocked"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">JSONTestSuite false accept</div>
          <div className="kpi-value tabular">{String(t1.jsontestsuite_false_accepts ?? "0")}</div>
          <div className="kpi-sub">{String(t1.jsontestsuite_n_rejected ?? 0)}/{String(t1.jsontestsuite_n_total ?? 0)} invalid blocked</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">15-class redaction</div>
          <div className="kpi-value tabular">{String(t3.redaction_recall_pct ?? 0)}%</div>
          <div className="kpi-sub">Benign FPR: {String(t3.redaction_benign_fpr_pct ?? 0)}%</div>
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <h2 className="card-title">10 Fail-Closed CI Gates</h2>
          <span className={data.overall_pass ? "status-pill status-ok" : "status-pill status-danger"}>
            {data.overall_pass ? "10/10 PASS" : "FAIL-CLOSED"}
          </span>
        </div>
        <div className="table-region" role="region" tabIndex={0} aria-label="CI gate status table">
          <table className="compact-table">
            <thead>
              <tr>
                <th style={{ width: "74%" }}>Gate</th>
                <th style={{ width: "26%" }}>Status</th>
              </tr>
            </thead>
            <tbody>
              {gateEntries.map(([gate, passed], idx) => (
                <tr key={`gate-${idx}-${gate}`}>
                  <td className="mono">{gate}</td>
                  <td>
                    <span className={passed ? "status-pill status-ok" : "status-pill status-danger"}>
                      {passed ? "PASS" : "FAIL"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="split-grid">
        <article className="card">
          <div className="card-head">
            <h3 className="card-title">Tier 1 & Tier 2 Metrics</h3>
          </div>
          <div className="metric-list">
            <div className="metric-row">
              <span className="metric-k">AsyncAPI guard pass</span>
              <span className="metric-v tabular">
                {String(t1.asyncapi_guard_passed ?? 0)}/{String(t1.asyncapi_specs_total ?? 0)}
              </span>
            </div>
            <div className="metric-row">
              <span className="metric-k">Telemetry P95 latency</span>
              <span className="metric-v tabular">{String(t1.telemetry_p95_latency_ms ?? 0)} ms</span>
            </div>
            <div className="metric-row">
              <span className="metric-k">Critical lane delivery</span>
              <span className="metric-v tabular">{String(t2.critical_delivery_pct ?? 0)}%</span>
            </div>
            <div className="metric-row">
              <span className="metric-k">Guard OOM breaches</span>
              <span className="metric-v tabular">{String(t2.guard_oom_breaches ?? 0)}</span>
            </div>
          </div>
        </article>

        <article className="card">
          <div className="card-head">
            <h3 className="card-title">Tier 3 WAL & DoS Metrics</h3>
          </div>
          <div className="metric-list">
            <div className="metric-row">
              <span className="metric-k">WAL crash recovery</span>
              <span className="metric-v tabular">{String(t3.wal_recovery_pct ?? 0)}%</span>
            </div>
            <div className="metric-row">
              <span className="metric-k">Volatile pyee survival</span>
              <span className="metric-v tabular">{String(t3.wal_upstream_survival_pct ?? 0)}%</span>
            </div>
            <div className="metric-row">
              <span className="metric-k">DoS checks blocked</span>
              <span className="metric-v tabular">
                {String(t3.dos_checks_blocked ?? 0)}/{String(t3.dos_checks_total ?? 0)}
              </span>
            </div>
            <div className="metric-row">
              <span className="metric-k">WAL parity match</span>
              <span className="metric-v">{t3.wal_clean_parity_match ? "Verified" : "Mismatch"}</span>
            </div>
          </div>
        </article>
      </section>
    </>
  );
}
