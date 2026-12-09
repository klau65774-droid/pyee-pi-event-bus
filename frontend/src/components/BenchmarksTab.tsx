import type { BenchmarksResponse } from "../types/api";

interface BenchmarksTabProps {
  data: BenchmarksResponse | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
}

function metric(value: unknown, unit = ""): string {
  return typeof value === "number" && Number.isFinite(value) ? `${value}${unit}` : "N/A";
}

function ratio(first: unknown, second: unknown): string {
  const left = metric(first);
  const right = metric(second);
  return left === "N/A" || right === "N/A" ? "N/A" : `${left}/${right}`;
}

export function BenchmarksTab({ data, loading, error, onRetry }: BenchmarksTabProps) {
  if (loading && !data) {
    return <section className="card">Loading sealed benchmark provenance...</section>;
  }
  if (error) {
    return <section className="card inline-error">{error} <button type="button" className="chip-btn" onClick={onRetry}>Retry</button></section>;
  }
  if (!data) {
    return <section className="card">No benchmark report loaded.</section>;
  }

  const evaluated = data.verification_status === "evaluated";
  const t1 = evaluated ? data.tier1_protocol_and_admission : {};
  const t2 = evaluated ? data.tier2_pi4b_faults : {};
  const t3 = evaluated ? data.tier3_wal_and_redaction : {};
  const prov = data.provenance;
  const gateEntries = Object.entries(data.ci_gates);
  const passedCount = gateEntries.filter(([, ok]) => ok).length;
  const verifiedPass = evaluated && data.overall_pass;

  return (
    <>
      <section className="kpi-grid" aria-label="Sealed benchmark summary">
        <div className="kpi-card">
          <div className="kpi-label">Provenance status</div>
          <div className="kpi-value">{data.verification_status.toUpperCase()}</div>
          <div className="kpi-sub">
            {evaluated ? metric(prov.sealed_dataset_count) : "N/A"} sealed files
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">CI gates</div>
          <div className="kpi-value tabular">
            {evaluated ? `${passedCount}/${gateEntries.length}` : "N/A"}
          </div>
          <div className="kpi-sub">{verifiedPass ? "All gates green" : "Verification blocked"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">JSONTestSuite false accept</div>
          <div className="kpi-value tabular">{metric(t1.jsontestsuite_false_accepts)}</div>
          <div className="kpi-sub">{ratio(t1.jsontestsuite_n_rejected, t1.jsontestsuite_n_total)} invalid blocked</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">15-class redaction</div>
          <div className="kpi-value tabular">{metric(t3.redaction_recall_pct, "%")}</div>
          <div className="kpi-sub">Benign FPR: {metric(t3.redaction_benign_fpr_pct, "%")}</div>
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <h2 className="card-title">10 Fail-Closed CI Gates</h2>
          <span className={verifiedPass ? "status-pill status-ok" : "status-pill status-danger"}>
            {verifiedPass ? "10/10 PASS" : "FAIL-CLOSED"}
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
                      {evaluated ? (passed ? "PASS" : "FAIL") : "N/A"}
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
                {ratio(t1.asyncapi_guard_passed, t1.asyncapi_specs_total)}
              </span>
            </div>
            <div className="metric-row">
              <span className="metric-k">Telemetry P95 latency</span>
              <span className="metric-v tabular">{metric(t1.telemetry_p95_latency_ms, " ms")}</span>
            </div>
            <div className="metric-row">
              <span className="metric-k">Critical lane delivery</span>
              <span className="metric-v tabular">{metric(t2.critical_delivery_pct, "%")}</span>
            </div>
            <div className="metric-row">
              <span className="metric-k">Guard OOM breaches</span>
              <span className="metric-v tabular">{metric(t2.guard_oom_breaches)}</span>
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
              <span className="metric-v tabular">{metric(t3.wal_recovery_pct, "%")}</span>
            </div>
            <div className="metric-row">
              <span className="metric-k">Volatile pyee survival</span>
              <span className="metric-v tabular">{metric(t3.wal_upstream_survival_pct, "%")}</span>
            </div>
            <div className="metric-row">
              <span className="metric-k">DoS checks blocked</span>
              <span className="metric-v tabular">
                {ratio(t3.dos_checks_blocked, t3.dos_checks_total)}
              </span>
            </div>
            <div className="metric-row">
              <span className="metric-k">WAL parity match</span>
              <span className="metric-v">{t3.wal_clean_parity_match === true ? "Verified" : t3.wal_clean_parity_match === false ? "Mismatch" : "N/A"}</span>
            </div>
          </div>
        </article>
      </section>
    </>
  );
}
