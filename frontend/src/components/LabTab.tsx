import { useState } from "react";
import type { LabSimulateResponse } from "../types/api";
import { numberOr } from "../utils/numbers";

interface LabTabProps {
  data: LabSimulateResponse | null;
  loading: boolean;
  error: string | null;
  onSimulate: (payload: Record<string, unknown>) => void;
}

export function LabTab({ data, loading, error, onSimulate }: LabTabProps) {
  const [eventCount, setEventCount] = useState("16");
  const [startTemp, setStartTemp] = useState("56");
  const [endTemp, setEndTemp] = useState("83");
  const [batchSize, setBatchSize] = useState("24");
  const [crashAfter, setCrashAfter] = useState("10");

  const handleRun = () => {
    onSimulate({
      burst: {
        event_count: numberOr(eventCount, 16),
        start_temp_c: numberOr(startTemp, 56),
        end_temp_c: numberOr(endTemp, 83),
        baseline_ai_ram_mb: 2120,
        max_ai_ram_mb: 2560,
        flaky_listener: true,
      },
      wal_journal: {
        batch_size: numberOr(batchSize, 24),
        crash_after_n: numberOr(crashAfter, 10),
        duplicate_replay_attempts: 4,
      },
    });
  };

  return (
    <>
      <section className="card">
        <div className="card-head">
          <h2 className="card-title">2-Axis Raspberry Pi 4B Lab Simulator</h2>
          <button type="button" className="primary-btn" disabled={loading} onClick={handleRun}>
            {loading ? "Simulating..." : "Run 2-Axis simulation"}
          </button>
        </div>

        <div className="form-grid">
          <div className="field">
            <label htmlFor="lab-steps">Burst events (Axis 1)</label>
            <input id="lab-steps" type="number" min={4} max={64} value={eventCount} onChange={(e) => setEventCount(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="lab-t0">Start SoC temp (C)</label>
            <input id="lab-t0" type="number" value={startTemp} onChange={(e) => setStartTemp(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="lab-t1">Peak SoC temp (C)</label>
            <input id="lab-t1" type="number" value={endTemp} onChange={(e) => setEndTemp(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="lab-batch">WAL batch size (Axis 2)</label>
            <input id="lab-batch" type="number" min={4} max={200} value={batchSize} onChange={(e) => setBatchSize(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="lab-crash">Power loss after N events</label>
            <input id="lab-crash" type="number" min={1} max={199} value={crashAfter} onChange={(e) => setCrashAfter(e.target.value)} />
          </div>
        </div>
        {error && <div className="inline-error" style={{ marginTop: 12 }}>{error}</div>}
      </section>

      {data && (
        <>
          <section className="split-grid">
            <article className="card">
              <div className="card-head">
                <h3 className="card-title">Axis 1: Thermal & RAM Ramp</h3>
                <span className={data.burst.guard_oom_steps === 0 ? "status-pill status-ok" : "status-pill status-danger"}>
                  {data.burst.guard_oom_steps === 0 ? "0 OOM Steps" : `${data.burst.guard_oom_steps} OOM`}
                </span>
              </div>
              <div className="metric-list">
                <div className="metric-row">
                  <span className="metric-k">Critical delivered</span>
                  <span className="metric-v tabular">
                    {data.burst.guard_critical_delivered}/{data.burst.critical_total}
                  </span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Upstream OOM steps</span>
                  <span className="metric-v tabular">{data.burst.upstream_oom_steps}</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Guard OOM steps</span>
                  <span className="metric-v tabular">{data.burst.guard_oom_steps}</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Timeline steps</span>
                  <span className="metric-v tabular">{data.burst.steps}</span>
                </div>
              </div>
            </article>

            <article className="card">
              <div className="card-head">
                <h3 className="card-title">Axis 2: SQLite WAL synchronous=FULL</h3>
                <span className={data.wal_journal.guard_wal.clean_parity_match ? "status-pill status-ok" : "status-pill status-danger"}>
                  {data.wal_journal.guard_wal.clean_parity_match ? "100% Parity" : "Parity Drift"}
                </span>
              </div>
              <div className="metric-list">
                <div className="metric-row">
                  <span className="metric-k">WAL survival</span>
                  <span className="metric-v tabular">{data.wal_journal.guard_wal.survival_pct}%</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Volatile pyee survival</span>
                  <span className="metric-v tabular">{data.wal_journal.upstream_volatile.survival_pct}%</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Recovered post-crash</span>
                  <span className="metric-v tabular">{data.wal_journal.guard_wal.recovered_after_crash}</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Duplicates blocked</span>
                  <span className="metric-v tabular">{data.wal_journal.guard_wal.dedup_rejected}</span>
                </div>
              </div>
              <div className="kpi-sub mono" style={{ marginTop: 8 }}>
                Parity SHA-256: {data.wal_journal.guard_wal.clean_fingerprint.slice(0, 24)}...
              </div>
            </article>
          </section>

          <section className="card">
            <div className="card-head">
              <h3 className="card-title">Thermal & RAM Burst Timeline</h3>
            </div>
            <div className="table-region" role="region" tabIndex={0} aria-label="Thermal and RAM burst timeline">
              <table className="compact-table">
                <thead>
                  <tr>
                    <th style={{ width: "10%" }}>Step</th>
                    <th style={{ width: "16%" }}>Lane</th>
                    <th style={{ width: "14%" }}>Temp</th>
                    <th style={{ width: "20%" }}>Upstream RAM</th>
                    <th style={{ width: "18%" }}>Guard RAM</th>
                    <th style={{ width: "22%" }}>Guard Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {data.burst.timeline.map((row, idx) => (
                    <tr key={`lab-step-${idx}-${row.step}`}>
                      <td className="tabular">{row.step}</td>
                      <td>{row.lane}</td>
                      <td className="tabular">{row.temp_c} C</td>
                      <td className="tabular">{row.upstream_ram_mb} MB</td>
                      <td className="tabular">{row.guard_ram_mb} MB</td>
                      <td className="mono">{row.guard_outcome}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </>
  );
}
