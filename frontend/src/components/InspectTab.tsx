import { useState } from "react";
import { useAnimatedNumber } from "../hooks/useAnimatedNumber";
import type { InspectResponse, PresetItem } from "../types/api";
import { numberOr } from "../utils/numbers";

interface InspectTabProps {
  presets: PresetItem[];
  selectedPresetId: string;
  onSelectPreset: (presetId: string) => void;
  onRunCustom: (payload: Record<string, unknown>) => void;
  result: InspectResponse | null;
  loading: boolean;
  error: string | null;
}

function statusPillClass(status: string): string {
  if (status === "PASSED") return "status-pill status-ok";
  if (status === "VULNERABLE") return "status-pill status-warn";
  return "status-pill status-danger";
}

export function InspectTab({
  presets,
  selectedPresetId,
  onSelectPreset,
  onRunCustom,
  result,
  loading,
  error,
}: InspectTabProps) {
  const [customOpen, setCustomOpen] = useState(false);
  const [customTopic, setCustomTopic] = useState("safety.estop");
  const [customLane, setCustomLane] = useState<"critical" | "inference" | "telemetry">("critical");
  const [customTemp, setCustomTemp] = useState("81.0");
  const [customRam, setCustomRam] = useState("2480");
  const [customPayload, setCustomPayload] = useState('{"brake":"engage","node":"pi4b"}');

  const critPct = useAnimatedNumber(result?.guard.critical_delivery_pct ?? 0);
  const peakRam = useAnimatedNumber(result?.guard.peak_ai_ram_mb ?? 0);
  const redactedCount = useAnimatedNumber(result?.guard.secrets_redacted ?? 0);
  const quarantined = useAnimatedNumber(result?.guard.quarantined_listeners ?? 0);

  const handleCustomSubmit = () => {
    onRunCustom({
      title: "Custom Pi 4B Burst",
      description: "Interactive operator event burst inspection",
      events: [
        {
          event_id: "custom-01",
          topic: customTopic.trim() || "safety.estop",
          lane: customLane,
          payload_raw: customPayload,
          ram_cost_mb: 32,
          idempotency_key: "custom-idem-1",
        },
        {
          event_id: "custom-02",
          topic: "sensor.stream",
          lane: "telemetry",
          payload_raw: '{"temp_c":48.2}',
          ram_cost_mb: 96,
          idempotency_key: "custom-idem-2",
        },
      ],
      listeners: [
        { listener_id: "sub-custom", topic: customTopic.trim() || "safety.estop", mode: "healthy", simulated_duration_ms: 2 },
        { listener_id: "sub-stream", topic: "sensor.stream", mode: "healthy", simulated_duration_ms: 2 },
      ],
      policy: {
        max_ai_ram_mb: 2560,
        thermal_warn_c: 75,
        thermal_critical_c: 80,
        enable_wal_journal: false,
      },
      faults: {
        ambient_temp_c: numberOr(customTemp, 55),
        baseline_ai_ram_mb: numberOr(customRam, 1200),
      },
    });
  };

  return (
    <>
      <section className="kpi-grid" aria-label="Hardened event bus metrics">
        <div className="kpi-card">
          <div className="kpi-label">Critical delivery</div>
          <div className="kpi-value tabular">{result ? `${critPct.toFixed(1)}%` : "N/A"}</div>
          <div className="kpi-sub">Upstream: {result ? `${result.upstream.critical_delivery_pct.toFixed(1)}%` : "N/A"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Peak AI RAM</div>
          <div className="kpi-value tabular">{result ? `${Math.round(peakRam).toLocaleString()} MB` : "N/A"}</div>
          <div className="kpi-sub">Cap: 2,560 MB (Pi 4B 4 GB)</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Secrets redacted</div>
          <div className="kpi-value tabular">{result ? Math.round(redactedCount) : "N/A"}</div>
          <div className="kpi-sub">Upstream leaked: {result?.upstream.secrets_leaked ?? "N/A"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Listeners quarantined</div>
          <div className="kpi-value tabular">{result ? Math.round(quarantined) : "N/A"}</div>
          <div className="kpi-sub">Crashes prevented: {result?.comparison.crashes_prevented ?? "N/A"}</div>
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <h2 className="card-title">Raspberry Pi 4B Fault Scenarios</h2>
          <button
            type="button"
            className="chip-btn"
            aria-expanded={customOpen}
            onClick={() => setCustomOpen((prev) => !prev)}
          >
            {customOpen ? "Hide custom burst" : "Custom burst"}
          </button>
        </div>

        <div className="preset-strip" role="group" aria-label="Preset fault scenarios">
          {presets.map((preset) => (
            <button
              key={preset.preset_id}
              type="button"
              className="chip-btn"
              aria-pressed={preset.preset_id === selectedPresetId}
              disabled={loading}
              onClick={() => onSelectPreset(preset.preset_id)}
            >
              {preset.title}
            </button>
          ))}
        </div>

        <div className="disclosure-body" data-open={customOpen} aria-hidden={!customOpen} inert={!customOpen || undefined}>
          <div className="disclosure-inner" style={{ paddingTop: 12 }}>
            <div className="form-grid">
              <div className="field">
                <label htmlFor="custom-topic">Event topic</label>
                <input id="custom-topic" value={customTopic} onChange={(e) => setCustomTopic(e.target.value)} />
              </div>
              <div className="field">
                <label htmlFor="custom-lane">Priority lane</label>
                <select
                  id="custom-lane"
                  value={customLane}
                  onChange={(e) => setCustomLane(e.target.value as "critical" | "inference" | "telemetry")}
                >
                  <option value="critical">critical (Lane 0)</option>
                  <option value="inference">inference (Lane 1)</option>
                  <option value="telemetry">telemetry (Lane 2)</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="custom-temp">SoC temp (C)</label>
                <input id="custom-temp" type="number" value={customTemp} onChange={(e) => setCustomTemp(e.target.value)} />
              </div>
              <div className="field">
                <label htmlFor="custom-ram">Baseline AI RAM (MB)</label>
                <input id="custom-ram" type="number" value={customRam} onChange={(e) => setCustomRam(e.target.value)} />
              </div>
              <div className="field" style={{ gridColumn: "span 2" }}>
                <label htmlFor="custom-payload">JSON event payload</label>
                <input id="custom-payload" value={customPayload} onChange={(e) => setCustomPayload(e.target.value)} />
              </div>
            </div>
            <div style={{ marginTop: 10 }}>
              <button type="button" className="primary-btn" disabled={loading} onClick={handleCustomSubmit}>
                Run custom burst
              </button>
            </div>
          </div>
        </div>

        {error && <div className="inline-error" style={{ marginTop: 12 }}>{error}</div>}
      </section>

      {result && (
        <>
          <section className="split-grid" aria-label="Side by side engine comparison">
            <article className="card">
              <div className="card-head">
                <h3 className="card-title">Unmodified jfhbrook/pyee</h3>
                <span className={statusPillClass(result.upstream.status)}>{result.upstream.status}</span>
              </div>
              <div className="metric-list">
                <div className="metric-row">
                  <span className="metric-k">Critical delivered</span>
                  <span className="metric-v tabular">{result.upstream.critical_delivered}/{result.upstream.critical_total}</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Peak AI RAM</span>
                  <span className="metric-v tabular">{result.upstream.peak_ai_ram_mb} MB</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">OOM breach</span>
                  <span className="metric-v">{result.upstream.ram_oom_breach ? "YES" : "No"}</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Listener crashes</span>
                  <span className="metric-v tabular">{result.upstream.unhandled_listener_crashes}</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Power-loss dropped</span>
                  <span className="metric-v tabular">{result.upstream.lost_on_power_loss}</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Secrets leaked</span>
                  <span className="metric-v tabular">{result.upstream.secrets_leaked}</span>
                </div>
              </div>
            </article>

            <article className="card">
              <div className="card-head">
                <h3 className="card-title">Hardened Pi Event Bus</h3>
                <span className={statusPillClass(result.guard.status)}>{result.guard.status}</span>
              </div>
              <div className="metric-list">
                <div className="metric-row">
                  <span className="metric-k">Critical delivered</span>
                  <span className="metric-v tabular">{result.guard.critical_delivered}/{result.guard.critical_total}</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Peak AI RAM</span>
                  <span className="metric-v tabular">{result.guard.peak_ai_ram_mb} MB</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Shed / deferred</span>
                  <span className="metric-v tabular">{result.guard.shed_events}</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Blocked malicious</span>
                  <span className="metric-v tabular">{result.guard.blocked_malicious}</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">WAL recovered</span>
                  <span className="metric-v tabular">{result.guard.wal_recovered_events}</span>
                </div>
                <div className="metric-row">
                  <span className="metric-k">Secrets redacted</span>
                  <span className="metric-v tabular">{result.guard.secrets_redacted}</span>
                </div>
              </div>
            </article>
          </section>

          <section className="card">
            <div className="card-head">
              <h3 className="card-title">Hardened Dispatch Trace</h3>
              <span className="brand-sub">{result.description}</span>
            </div>
            <div className="table-region" role="region" tabIndex={0} aria-label="Event dispatch trace">
              <table className="compact-table">
                <thead>
                  <tr>
                    <th style={{ width: "16%" }}>Event</th>
                    <th style={{ width: "16%" }}>Lane</th>
                    <th style={{ width: "22%" }}>Outcome</th>
                    <th style={{ width: "18%" }}>WAL</th>
                    <th style={{ width: "28%" }}>Reason</th>
                  </tr>
                </thead>
                <tbody>
                  {result.guard.trace.map((row, idx) => (
                    <tr key={`trace-${idx}-${row.event_id}`}>
                      <td className="mono">{row.event_id}</td>
                      <td>{row.lane}</td>
                      <td className="mono">{row.outcome}</td>
                      <td>{row.wal_state}</td>
                      <td>{row.reason}</td>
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
