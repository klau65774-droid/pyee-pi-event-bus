import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";

const META_FIXTURE = {
  service: "pyee-pi-event-bus",
  version: "0.1.0",
  hardware_target: "Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64)",
  upstream: {
    repo: "https://github.com/jfhbrook/pyee",
    commit: "3ce201ace9dd09955e77b7c8d3267428a25395fe",
    license: "MIT",
    owner_type: "User",
    file_count: 20,
    total_bytes: 89036,
    meta_sha256: "a".repeat(64),
    verified: true,
    root_mode: "checkout",
  },
  defaults: {
    total_ram_mb: 4096,
    os_reserve_mb: 1536,
    max_ai_ram_mb: 2560,
    thermal_warn_c: 75,
    thermal_critical_c: 80,
    max_queue_depth: 512,
    max_listeners_per_event: 32,
    listener_timeout_ms: 50,
    breaker_failure_threshold: 3,
    breaker_reset_ms: 5000,
    sqlite_busy_timeout_ms: 2000,
    max_request_bytes: 262144,
    max_json_depth: 32,
    replay_ttl_seconds: 300,
  },
};

const PRESET_LIST_FIXTURE = {
  presets: [
    {
      preset_id: "clean_sensor_parity",
      title: "Clean Sensor Parity",
      category: "Nominal",
      description: "Nominal stream",
      events: [{ event_id: "e1", topic: "sensor.t", lane: "telemetry", payload_raw: '{"ok":true}', ram_cost_mb: 8, idempotency_key: "k1" }],
      listeners: [{ listener_id: "l1", topic: "sensor.t", mode: "healthy", simulated_duration_ms: 1 }],
      policy: {
        total_ram_mb: 4096,
        os_reserve_mb: 1536,
        max_ai_ram_mb: 2560,
        thermal_warn_c: 75,
        thermal_critical_c: 80,
        max_queue_depth: 512,
        max_listeners_per_event: 32,
        listener_timeout_ms: 50,
        breaker_failure_threshold: 3,
        breaker_reset_ms: 5000,
        shed_telemetry_on_warn: true,
        throttle_inference_on_critical: true,
        require_strict_json: true,
        redact_payloads: true,
        enable_wal_journal: false,
      },
      faults: { ambient_temp_c: 52, baseline_ai_ram_mb: 900, power_loss_after_n: 0, inject_duplicate_delivery: false },
    },
  ],
};

const INSPECT_FIXTURE = {
  preset_id: "clean_sensor_parity",
  title: "4 GB RAM Burst Backpressure",
  description: "Bounded RAM shedding check",
  upstream: {
    engine: "upstream_pyee",
    total_events: 2,
    dispatched_events: 2,
    critical_total: 1,
    critical_delivered: 1,
    critical_delivery_pct: 100,
    shed_events: 0,
    blocked_malicious: 0,
    secrets_redacted: 0,
    secrets_leaked: 0,
    unhandled_listener_crashes: 0,
    quarantined_listeners: 0,
    wal_recovered_events: 0,
    lost_on_power_loss: 0,
    duplicate_deliveries: 0,
    peak_ai_ram_mb: 2620,
    ram_oom_breach: true,
    thermal_shed_active: false,
    p95_latency_ms: 0.1,
    status: "VULNERABLE",
    trace: [
      {
        event_id: "e1",
        topic: "sensor.t",
        lane: "telemetry",
        outcome: "dispatched_unbounded",
        reason: "No RAM cap",
        redacted_secrets: 0,
        listeners_invoked: 1,
        listeners_quarantined: 0,
        wal_state: "none",
        latency_ms: 0.1,
        ai_ram_mb: 2620,
        temp_c: 64,
      },
    ],
  },
  guard: {
    engine: "hardened_pi_bus",
    total_events: 2,
    dispatched_events: 1,
    critical_total: 1,
    critical_delivered: 1,
    critical_delivery_pct: 100,
    shed_events: 1,
    blocked_malicious: 0,
    secrets_redacted: 0,
    secrets_leaked: 0,
    unhandled_listener_crashes: 0,
    quarantined_listeners: 0,
    wal_recovered_events: 0,
    lost_on_power_loss: 0,
    duplicate_deliveries: 0,
    peak_ai_ram_mb: 2432,
    ram_oom_breach: false,
    thermal_shed_active: false,
    p95_latency_ms: 0.08,
    status: "PASSED",
    trace: [
      {
        event_id: "c1",
        topic: "safety.estop",
        lane: "critical",
        outcome: "dispatched",
        reason: "Delivered within 2,560 MB cap",
        redacted_secrets: 0,
        listeners_invoked: 1,
        listeners_quarantined: 0,
        wal_state: "memory_bounded",
        latency_ms: 0.08,
        ai_ram_mb: 2432,
        temp_c: 64,
      },
    ],
  },
  comparison: {
    critical_delivery_gain_pct: 0,
    ram_peak_reduction_mb: 188,
    secrets_redacted_count: 0,
    secrets_leaked_upstream: 0,
    wal_recovered_count: 0,
    lost_on_power_loss_upstream: 0,
    malicious_blocked_count: 0,
    quarantined_listeners: 0,
    crashes_prevented: 0,
    guard_verdict: "PASSED",
    upstream_verdict: "VULNERABLE",
  },
};

describe("Apple HIG Console", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        const payload = url.endsWith("/meta")
          ? META_FIXTURE
          : url.endsWith("/presets")
          ? PRESET_LIST_FIXTURE
          : INSPECT_FIXTURE;
        return new Response(JSON.stringify(payload), { status: 200, headers: { "Content-Type": "application/json" } });
      })
    );
  });

  it("renders segmented tabs with .tab-glider, zero aria-controls, and honest VULNERABLE vs PASSED badges", async () => {
    const { container } = render(<App />);

    const tabs = screen.getAllByRole("tab");
    expect(tabs).toHaveLength(4);
    for (const tab of tabs) {
      expect(tab).not.toHaveAttribute("aria-controls");
    }
    expect(container.querySelector(".tab-glider")).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText("VULNERABLE")).toBeInTheDocument();
      expect(screen.getByText("PASSED")).toBeInTheDocument();
    });

    const tableRegion = screen.getByRole("region", { name: "Event dispatch trace" });
    expect(tableRegion).toHaveAttribute("tabindex", "0");

    fireEvent.keyDown(screen.getByRole("tablist"), { key: "ArrowRight" });
    expect(screen.getByRole("tab", { name: "Lab" })).toHaveAttribute("aria-selected", "true");
  });
});
