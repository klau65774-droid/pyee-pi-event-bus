export type EventLane = "critical" | "inference" | "telemetry";

export interface UpstreamProvenance {
  repo: string;
  commit: string;
  license: string;
  owner_type: string;
  file_count: number;
  total_bytes: number;
  meta_sha256: string;
  verified: boolean;
  root_mode: string;
}

export interface PiDefaults {
  total_ram_mb: number;
  os_reserve_mb: number;
  max_ai_ram_mb: number;
  thermal_warn_c: number;
  thermal_critical_c: number;
  max_queue_depth: number;
  max_listeners_per_event: number;
  listener_timeout_ms: number;
  breaker_failure_threshold: number;
  breaker_reset_ms: number;
  sqlite_busy_timeout_ms: number;
  max_request_bytes: number;
  max_json_depth: number;
  replay_ttl_seconds: number;
}

export interface MetaResponse {
  service: string;
  version: string;
  hardware_target: string;
  upstream: UpstreamProvenance;
  defaults: PiDefaults;
}

export interface EventSpec {
  event_id: string;
  topic: string;
  lane: EventLane;
  payload_raw: string;
  ram_cost_mb: number;
  idempotency_key: string | null;
}

export interface ListenerSpec {
  listener_id: string;
  topic: string;
  mode: "healthy" | "raise" | "slow";
  simulated_duration_ms: number;
}

export interface PiPolicy {
  total_ram_mb: number;
  os_reserve_mb: number;
  max_ai_ram_mb: number;
  thermal_warn_c: number;
  thermal_critical_c: number;
  max_queue_depth: number;
  max_listeners_per_event: number;
  listener_timeout_ms: number;
  breaker_failure_threshold: number;
  breaker_reset_ms: number;
  shed_telemetry_on_warn: boolean;
  throttle_inference_on_critical: boolean;
  require_strict_json: boolean;
  redact_payloads: boolean;
  enable_wal_journal: boolean;
}

export interface FaultProfile {
  ambient_temp_c: number;
  baseline_ai_ram_mb: number;
  power_loss_after_n: number;
  inject_duplicate_delivery: boolean;
}

export interface PresetItem {
  preset_id: string;
  title: string;
  category: string;
  description: string;
  events: EventSpec[];
  listeners: ListenerSpec[];
  policy: PiPolicy;
  faults: FaultProfile;
}

export interface PresetListResponse {
  presets: PresetItem[];
}

export interface EventTraceEntry {
  event_id: string;
  topic: string;
  lane: EventLane;
  outcome: string;
  reason: string;
  redacted_secrets: number;
  listeners_invoked: number;
  listeners_quarantined: number;
  wal_state: string;
  latency_ms: number;
  ai_ram_mb: number;
  temp_c: number;
}

export interface SideRunSummary {
  engine: "upstream_pyee" | "hardened_pi_bus";
  total_events: number;
  dispatched_events: number;
  critical_total: number;
  critical_delivered: number;
  critical_delivery_pct: number;
  shed_events: number;
  blocked_malicious: number;
  secrets_redacted: number;
  secrets_leaked: number;
  unhandled_listener_crashes: number;
  quarantined_listeners: number;
  wal_recovered_events: number;
  lost_on_power_loss: number;
  duplicate_deliveries: number;
  peak_ai_ram_mb: number;
  ram_oom_breach: boolean;
  thermal_shed_active: boolean;
  p95_latency_ms: number;
  status: "PASSED" | "VULNERABLE" | "FAILED";
  trace: EventTraceEntry[];
}

export interface ComparisonSummary {
  critical_delivery_gain_pct: number;
  ram_peak_reduction_mb: number;
  secrets_redacted_count: number;
  secrets_leaked_upstream: number;
  wal_recovered_count: number;
  lost_on_power_loss_upstream: number;
  malicious_blocked_count: number;
  quarantined_listeners: number;
  crashes_prevented: number;
  guard_verdict: string;
  upstream_verdict: string;
}

export interface InspectResponse {
  preset_id: string | null;
  title: string;
  description: string;
  upstream: SideRunSummary;
  guard: SideRunSummary;
  comparison: ComparisonSummary;
}

export interface BurstTimelineStep {
  step: number;
  lane: EventLane;
  temp_c: number;
  upstream_ram_mb: number;
  guard_ram_mb: number;
  upstream_outcome: string;
  guard_outcome: string;
  thermal_shed_active: boolean;
}

export interface LabSimulateResponse {
  burst: {
    steps: number;
    critical_total: number;
    upstream_critical_delivered: number;
    guard_critical_delivered: number;
    upstream_oom_steps: number;
    guard_oom_steps: number;
    timeline: BurstTimelineStep[];
  };
  wal_journal: {
    batch_size: number;
    crash_after_n: number;
    upstream_volatile: {
      survived_events: number;
      lost_events: number;
      survival_pct: number;
    };
    guard_wal: {
      synchronous_mode: string;
      journal_mode: string;
      recovered_after_crash: number;
      survived_events: number;
      lost_events: number;
      dedup_rejected: number;
      survival_pct: number;
      clean_parity_match: boolean;
      clean_fingerprint: string;
      crash_fingerprint: string;
      status_counts: Record<string, number>;
    };
  };
}

export interface RedactionSpan {
  rule_class: string;
  start: number;
  end: number;
  replacement: string;
}

export interface SecurityAuditResponse {
  payload_gate: {
    accepted: boolean;
    reason: string;
    rejected_rule: string | null;
    byte_length: number;
    max_depth: number;
    injection_detected: boolean;
  };
  replay_fence: {
    sandbox_mode: string;
    idempotency_key: string | null;
    status: string;
    recorded: boolean;
    active_entries: number;
  };
  redaction: {
    supported_classes: string[];
    redacted_text: string;
    redacted_count: number;
    classes_hit: string[];
    spans: RedactionSpan[];
  };
}

export interface BenchmarksResponse {
  schema_version: string;
  verification_status: string;
  overall_pass: boolean;
  drifted_files: string[];
  ci_gates: Record<string, boolean>;
  provenance: Record<string, unknown>;
  tier1_protocol_and_admission: Record<string, unknown>;
  tier2_pi4b_faults: Record<string, unknown>;
  tier3_wal_and_redaction: Record<string, unknown>;
}
