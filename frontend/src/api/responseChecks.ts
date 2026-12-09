import type {
  BenchmarksResponse,
  InspectResponse,
  LabSimulateResponse,
  MetaResponse,
  PresetListResponse,
  SecurityAuditResponse,
} from "../types/api";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertRecord(value: unknown, label: string): Record<string, unknown> {
  if (!isRecord(value)) throw new Error(`Expected object for ${label}`);
  return value;
}

function assertString(value: unknown, label: string): string {
  if (typeof value !== "string") throw new Error(`Expected string for ${label}`);
  return value;
}

function assertNumber(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new Error(`Expected finite number for ${label}`);
  }
  return value;
}

function assertBoolean(value: unknown, label: string): boolean {
  if (typeof value !== "boolean") throw new Error(`Expected boolean for ${label}`);
  return value;
}

function assertArray(value: unknown, label: string): unknown[] {
  if (!Array.isArray(value)) throw new Error(`Expected array for ${label}`);
  return value;
}

function assertStringArray(value: unknown, label: string): void {
  for (const item of assertArray(value, label)) assertString(item, `${label} item`);
}

export function validateMetaResponse(data: unknown): MetaResponse {
  const root = assertRecord(data, "MetaResponse");
  assertString(root.service, "service");
  assertString(root.version, "version");
  assertString(root.hardware_target, "hardware_target");
  const upstream = assertRecord(root.upstream, "upstream");
  assertString(upstream.repo, "upstream.repo");
  assertString(upstream.commit, "upstream.commit");
  assertString(upstream.license, "upstream.license");
  assertNumber(upstream.file_count, "upstream.file_count");
  assertBoolean(upstream.verified, "upstream.verified");
  const defaults = assertRecord(root.defaults, "defaults");
  assertNumber(defaults.total_ram_mb, "defaults.total_ram_mb");
  assertNumber(defaults.max_ai_ram_mb, "defaults.max_ai_ram_mb");
  assertNumber(defaults.thermal_warn_c, "defaults.thermal_warn_c");
  assertNumber(defaults.thermal_critical_c, "defaults.thermal_critical_c");
  return data as MetaResponse;
}

export function validatePresetListResponse(data: unknown): PresetListResponse {
  const root = assertRecord(data, "PresetListResponse");
  const list = assertArray(root.presets, "presets");
  for (const item of list) {
    const p = assertRecord(item, "preset");
    assertString(p.preset_id, "preset_id");
    assertString(p.title, "title");
    assertString(p.category, "category");
    const events = assertArray(p.events, "preset.events");
    for (const ev of events) {
      const e = assertRecord(ev, "event");
      assertString(e.event_id, "event.event_id");
      assertString(e.lane, "event.lane");
    }
    assertArray(p.listeners, "preset.listeners");
    assertRecord(p.policy, "preset.policy");
    assertRecord(p.faults, "preset.faults");
  }
  return data as PresetListResponse;
}

function validateSideSummary(data: unknown, label: string): void {
  const side = assertRecord(data, label);
  assertString(side.engine, `${label}.engine`);
  assertNumber(side.total_events, `${label}.total_events`);
  for (const field of [
    "critical_total", "critical_delivered", "shed_events", "blocked_malicious",
    "secrets_redacted", "secrets_leaked", "unhandled_listener_crashes",
    "quarantined_listeners", "wal_recovered_events", "lost_on_power_loss",
  ]) assertNumber(side[field], `${label}.${field}`);
  assertNumber(side.critical_delivery_pct, `${label}.critical_delivery_pct`);
  assertNumber(side.peak_ai_ram_mb, `${label}.peak_ai_ram_mb`);
  assertBoolean(side.ram_oom_breach, `${label}.ram_oom_breach`);
  assertString(side.status, `${label}.status`);
  const trace = assertArray(side.trace, `${label}.trace`);
  for (const row of trace) {
    const entry = assertRecord(row, `${label}.trace.row`);
    assertString(entry.event_id, "trace.event_id");
    assertString(entry.lane, "trace.lane");
    assertString(entry.outcome, "trace.outcome");
    assertString(entry.wal_state, "trace.wal_state");
    assertString(entry.reason, "trace.reason");
    assertNumber(entry.latency_ms, "trace.latency_ms");
    assertNumber(entry.ai_ram_mb, "trace.ai_ram_mb");
    assertNumber(entry.temp_c, "trace.temp_c");
  }
}

export function validateInspectResponse(data: unknown): InspectResponse {
  const root = assertRecord(data, "InspectResponse");
  assertString(root.title, "title");
  assertString(root.description, "description");
  validateSideSummary(root.upstream, "upstream");
  validateSideSummary(root.guard, "guard");
  const cmp = assertRecord(root.comparison, "comparison");
  assertNumber(cmp.critical_delivery_gain_pct, "comparison.critical_delivery_gain_pct");
  assertNumber(cmp.ram_peak_reduction_mb, "comparison.ram_peak_reduction_mb");
  assertNumber(cmp.crashes_prevented, "comparison.crashes_prevented");
  assertString(cmp.guard_verdict, "comparison.guard_verdict");
  return data as InspectResponse;
}

export function validateLabSimulateResponse(data: unknown): LabSimulateResponse {
  const root = assertRecord(data, "LabSimulateResponse");
  const burst = assertRecord(root.burst, "burst");
  assertNumber(burst.steps, "burst.steps");
  assertNumber(burst.critical_total, "burst.critical_total");
  assertNumber(burst.guard_critical_delivered, "burst.guard_critical_delivered");
  assertNumber(burst.upstream_oom_steps, "burst.upstream_oom_steps");
  assertNumber(burst.guard_oom_steps, "burst.guard_oom_steps");
  const timeline = assertArray(burst.timeline, "burst.timeline");
  for (const step of timeline) {
    const row = assertRecord(step, "timeline.row");
    assertNumber(row.step, "timeline.step");
    assertString(row.lane, "timeline.lane");
    assertNumber(row.temp_c, "timeline.temp_c");
    assertNumber(row.upstream_ram_mb, "timeline.upstream_ram_mb");
    assertNumber(row.guard_ram_mb, "timeline.guard_ram_mb");
    assertString(row.guard_outcome, "timeline.guard_outcome");
  }
  const wal = assertRecord(root.wal_journal, "wal_journal");
  const upWal = assertRecord(wal.upstream_volatile, "wal.upstream_volatile");
  assertNumber(upWal.survival_pct, "wal.upstream.survival_pct");
  const gdWal = assertRecord(wal.guard_wal, "wal.guard_wal");
  assertNumber(gdWal.survival_pct, "wal.guard.survival_pct");
  assertBoolean(gdWal.clean_parity_match, "wal.guard.clean_parity_match");
  assertString(gdWal.clean_fingerprint, "wal.guard.clean_fingerprint");
  assertNumber(gdWal.recovered_after_crash, "wal.guard.recovered_after_crash");
  assertNumber(gdWal.dedup_rejected, "wal.guard.dedup_rejected");
  return data as LabSimulateResponse;
}

export function validateSecurityAuditResponse(data: unknown): SecurityAuditResponse {
  const root = assertRecord(data, "SecurityAuditResponse");
  const gate = assertRecord(root.payload_gate, "payload_gate");
  assertBoolean(gate.accepted, "payload_gate.accepted");
  assertString(gate.reason, "payload_gate.reason");
  if (gate.rejected_rule !== null) assertString(gate.rejected_rule, "payload_gate.rejected_rule");
  assertNumber(gate.byte_length, "payload_gate.byte_length");
  assertNumber(gate.max_depth, "payload_gate.max_depth");
  assertBoolean(gate.injection_detected, "payload_gate.injection_detected");
  const replay = assertRecord(root.replay_fence, "replay_fence");
  assertString(replay.status, "replay_fence.status");
  assertBoolean(replay.recorded, "replay_fence.recorded");
  const red = assertRecord(root.redaction, "redaction");
  assertStringArray(red.supported_classes, "redaction.supported_classes");
  assertStringArray(red.classes_hit, "redaction.classes_hit");
  assertString(red.redacted_text, "redaction.redacted_text");
  assertNumber(red.redacted_count, "redaction.redacted_count");
  const spans = assertArray(red.spans, "redaction.spans");
  for (const s of spans) {
    const row = assertRecord(s, "redaction.span");
    assertString(row.rule_class, "span.rule_class");
    assertNumber(row.start, "span.start");
    assertNumber(row.end, "span.end");
    assertString(row.replacement, "span.replacement");
  }
  return data as SecurityAuditResponse;
}

export function validateBenchmarksResponse(data: unknown): BenchmarksResponse {
  const root = assertRecord(data, "BenchmarksResponse");
  assertString(root.schema_version, "schema_version");
  assertString(root.verification_status, "verification_status");
  assertBoolean(root.overall_pass, "overall_pass");
  assertArray(root.drifted_files, "drifted_files");
  const gates = assertRecord(root.ci_gates, "ci_gates");
  for (const [k, v] of Object.entries(gates)) {
    assertBoolean(v, `ci_gates.${k}`);
  }
  assertRecord(root.provenance, "provenance");
  assertRecord(root.tier1_protocol_and_admission, "tier1");
  assertRecord(root.tier2_pi4b_faults, "tier2");
  assertRecord(root.tier3_wal_and_redaction, "tier3");
  return data as BenchmarksResponse;
}
