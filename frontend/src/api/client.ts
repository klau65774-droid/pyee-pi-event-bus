import {
  validateBenchmarksResponse,
  validateInspectResponse,
  validateLabSimulateResponse,
  validateMetaResponse,
  validatePresetListResponse,
  validateSecurityAuditResponse,
} from "./responseChecks";
import type {
  BenchmarksResponse,
  InspectResponse,
  LabSimulateResponse,
  MetaResponse,
  PresetListResponse,
  SecurityAuditResponse,
} from "../types/api";

async function requestJson<T>(
  url: string,
  init: RequestInit | undefined,
  validate: (payload: unknown) => T
): Promise<T> {
  const resp = await fetch(url, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });
  const text = await resp.text();
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`HTTP ${resp.status}: Non-JSON response`);
  }
  if (!resp.ok) {
    const errObj = (parsed as { error?: { message?: string } })?.error;
    throw new Error(errObj?.message || `HTTP ${resp.status}`);
  }
  return validate(parsed);
}

export function fetchMeta(signal?: AbortSignal): Promise<MetaResponse> {
  return requestJson("/api/v1/meta", { method: "GET", signal }, validateMetaResponse);
}

export function fetchPresets(signal?: AbortSignal): Promise<PresetListResponse> {
  return requestJson("/api/v1/presets", { method: "GET", signal }, validatePresetListResponse);
}

export function runPresetInspect(presetId: string, signal?: AbortSignal): Promise<InspectResponse> {
  return requestJson(
    "/api/v1/inspect/preset",
    { method: "POST", body: JSON.stringify({ preset_id: presetId }), signal },
    validateInspectResponse
  );
}

export function runCustomInspect(payload: Record<string, unknown>, signal?: AbortSignal): Promise<InspectResponse> {
  return requestJson(
    "/api/v1/inspect/custom",
    { method: "POST", body: JSON.stringify(payload), signal },
    validateInspectResponse
  );
}

export function runLabSimulate(payload: Record<string, unknown>, signal?: AbortSignal): Promise<LabSimulateResponse> {
  return requestJson(
    "/api/v1/lab/simulate",
    { method: "POST", body: JSON.stringify(payload), signal },
    validateLabSimulateResponse
  );
}

export function runSecurityAudit(payload: Record<string, unknown>, signal?: AbortSignal): Promise<SecurityAuditResponse> {
  return requestJson(
    "/api/v1/security/audit",
    { method: "POST", body: JSON.stringify(payload), signal },
    validateSecurityAuditResponse
  );
}

export function fetchBenchmarks(signal?: AbortSignal): Promise<BenchmarksResponse> {
  return requestJson("/api/v1/benchmarks", { method: "GET", signal }, validateBenchmarksResponse);
}
