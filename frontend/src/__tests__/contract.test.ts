import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  validateBenchmarksResponse,
  validateInspectResponse,
  validateLabSimulateResponse,
  validateMetaResponse,
  validatePresetListResponse,
  validateSecurityAuditResponse,
} from "../api/responseChecks";

interface JsonSchema {
  $ref?: string;
  type?: string;
  properties?: Record<string, JsonSchema>;
  anyOf?: JsonSchema[];
  enum?: unknown[];
  items?: JsonSchema;
  default?: unknown;
  minimum?: number;
  exclusiveMinimum?: number;
}

const openapiPath = resolve(process.cwd(), "../backend/docs/openapi.json");
const spec = JSON.parse(readFileSync(openapiPath, "utf-8")) as {
  openapi: string;
  info: { title: string; version: string };
  paths: Record<string, Record<string, unknown>>;
  components?: { schemas?: Record<string, JsonSchema> };
};

function sampleFor(schema: JsonSchema): unknown {
  if (schema.$ref) return schemaSample(schema.$ref.split("/").at(-1) ?? "");
  if ("default" in schema) return schema.default;
  if (schema.enum?.length) return schema.enum[0];
  if (schema.anyOf?.length) return sampleFor(schema.anyOf[0]);
  if (schema.properties) {
    return Object.fromEntries(Object.entries(schema.properties).map(([key, field]) => [key, sampleFor(field)]));
  }
  if (schema.items) return [sampleFor(schema.items)];

  switch (schema.type) {
    case "integer":
    case "number":
      return schema.minimum ?? (schema.exclusiveMinimum !== undefined ? schema.exclusiveMinimum + 1 : 0);
    case "boolean":
      return false;
    case "null":
      return null;
    case "string":
      return "sample";
    case "object":
      return {};
    default:
      throw new Error("Unsupported schema in response fixture");
  }
}

function schemaSample(name: string): unknown {
  const schema = spec.components?.schemas?.[name];
  if (!schema) throw new Error(`Missing schema ${name}`);
  return sampleFor(schema);
}

describe("Locked Backend OpenAPI Contract", () => {
  it("pins OpenAPI 3.1 metadata for pyee-pi-event-bus", () => {
    expect(spec.openapi.startsWith("3.1")).toBe(true);
    expect(spec.info.title).toBe("pyee-pi-event-bus");
  });

  it("exposes all 8 locked REST routes with expected HTTP methods", () => {
    const routes = Object.keys(spec.paths).sort();
    expect(routes).toEqual([
      "/api/v1/benchmarks",
      "/api/v1/inspect/custom",
      "/api/v1/inspect/preset",
      "/api/v1/lab/simulate",
      "/api/v1/meta",
      "/api/v1/presets",
      "/api/v1/security/audit",
      "/health",
    ]);
    expect(spec.paths["/health"]).toHaveProperty("get");
    expect(spec.paths["/api/v1/meta"]).toHaveProperty("get");
    expect(spec.paths["/api/v1/presets"]).toHaveProperty("get");
    expect(spec.paths["/api/v1/inspect/preset"]).toHaveProperty("post");
    expect(spec.paths["/api/v1/inspect/custom"]).toHaveProperty("post");
    expect(spec.paths["/api/v1/lab/simulate"]).toHaveProperty("post");
    expect(spec.paths["/api/v1/security/audit"]).toHaveProperty("post");
    expect(spec.paths["/api/v1/benchmarks"]).toHaveProperty("get");
  });

  it("declares all core response DTO schemas", () => {
    const schemas = spec.components?.schemas ?? {};
    for (const name of [
      "HealthResponse",
      "MetaResponse",
      "PresetListResponse",
      "InspectResponse",
      "LabSimulateResponse",
      "SecurityAuditResponse",
      "BenchmarksResponse",
    ]) {
      expect(schemas).toHaveProperty(name);
    }
  });

  it.each([
    ["MetaResponse", validateMetaResponse],
    ["PresetListResponse", validatePresetListResponse],
    ["InspectResponse", validateInspectResponse],
    ["LabSimulateResponse", validateLabSimulateResponse],
    ["SecurityAuditResponse", validateSecurityAuditResponse],
    ["BenchmarksResponse", validateBenchmarksResponse],
  ] as const)("accepts the nested %s wire shape", (name, validate) => {
    const sample = schemaSample(name);
    expect(validate(sample)).toBe(sample);
  });

  it("rejects malformed nested metadata, trace infinity, and truthy string flags", () => {
    const meta = validateMetaResponse(schemaSample("MetaResponse"));
    expect(() => validateMetaResponse({ ...meta, defaults: { ...meta.defaults, max_ai_ram_mb: "2560" } })).toThrow();

    const inspect = validateInspectResponse(schemaSample("InspectResponse"));
    expect(() =>
      validateInspectResponse({ ...inspect, guard: { ...inspect.guard, critical_delivery_pct: Number.POSITIVE_INFINITY } })
    ).toThrow();

    const sec = validateSecurityAuditResponse(schemaSample("SecurityAuditResponse"));
    expect(() =>
      validateSecurityAuditResponse({ ...sec, payload_gate: { ...sec.payload_gate, accepted: "true" } })
    ).toThrow();
  });

  it("rejects missing nested values consumed by the lab and security views", () => {
    const lab = validateLabSimulateResponse(schemaSample("LabSimulateResponse"));
    expect(() => validateLabSimulateResponse({
      ...lab, wal_journal: { ...lab.wal_journal, guard_wal: { ...lab.wal_journal.guard_wal, clean_fingerprint: undefined } },
    })).toThrow(/clean_fingerprint/);
    const sec = validateSecurityAuditResponse(schemaSample("SecurityAuditResponse"));
    expect(() => validateSecurityAuditResponse({ ...sec, redaction: { ...sec.redaction, classes_hit: null } })).toThrow(/classes_hit/);
  });
});
