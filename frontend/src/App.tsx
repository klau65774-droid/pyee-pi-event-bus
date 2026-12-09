import { useCallback, useEffect, useRef, useState } from "react";
import {
  fetchBenchmarks,
  fetchMeta,
  fetchPresets,
  runCustomInspect,
  runLabSimulate,
  runPresetInspect,
  runSecurityAudit,
} from "./api/client";
import { BenchmarksTab } from "./components/BenchmarksTab";
import { HeaderBar, type TabKey } from "./components/HeaderBar";
import { InspectTab } from "./components/InspectTab";
import { LabTab } from "./components/LabTab";
import { PipelineStrip } from "./components/PipelineStrip";
import { SecurityTab, buildDemoSecretLog } from "./components/SecurityTab";
import type {
  BenchmarksResponse,
  InspectResponse,
  LabSimulateResponse,
  MetaResponse,
  PresetItem,
  SecurityAuditResponse,
} from "./types/api";

function getInitialTheme(): "light" | "dark" {
  if (typeof document !== "undefined" && document.documentElement.dataset.theme === "dark") {
    return "dark";
  }
  return "light";
}

export function App() {
  const [activeTab, setActiveTab] = useState<TabKey>("inspect");
  const [theme, setTheme] = useState<"light" | "dark">(getInitialTheme);
  const [meta, setMeta] = useState<MetaResponse | null>(null);
  const [presets, setPresets] = useState<PresetItem[]>([]);
  const [selectedPresetId, setSelectedPresetId] = useState<string>("ram_4gb_burst_backpressure");

  const [inspectData, setInspectData] = useState<InspectResponse | null>(null);
  const [inspectLoading, setInspectLoading] = useState<boolean>(false);
  const [inspectError, setInspectError] = useState<string | null>(null);

  const [labData, setLabData] = useState<LabSimulateResponse | null>(null);
  const [labLoading, setLabLoading] = useState<boolean>(false);
  const [labError, setLabError] = useState<string | null>(null);

  const [secData, setSecData] = useState<SecurityAuditResponse | null>(null);
  const [secLoading, setSecLoading] = useState<boolean>(false);
  const [secError, setSecError] = useState<string | null>(null);

  const [benchData, setBenchData] = useState<BenchmarksResponse | null>(null);
  const [benchLoading, setBenchLoading] = useState<boolean>(false);
  const [benchError, setBenchError] = useState<string | null>(null);

  const inspectAbortRef = useRef<AbortController | null>(null);
  const labAbortRef = useRef<AbortController | null>(null);
  const secAbortRef = useRef<AbortController | null>(null);
  const benchAbortRef = useRef<AbortController | null>(null);

  const handleToggleTheme = () => {
    setTheme((prev) => {
      const next = prev === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      document.documentElement.style.colorScheme = next;
      try {
        localStorage.setItem("pi-bus-theme", next);
      } catch {
        // Ignore restricted storage contexts
      }
      return next;
    });
  };

  const loadPresetInspect = useCallback(async (presetId: string) => {
    inspectAbortRef.current?.abort();
    const ctrl = new AbortController();
    inspectAbortRef.current = ctrl;
    setSelectedPresetId(presetId);
    setInspectLoading(true);
    setInspectError(null);
    try {
      const res = await runPresetInspect(presetId, ctrl.signal);
      if (!ctrl.signal.aborted) setInspectData(res);
    } catch (err) {
      if (!ctrl.signal.aborted && (err as Error).name !== "AbortError") {
        setInspectError((err as Error).message);
      }
    } finally {
      if (inspectAbortRef.current === ctrl) setInspectLoading(false);
    }
  }, []);

  const handleCustomInspect = useCallback(async (payload: Record<string, unknown>) => {
    inspectAbortRef.current?.abort();
    const ctrl = new AbortController();
    inspectAbortRef.current = ctrl;
    setInspectLoading(true);
    setInspectError(null);
    try {
      const res = await runCustomInspect(payload, ctrl.signal);
      if (!ctrl.signal.aborted) setInspectData(res);
    } catch (err) {
      if (!ctrl.signal.aborted && (err as Error).name !== "AbortError") {
        setInspectError((err as Error).message);
      }
    } finally {
      if (inspectAbortRef.current === ctrl) setInspectLoading(false);
    }
  }, []);

  const handleLabSimulate = useCallback(async (payload: Record<string, unknown>) => {
    labAbortRef.current?.abort();
    const ctrl = new AbortController();
    labAbortRef.current = ctrl;
    setLabLoading(true);
    setLabError(null);
    try {
      const res = await runLabSimulate(payload, ctrl.signal);
      if (!ctrl.signal.aborted) setLabData(res);
    } catch (err) {
      if (!ctrl.signal.aborted && (err as Error).name !== "AbortError") {
        setLabError((err as Error).message);
      }
    } finally {
      if (labAbortRef.current === ctrl) setLabLoading(false);
    }
  }, []);

  const handleSecurityAudit = useCallback(async (payload: Record<string, unknown>) => {
    secAbortRef.current?.abort();
    const ctrl = new AbortController();
    secAbortRef.current = ctrl;
    setSecLoading(true);
    setSecError(null);
    try {
      const res = await runSecurityAudit(payload, ctrl.signal);
      if (!ctrl.signal.aborted) setSecData(res);
    } catch (err) {
      if (!ctrl.signal.aborted && (err as Error).name !== "AbortError") {
        setSecError((err as Error).message);
      }
    } finally {
      if (secAbortRef.current === ctrl) setSecLoading(false);
    }
  }, []);

  const handleBenchmarks = useCallback(async () => {
    benchAbortRef.current?.abort();
    const ctrl = new AbortController();
    benchAbortRef.current = ctrl;
    setBenchLoading(true);
    setBenchError(null);
    try {
      const res = await fetchBenchmarks(ctrl.signal);
      if (!ctrl.signal.aborted) setBenchData(res);
    } catch (err) {
      if (!ctrl.signal.aborted && (err as Error).name !== "AbortError") {
        setBenchError((err as Error).message);
      }
    } finally {
      if (benchAbortRef.current === ctrl) setBenchLoading(false);
    }
  }, []);

  useEffect(() => {
    const ctrl = new AbortController();
    fetchMeta(ctrl.signal).then(setMeta).catch(() => {});
    fetchPresets(ctrl.signal)
      .then((res) => {
        if (ctrl.signal.aborted) return;
        setPresets(res.presets);
        const initialId = res.presets[1]?.preset_id ?? res.presets[0]?.preset_id;
        if (initialId) {
          void loadPresetInspect(initialId);
        }
      })
      .catch((err) => {
        if (!ctrl.signal.aborted && (err as Error).name !== "AbortError") {
          setInspectError((err as Error).message);
        }
      });
    return () => ctrl.abort();
  }, [loadPresetInspect]);

  useEffect(() => {
    if (activeTab === "lab" && !labData && !labLoading && !labError) {
      void handleLabSimulate({});
    } else if (activeTab === "security" && !secData && !secLoading && !secError) {
      void handleSecurityAudit({
        payload_text: '{"topic":"ai.vision","frame":42,"ok":true}',
        log_text: buildDemoSecretLog(),
        idempotency_key: null,
        record_replay: false,
      });
    } else if (activeTab === "benchmarks" && !benchData && !benchLoading && !benchError) {
      void handleBenchmarks();
    }
  }, [activeTab, benchData, benchLoading, benchError, handleBenchmarks, handleLabSimulate, handleSecurityAudit, labData, labLoading, labError, secData, secLoading, secError]);

  useEffect(() => () => {
    inspectAbortRef.current?.abort();
    labAbortRef.current?.abort();
    secAbortRef.current?.abort();
    benchAbortRef.current?.abort();
  }, []);

  return (
    <div className="app-shell">
      <HeaderBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        theme={theme}
        onToggleTheme={handleToggleTheme}
        hardwareTarget={meta?.hardware_target ?? "Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64)"}
      />

      <main className="main-content">
        <PipelineStrip />

        {activeTab === "inspect" && (
          <InspectTab
            presets={presets}
            selectedPresetId={selectedPresetId}
            onSelectPreset={(id) => void loadPresetInspect(id)}
            onRunCustom={(payload) => void handleCustomInspect(payload)}
            result={inspectData}
            loading={inspectLoading}
            error={inspectError}
          />
        )}

        {activeTab === "lab" && (
          <LabTab
            data={labData}
            loading={labLoading}
            error={labError}
            onSimulate={(payload) => void handleLabSimulate(payload)}
          />
        )}

        {activeTab === "security" && (
          <SecurityTab
            data={secData}
            loading={secLoading}
            error={secError}
            onAudit={(payload) => void handleSecurityAudit(payload)}
          />
        )}

        {activeTab === "benchmarks" && (
          <BenchmarksTab data={benchData} loading={benchLoading} error={benchError} onRetry={() => void handleBenchmarks()} />
        )}

        <footer className="footer-note">
          <span>
            Upstream pinned: jfhbrook/pyee ({meta ? `${meta.upstream.file_count} files, ${meta.upstream.license}` : "MIT"})
          </span>
          <span>100% CPU-local Edge AI Event Bus</span>
        </footer>
      </main>
    </div>
  );
}

export default App;
