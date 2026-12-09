import { Cpu, Moon, Sun } from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useRef } from "react";
import type { KeyboardEvent } from "react";

export type TabKey = "inspect" | "lab" | "security" | "benchmarks";

const TABS: { key: TabKey; label: string }[] = [
  { key: "inspect", label: "Inspect" },
  { key: "lab", label: "Lab" },
  { key: "security", label: "Security" },
  { key: "benchmarks", label: "Benchmarks" },
];

interface HeaderBarProps {
  activeTab: TabKey;
  onSelectTab: (tab: TabKey) => void;
  theme: "light" | "dark";
  onToggleTheme: () => void;
  hardwareTarget: string;
}

export function HeaderBar({ activeTab, onSelectTab, theme, onToggleTheme, hardwareTarget }: HeaderBarProps) {
  const navRef = useRef<HTMLDivElement | null>(null);
  const tabRefs = useRef<Record<TabKey, HTMLButtonElement | null>>({
    inspect: null,
    lab: null,
    security: null,
    benchmarks: null,
  });

  const syncGlider = useCallback(() => {
    const container = navRef.current;
    const activeBtn = tabRefs.current[activeTab];
    if (!container || !activeBtn) return;
    container.style.setProperty("--glider-x", `${activeBtn.offsetLeft}px`);
    container.style.setProperty("--glider-w", `${activeBtn.offsetWidth}px`);
  }, [activeTab]);

  useLayoutEffect(() => {
    syncGlider();
  }, [syncGlider]);

  useEffect(() => {
    const container = navRef.current;
    if (!container) return;
    const onResize = () => syncGlider();
    window.addEventListener("resize", onResize);
    const observer = typeof ResizeObserver !== "undefined" ? new ResizeObserver(onResize) : null;
    observer?.observe(container);
    return () => {
      window.removeEventListener("resize", onResize);
      observer?.disconnect();
    };
  }, [syncGlider]);

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const idx = TABS.findIndex((t) => t.key === activeTab);
    if (idx < 0) return;
    let nextIdx: number | null = null;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % TABS.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + TABS.length) % TABS.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = TABS.length - 1;
    if (nextIdx !== null) {
      e.preventDefault();
      const target = TABS[nextIdx];
      onSelectTab(target.key);
      tabRefs.current[target.key]?.focus();
    }
  };

  return (
    <header className="top-bar">
      <div className="top-bar-inner">
        <div className="brand-wrap">
          <div className="brand-mark" aria-hidden="true">
            <Cpu size={16} />
          </div>
          <div>
            <h1 className="brand-title">pyee-pi-event-bus</h1>
            <div className="brand-sub">{hardwareTarget}</div>
          </div>
        </div>

        <div
          ref={navRef}
          className="segmented-control"
          role="tablist"
          aria-label="Console views"
          onKeyDown={handleKeyDown}
        >
          <div className="tab-glider" aria-hidden="true" />
          {TABS.map((tab) => {
            const selected = tab.key === activeTab;
            return (
              <button
                key={tab.key}
                ref={(el) => {
                  tabRefs.current[tab.key] = el;
                }}
                type="button"
                role="tab"
                aria-selected={selected}
                tabIndex={selected ? 0 : -1}
                className="seg-tab"
                onClick={() => onSelectTab(tab.key)}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <div className="header-actions">
          <button
            type="button"
            className="icon-btn"
            aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
            onClick={onToggleTheme}
            title={theme === "dark" ? "Light appearance" : "Dark appearance"}
          >
            {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
          </button>
        </div>
      </div>
    </header>
  );
}
