import { useEffect, useState } from "react";
import { api } from "./api";
import { AuditLogView } from "./components/AuditLogView";
import { PoliciesView } from "./components/PoliciesView";
import { SimulatorView } from "./components/SimulatorView";

type TabId = "policies" | "simulator" | "audit";

const TABS: Array<{ id: TabId; label: string }> = [
  { id: "policies", label: "Policies" },
  { id: "simulator", label: "Simulator" },
  { id: "audit", label: "Audit Log" },
];

export function App() {
  const [tab, setTab] = useState<TabId>("policies");
  const [healthy, setHealthy] = useState<boolean | null>(null);

  useEffect(() => {
    let active = true;
    const check = () => {
      api
        .health()
        .then(() => active && setHealthy(true))
        .catch(() => active && setHealthy(false));
    };
    check();
    const timer = window.setInterval(check, 10_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  return (
    <div className="min-h-screen flex flex-col bg-zinc-950 text-zinc-100">
      <header className="border-b border-zinc-800 bg-zinc-950/90 backdrop-blur sticky top-0 z-10">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-6">
            <div className="flex items-center gap-2.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-emerald-400" />
              <span className="text-sm font-semibold tracking-tight text-zinc-100">
                Agentic Governance
              </span>
              <span className="text-xs text-zinc-500 hidden sm:inline">Cedar Policy Studio</span>
            </div>

            <nav className="flex items-center gap-1" aria-label="Studio views">
              {TABS.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setTab(t.id)}
                  className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                    tab === t.id
                      ? "bg-zinc-800 text-zinc-100"
                      : "text-zinc-400 hover:text-zinc-200 hover:bg-zinc-900"
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </nav>
          </div>

          <div className="flex items-center gap-2 text-xs">
            <span
              className={`h-2 w-2 rounded-full ${
                healthy === true
                  ? "bg-emerald-400"
                  : healthy === false
                    ? "bg-rose-500"
                    : "bg-zinc-600"
              }`}
            />
            <span className="text-zinc-400">
              {healthy === true ? "API connected" : healthy === false ? "API offline" : "Checking API"}
            </span>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6">
        {tab === "policies" && <PoliciesView />}
        {tab === "simulator" && <SimulatorView />}
        {tab === "audit" && <AuditLogView />}
      </main>
    </div>
  );
}

