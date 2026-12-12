import { useCallback, useEffect, useMemo, useState } from "react";
import { api, type DecisionMode, type DecisionRecord, type Verdict } from "../api";

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

export function AuditLogView() {
  const [decisions, setDecisions] = useState<DecisionRecord[]>([]);
  const [verdictFilter, setVerdictFilter] = useState<Verdict | "">("");
  const [modeFilter, setModeFilter] = useState<DecisionMode | "">("");
  const [toolFilter, setToolFilter] = useState("");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDecisions = useCallback(async () => {
    try {
      const list = await api.listDecisions({
        verdict: verdictFilter || undefined,
        mode: modeFilter || undefined,
        tool: toolFilter.trim() || undefined,
        limit: 200,
      });
      setDecisions(list);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [verdictFilter, modeFilter, toolFilter]);

  useEffect(() => {
    void loadDecisions();
    if (!autoRefresh) return;
    const timer = window.setInterval(() => void loadDecisions(), 2500);
    return () => window.clearInterval(timer);
  }, [loadDecisions, autoRefresh]);

  const stats = useMemo(() => {
    const allow = decisions.filter((d) => d.verdict === "ALLOW").length;
    const deny = decisions.length - allow;
    const latencies = decisions.map((d) => d.latency_ms).sort((a, b) => a - b);
    return {
      total: decisions.length,
      allow,
      deny,
      p50: percentile(latencies, 50),
      p99: percentile(latencies, 99),
    };
  }, [decisions]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-base font-semibold text-zinc-100">Decision Audit Log</h1>
          <p className="text-xs text-zinc-400">
            Append-only runtime authorization decisions from POST /validate.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <label className="flex items-center gap-1.5 text-xs text-zinc-400 cursor-pointer">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="accent-emerald-500"
            />
            Live (2.5s)
          </label>
          <button
            type="button"
            onClick={() => void loadDecisions()}
            className="px-2.5 py-1 rounded border border-zinc-700 bg-zinc-900 hover:bg-zinc-800 text-xs text-zinc-200 cursor-pointer"
          >
            Refresh
          </button>
        </div>
      </div>

      {/* Metrics strip */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3">
          <div className="text-[11px] uppercase tracking-wider text-zinc-400">Total</div>
          <div className="mt-1 text-lg font-semibold tabular-nums text-zinc-100">{stats.total}</div>
        </div>
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3">
          <div className="text-[11px] uppercase tracking-wider text-zinc-400">Allowed</div>
          <div className="mt-1 text-lg font-semibold tabular-nums text-emerald-300">{stats.allow}</div>
        </div>
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3">
          <div className="text-[11px] uppercase tracking-wider text-zinc-400">Denied</div>
          <div className="mt-1 text-lg font-semibold tabular-nums text-rose-300">{stats.deny}</div>
        </div>
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3">
          <div className="text-[11px] uppercase tracking-wider text-zinc-400">p50 Latency</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-zinc-100">
            {stats.p50.toFixed(2)} ms
          </div>
        </div>
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3">
          <div className="text-[11px] uppercase tracking-wider text-zinc-400">p99 Latency</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-zinc-100">
            {stats.p99.toFixed(2)} ms
          </div>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2">
        <select
          value={verdictFilter}
          onChange={(e) => setVerdictFilter(e.target.value as Verdict | "")}
          className="rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-200"
        >
          <option value="">All Verdicts</option>
          <option value="ALLOW">ALLOW</option>
          <option value="DENY">DENY</option>
        </select>

        <select
          value={modeFilter}
          onChange={(e) => setModeFilter(e.target.value as DecisionMode | "")}
          className="rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-200"
        >
          <option value="">All Modes</option>
          <option value="enforce">enforce</option>
          <option value="shadow">shadow</option>
        </select>

        <input
          type="text"
          placeholder='Filter tool (e.g. Action::"process_refund")'
          value={toolFilter}
          onChange={(e) => setToolFilter(e.target.value)}
          className="rounded-md border border-zinc-800 bg-zinc-900 px-3 py-1.5 font-mono text-xs text-zinc-100 placeholder:text-zinc-500 min-w-[260px]"
        />
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      {/* Table */}
      <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-zinc-800 text-[11px] uppercase tracking-wider text-zinc-400">
              <th className="px-3 py-2 font-medium">Timestamp</th>
              <th className="px-3 py-2 font-medium">Verdict</th>
              <th className="px-3 py-2 font-medium">Mode</th>
              <th className="px-3 py-2 font-medium">Principal</th>
              <th className="px-3 py-2 font-medium">Tool</th>
              <th className="px-3 py-2 font-medium">Arguments</th>
              <th className="px-3 py-2 font-medium">Policies</th>
              <th className="px-3 py-2 font-medium">Explanation</th>
              <th className="px-3 py-2 font-medium text-right">Latency</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/70">
            {decisions.length === 0 && (
              <tr>
                <td colSpan={9} className="px-3 py-10 text-center text-zinc-500">
                  No decisions recorded yet.
                </td>
              </tr>
            )}
            {decisions.map((d) => (
              <tr key={d.id} className="hover:bg-zinc-900/70">
                <td className="px-3 py-2 font-mono text-[11px] text-zinc-400 whitespace-nowrap">
                  {new Date(d.timestamp).toLocaleTimeString()}
                </td>
                <td className="px-3 py-2">
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                      d.verdict === "ALLOW"
                        ? "bg-emerald-500/15 text-emerald-300"
                        : "bg-rose-500/15 text-rose-300"
                    }`}
                  >
                    {d.verdict}
                  </span>
                </td>
                <td className="px-3 py-2 font-mono text-[11px] text-zinc-400">{d.mode}</td>
                <td className="px-3 py-2 font-mono text-[11px] text-zinc-200 whitespace-nowrap">
                  {d.principal}
                </td>
                <td className="px-3 py-2 font-mono text-[11px] text-zinc-200 whitespace-nowrap">
                  {d.tool}
                </td>
                <td className="px-3 py-2 font-mono text-[11px] text-zinc-400 max-w-[260px] truncate">
                  {JSON.stringify(d.arguments)}
                </td>
                <td className="px-3 py-2 font-mono text-[11px] text-zinc-400 whitespace-nowrap">
                  {d.matched_policy_ids.length > 0 ? d.matched_policy_ids.join(", ") : "—"}
                </td>
                <td
                  title={d.explanation || undefined}
                  className="px-3 py-2 text-[11px] text-zinc-300 max-w-[320px] truncate"
                >
                  {d.explanation || "—"}
                </td>
                <td className="px-3 py-2 font-mono text-[11px] tabular-nums text-right text-zinc-300 whitespace-nowrap">
                  {d.latency_ms.toFixed(2)} ms
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

