import { useEffect, useState, type FormEvent } from "react";
import { api, type Policy, type SimulateResult } from "../api";

type TargetMode = "active" | "policy" | "cedar";

export function SimulatorView() {
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [targetMode, setTargetMode] = useState<TargetMode>("active");
  const [selectedPolicyId, setSelectedPolicyId] = useState("");
  const [rawCedar, setRawCedar] = useState(
    `permit(\n  principal == Agent::"support-bot",\n  action == Action::"process_refund",\n  resource == Tool::"orders/process_refund"\n) when {\n  context.amount.lessThanOrEqual(decimal("500.00"))\n};`,
  );

  const [principal, setPrincipal] = useState('Agent::"support-bot"');
  const [action, setAction] = useState('Action::"process_refund"');
  const [resource, setResource] = useState('Tool::"orders/process_refund"');
  const [contextJson, setContextJson] = useState('{\n  "amount": 250.0,\n  "order_id": "ord_123"\n}');

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<SimulateResult | null>(null);

  useEffect(() => {
    api
      .listPolicies()
      .then((list) => {
        setPolicies(list);
        if (list[0]) setSelectedPolicyId(list[0].id);
      })
      .catch(() => {});
  }, []);

  async function handleRun(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);

    let parsedContext: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(contextJson);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Context must be a JSON object.");
      }
      parsedContext = parsed as Record<string, unknown>;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid context JSON.");
      setBusy(false);
      return;
    }

    try {
      const res = await api.simulate({
        principal,
        action,
        resource,
        context: parsedContext,
        policy_ids: targetMode === "policy" && selectedPolicyId ? [selectedPolicyId] : undefined,
        cedar_text: targetMode === "cedar" ? rawCedar : undefined,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-base font-semibold text-zinc-100">Policy Simulator</h1>
          <p className="text-xs text-zinc-400">
            Dry-run evaluation via POST /simulate. Never writes to the decision audit log.
          </p>
        </div>
        <span className="rounded border border-zinc-800 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-400">
          Audit-isolated dry run
        </span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <form
          onSubmit={(e) => void handleRun(e)}
          className="lg:col-span-7 rounded-lg border border-zinc-800 bg-zinc-900/40 p-4 space-y-4"
        >
          <div className="flex items-center gap-2 text-xs">
            {(
              [
                ["active", "Active Policies"],
                ["policy", "Specific Policy"],
                ["cedar", "Raw Cedar Text"],
              ] as Array<[TargetMode, string]>
            ).map(([mode, label]) => (
              <button
                key={mode}
                type="button"
                onClick={() => setTargetMode(mode)}
                className={`px-2.5 py-1 rounded border text-xs font-medium cursor-pointer ${
                  targetMode === mode
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                    : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {targetMode === "policy" && (
            <select
              value={selectedPolicyId}
              onChange={(e) => setSelectedPolicyId(e.target.value)}
              className="w-full rounded-md border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
            >
              {policies.length === 0 && <option value="">No policies available</option>}
              {policies.map((p) => (
                <option key={p.id} value={p.id}>
                  [{p.status}] {p.name} ({p.id})
                </option>
              ))}
            </select>
          )}

          {targetMode === "cedar" && (
            <textarea
              rows={6}
              spellCheck={false}
              value={rawCedar}
              onChange={(e) => setRawCedar(e.target.value)}
              className="w-full rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 focus:outline-none focus:border-zinc-600"
            />
          )}

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="space-y-1">
              <span className="block text-[11px] uppercase tracking-wider text-zinc-400">Principal</span>
              <input
                type="text"
                value={principal}
                onChange={(e) => setPrincipal(e.target.value)}
                className="w-full rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100"
              />
            </label>
            <label className="space-y-1">
              <span className="block text-[11px] uppercase tracking-wider text-zinc-400">Action</span>
              <input
                type="text"
                value={action}
                onChange={(e) => setAction(e.target.value)}
                className="w-full rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100"
              />
            </label>
            <label className="space-y-1">
              <span className="block text-[11px] uppercase tracking-wider text-zinc-400">Resource</span>
              <input
                type="text"
                value={resource}
                onChange={(e) => setResource(e.target.value)}
                className="w-full rounded-md border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100"
              />
            </label>
          </div>

          <label className="block space-y-1">
            <span className="block text-[11px] uppercase tracking-wider text-zinc-400">
              Tool Context (JSON)
            </span>
            <textarea
              rows={5}
              spellCheck={false}
              value={contextJson}
              onChange={(e) => setContextJson(e.target.value)}
              className="w-full rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 focus:outline-none focus:border-zinc-600"
            />
          </label>

          <button
            type="submit"
            disabled={busy}
            className="px-4 py-2 rounded-md text-xs font-medium bg-emerald-500 hover:bg-emerald-400 text-zinc-950 disabled:opacity-50 cursor-pointer"
          >
            {busy ? "Evaluating..." : "Run Simulation"}
          </button>
        </form>

        <section className="lg:col-span-5 rounded-lg border border-zinc-800 bg-zinc-900/40 p-4 space-y-3">
          <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
            Simulation Verdict
          </div>

          {error && (
            <div className="rounded-md border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
              {error}
            </div>
          )}

          {!result && !error && (
            <div className="py-12 text-center text-xs text-zinc-500">
              Run a simulation to inspect the deterministic Cedar verdict and latency.
            </div>
          )}

          {result && (
            <div className="space-y-3">
              <div
                className={`rounded-md border p-4 flex items-center justify-between ${
                  result.allowed
                    ? "border-emerald-500/40 bg-emerald-500/10"
                    : "border-rose-500/40 bg-rose-500/10"
                }`}
              >
                <span
                  className={`text-lg font-bold tracking-tight ${
                    result.allowed ? "text-emerald-300" : "text-rose-300"
                  }`}
                >
                  {result.verdict}
                </span>
                <span className="font-mono text-xs tabular-nums text-zinc-300">
                  {result.latency_ms.toFixed(3)} ms
                </span>
              </div>

              <div className="space-y-1 text-xs">
                <div className="text-zinc-400">Matched Policies</div>
                <div className="font-mono text-zinc-200 bg-zinc-950 border border-zinc-800 rounded p-2">
                  {result.matched_policy_ids.length > 0
                    ? result.matched_policy_ids.join(", ")
                    : "None (default-deny)"}
                </div>
              </div>

              {result.errors.length > 0 && (
                <div className="space-y-1 text-xs">
                  <div className="text-rose-300">Diagnostics</div>
                  <div className="font-mono text-[11px] text-rose-200 bg-rose-500/10 border border-rose-500/30 rounded p-2 space-y-1">
                    {result.errors.map((e, i) => (
                      <div key={i}>{e}</div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

