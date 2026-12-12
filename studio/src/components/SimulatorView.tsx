import { useEffect, useMemo, useState, type FormEvent } from "react";
import { api, type Policy, type PolicyStatus, type SimulateResult, type Verdict } from "../api";

type TargetMode = "active" | "policy" | "cedar";

interface DemoPreset {
  id: string;
  label: string;
  policyId: string;
  policyName: string;
  policyStatus: PolicyStatus;
  expectedVerdict: Verdict | null;
  principal: string;
  action: string;
  resource: string;
  context: Record<string, unknown>;
}

function fallbackPresetFromPolicy(policy: Policy): DemoPreset {
  const principal = policy.cedar_text.match(/Agent::"([^"]+)"/)?.[1] ?? "support-bot";
  const action = policy.cedar_text.match(/Action::"([^"]+)"/)?.[1] ?? "process_refund";
  const resource = policy.cedar_text.match(/Tool::"([^"]+)"/)?.[1] ?? "orders/process_refund";
  return {
    id: `fallback-${policy.id}`,
    label: `Sample call for ${policy.name}`,
    policyId: policy.id,
    policyName: policy.name,
    policyStatus: policy.status,
    expectedVerdict: null,
    principal: `Agent::"${principal}"`,
    action: `Action::"${action}"`,
    resource: `Tool::"${resource}"`,
    context: {},
  };
}

export function SimulatorView() {
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [presets, setPresets] = useState<DemoPreset[]>([]);
  const [activePresetId, setActivePresetId] = useState<string | null>(null);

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
    let cancelled = false;
    async function load() {
      try {
        const list = await api.listPolicies();
        if (cancelled) return;
        setPolicies(list);
        if (list[0]) setSelectedPolicyId(list[0].id);

        const allTests = await Promise.all(
          list.map(async (pol) => {
            const tests = await api.listPolicyTests(pol.id).catch(() => []);
            if (tests.length === 0) return [fallbackPresetFromPolicy(pol)];
            return tests.map(
              (t): DemoPreset => ({
                id: t.id,
                label: t.description || `${t.expected_verdict} ${t.action}`,
                policyId: pol.id,
                policyName: pol.name,
                policyStatus: pol.status,
                expectedVerdict: t.expected_verdict,
                principal: t.principal,
                action: t.action,
                resource: t.resource,
                context: t.context,
              }),
            );
          }),
        );
        if (!cancelled) {
          setPresets(allTests.flat());
        }
      } catch {
        // Ignore initial load error; user can still simulate raw Cedar
      }
    }
    void load();
    return () => {
      cancelled = true;
    };
  }, []);

  const visiblePresets = useMemo(() => {
    if (targetMode === "policy" && selectedPolicyId) {
      return presets.filter((p) => p.policyId === selectedPolicyId);
    }
    if (targetMode === "active") {
      const activeOnly = presets.filter((p) => p.policyStatus === "ACTIVE");
      return activeOnly.length > 0 ? activeOnly : presets;
    }
    return presets;
  }, [presets, targetMode, selectedPolicyId]);

  async function executeSimulation(params: {
    principal: string;
    action: string;
    resource: string;
    context: Record<string, unknown>;
    mode: TargetMode;
    policyId: string;
    cedar: string;
  }) {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const res = await api.simulate({
        principal: params.principal,
        action: params.action,
        resource: params.resource,
        context: params.context,
        policy_ids: params.mode === "policy" && params.policyId ? [params.policyId] : undefined,
        cedar_text: params.mode === "cedar" ? params.cedar : undefined,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRun(e: FormEvent) {
    e.preventDefault();
    let parsedContext: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(contextJson);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Context must be a JSON object.");
      }
      parsedContext = parsed as Record<string, unknown>;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid context JSON.");
      return;
    }

    await executeSimulation({
      principal,
      action,
      resource,
      context: parsedContext,
      mode: targetMode,
      policyId: selectedPolicyId,
      cedar: rawCedar,
    });
  }

  function handleSelectPreset(preset: DemoPreset) {
    setActivePresetId(preset.id);
    setPrincipal(preset.principal);
    setAction(preset.action);
    setResource(preset.resource);
    setContextJson(JSON.stringify(preset.context, null, 2));

    let nextMode = targetMode;
    if (targetMode === "active" && preset.policyStatus !== "ACTIVE") {
      nextMode = "policy";
      setTargetMode("policy");
    }
    setSelectedPolicyId(preset.policyId);

    const matchedPol = policies.find((p) => p.id === preset.policyId);
    const nextCedar = matchedPol ? matchedPol.cedar_text : rawCedar;
    if (nextMode === "cedar" && matchedPol) {
      setRawCedar(matchedPol.cedar_text);
    }

    void executeSimulation({
      principal: preset.principal,
      action: preset.action,
      resource: preset.resource,
      context: preset.context,
      mode: nextMode,
      policyId: preset.policyId,
      cedar: nextCedar,
    });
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

      {visiblePresets.length > 0 && (
        <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3 space-y-2">
          <div className="flex items-center justify-between text-[11px] uppercase tracking-wider text-zinc-400">
            <span>Demo Scenarios (from generated policies)</span>
            <span className="normal-case text-zinc-500">Click to load & simulate</span>
          </div>
          <div className="flex flex-wrap gap-2">
            {visiblePresets.map((preset) => (
              <button
                key={preset.id}
                type="button"
                disabled={busy}
                onClick={() => handleSelectPreset(preset)}
                className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs transition-colors cursor-pointer disabled:opacity-50 ${
                  activePresetId === preset.id
                    ? "border-emerald-500/50 bg-emerald-500/15 text-zinc-100"
                    : "border-zinc-800 bg-zinc-950 hover:bg-zinc-900 text-zinc-300"
                }`}
              >
                {preset.expectedVerdict && (
                  <span
                    className={`rounded px-1 py-0.5 text-[10px] font-semibold ${
                      preset.expectedVerdict === "ALLOW"
                        ? "bg-emerald-500/20 text-emerald-300"
                        : "bg-rose-500/20 text-rose-300"
                    }`}
                  >
                    {preset.expectedVerdict}
                  </span>
                )}
                <span className="truncate max-w-[240px]">{preset.label}</span>
                {targetMode !== "policy" && (
                  <span className="text-[10px] text-zinc-500">· {preset.policyName}</span>
                )}
              </button>
            ))}
          </div>
        </div>
      )}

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
              Pick a demo scenario above or run a custom simulation to inspect the Cedar verdict.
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

              {result.explanation && (
                <div className="space-y-1 text-xs">
                  <div className="text-zinc-400">Explanation</div>
                  <div className="text-zinc-200 bg-zinc-950 border border-zinc-800 rounded p-2 leading-relaxed">
                    {result.explanation}
                  </div>
                </div>
              )}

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
