import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type Policy, type PolicyStatus, type PolicyTest, type VerifyResult } from "../api";

const STATUS_BADGE: Record<PolicyStatus, string> = {
  DRAFT: "bg-zinc-800 text-zinc-300 border-zinc-700",
  VERIFIED: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  ACTIVE: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
};

const STARTER_CEDAR = `permit(
  principal == Agent::"support-bot",
  action == Action::"process_refund",
  resource == Tool::"orders/process_refund"
) when {
  context.amount.lessThanOrEqual(decimal("500.00"))
};`;

export function PoliciesView() {
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [tests, setTests] = useState<PolicyTest[]>([]);
  const [verifyResult, setVerifyResult] = useState<VerifyResult | null>(null);

  const [name, setName] = useState("");
  const [cedarText, setCedarText] = useState("");
  const [sourceDoc, setSourceDoc] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Extractor drawer state
  const [showExtractor, setShowExtractor] = useState(false);
  const [extractName, setExtractName] = useState("");
  const [extractText, setExtractText] = useState("");
  const [extractFile, setExtractFile] = useState<File | null>(null);

  const loadPolicies = useCallback(async (selectAfter?: string) => {
    try {
      const list = await api.listPolicies();
      setPolicies(list);
      const targetId = selectAfter ?? selectedId ?? list[0]?.id ?? null;
      if (targetId && list.some((p) => p.id === targetId)) {
        setSelectedId(targetId);
      } else {
        setSelectedId(list[0]?.id ?? null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [selectedId]);

  useEffect(() => {
    void loadPolicies();
  }, []);

  const selected = policies.find((p) => p.id === selectedId) ?? null;

  useEffect(() => {
    if (!selected) {
      setName("");
      setCedarText("");
      setSourceDoc("");
      setTests([]);
      setVerifyResult(null);
      return;
    }
    setName(selected.name);
    setCedarText(selected.cedar_text);
    setSourceDoc(selected.source_doc);
    setVerifyResult(null);
    api
      .listPolicyTests(selected.id)
      .then(setTests)
      .catch(() => setTests([]));
  }, [selected?.id, selected?.updated_at]);

  async function handleCreateNew() {
    setBusy(true);
    setError(null);
    try {
      const created = await api.createPolicy({
        name: "New Policy",
        cedar_text: STARTER_CEDAR,
        source_doc: "",
      });
      await loadPolicies(created.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleSave() {
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      await api.updatePolicy(selected.id, {
        name,
        cedar_text: cedarText,
        source_doc: sourceDoc,
      });
      setVerifyResult(null);
      await loadPolicies(selected.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleVerify() {
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.verifyPolicy(selected.id);
      setVerifyResult(res);
      await loadPolicies(selected.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleActive() {
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      if (selected.status === "ACTIVE") {
        await api.deactivatePolicy(selected.id);
      } else {
        await api.activatePolicy(selected.id);
      }
      await loadPolicies(selected.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete() {
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      await api.deletePolicy(selected.id);
      await loadPolicies();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleExtract(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const result = extractFile
        ? await api.extractFromFile(extractFile, extractName || undefined)
        : await api.extractFromText({
            name: extractName.trim() || undefined,
            document_text: extractText,
          });
      setShowExtractor(false);
      setExtractName("");
      setExtractText("");
      setExtractFile(null);
      await loadPolicies(result.policy.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const isDirty =
    selected !== null &&
    (name !== selected.name || cedarText !== selected.cedar_text || sourceDoc !== selected.source_doc);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-base font-semibold text-zinc-100">Policies & Extractor</h1>
          <p className="text-xs text-zinc-400">
            Author or extract Cedar policies. Lifecycle enforced: DRAFT → VERIFIED → ACTIVE.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setShowExtractor((v) => !v)}
            className="px-3 py-1.5 rounded-md text-xs font-medium border border-zinc-700 bg-zinc-900 hover:bg-zinc-800 text-zinc-200 cursor-pointer"
          >
            {showExtractor ? "Close Extractor" : "Extract from Doc / PDF"}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleCreateNew()}
            className="px-3 py-1.5 rounded-md text-xs font-medium bg-emerald-500 hover:bg-emerald-400 text-zinc-950 disabled:opacity-50 cursor-pointer"
          >
            + New Policy
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      {showExtractor && (
        <form
          onSubmit={(e) => void handleExtract(e)}
          className="rounded-lg border border-zinc-800 bg-zinc-900/70 p-4 space-y-3"
        >
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
              Plain-English / PDF Policy Extractor (POST /extract)
            </h2>
            <span className="text-[11px] text-zinc-500">Requires OPENROUTER_API_KEY on backend</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <input
              type="text"
              placeholder="Optional policy name"
              value={extractName}
              onChange={(e) => setExtractName(e.target.value)}
              className="rounded-md border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-zinc-600"
            />
            <input
              type="file"
              accept=".md,.txt,.pdf,application/pdf,text/markdown,text/plain"
              onChange={(e) => setExtractFile(e.target.files?.[0] ?? null)}
              className="rounded-md border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-300 file:mr-3 file:border-0 file:bg-zinc-800 file:px-2 file:py-0.5 file:text-xs file:text-zinc-200"
            />
          </div>
          {!extractFile && (
            <textarea
              rows={4}
              required
              placeholder="Paste plain-English or Markdown policy text (e.g., Support bots may refund up to $500 per order and may never delete orders)..."
              value={extractText}
              onChange={(e) => setExtractText(e.target.value)}
              className="w-full rounded-md border border-zinc-800 bg-zinc-950 p-3 text-xs text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-zinc-600"
            />
          )}
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={busy || (!extractFile && !extractText.trim())}
              className="px-3 py-1.5 rounded-md text-xs font-medium bg-emerald-500 hover:bg-emerald-400 text-zinc-950 disabled:opacity-50 cursor-pointer"
            >
              {busy ? "Extracting..." : "Compile to Draft Cedar + Tests"}
            </button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Policy list */}
        <aside className="lg:col-span-4 rounded-lg border border-zinc-800 bg-zinc-900/40 overflow-hidden">
          <div className="px-3 py-2 border-b border-zinc-800 text-[11px] font-medium uppercase tracking-wider text-zinc-400 flex justify-between">
            <span>Policies</span>
            <span className="tabular-nums">{policies.length}</span>
          </div>
          <ul className="divide-y divide-zinc-800/70 max-h-[620px] overflow-y-auto">
            {policies.length === 0 && (
              <li className="p-4 text-xs text-zinc-500">
                No policies yet. Create one or extract from a document.
              </li>
            )}
            {policies.map((p) => (
              <li key={p.id}>
                <button
                  type="button"
                  onClick={() => setSelectedId(p.id)}
                  className={`w-full text-left px-3 py-2.5 transition-colors cursor-pointer ${
                    p.id === selectedId ? "bg-zinc-800/80" : "hover:bg-zinc-900/80"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-zinc-100 truncate">{p.name}</span>
                    <span
                      className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${STATUS_BADGE[p.status]}`}
                    >
                      {p.status}
                    </span>
                  </div>
                  <div className="mt-1 text-[11px] font-mono text-zinc-500 truncate">{p.id}</div>
                </button>
              </li>
            ))}
          </ul>
        </aside>

        {/* Policy editor & verification diagnostics */}
        <section className="lg:col-span-8 rounded-lg border border-zinc-800 bg-zinc-900/40 p-4 space-y-4">
          {!selected ? (
            <div className="py-16 text-center text-xs text-zinc-500">
              Select a policy to edit, verify, or activate.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-zinc-800">
                <div className="flex items-center gap-2 min-w-0 flex-1">
                  <input
                    type="text"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    className="bg-zinc-950 border border-zinc-800 rounded px-2.5 py-1 text-sm font-medium text-zinc-100 flex-1 min-w-[160px] focus:outline-none focus:border-zinc-600"
                  />
                  <span
                    className={`rounded border px-2 py-0.5 text-[11px] font-semibold ${STATUS_BADGE[selected.status]}`}
                  >
                    {selected.status}
                  </span>
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={busy || !isDirty}
                    onClick={() => void handleSave()}
                    className="px-2.5 py-1 rounded text-xs font-medium border border-zinc-700 bg-zinc-900 hover:bg-zinc-800 text-zinc-200 disabled:opacity-40 cursor-pointer"
                  >
                    Save
                  </button>
                  <button
                    type="button"
                    disabled={busy || isDirty}
                    onClick={() => void handleVerify()}
                    title={isDirty ? "Save edits before verifying" : "Run syntax, schema, conflict, and test checks"}
                    className="px-2.5 py-1 rounded text-xs font-medium border border-amber-500/40 bg-amber-500/15 hover:bg-amber-500/25 text-amber-200 disabled:opacity-40 cursor-pointer"
                  >
                    Verify
                  </button>
                  <button
                    type="button"
                    disabled={busy || isDirty || selected.status === "DRAFT"}
                    onClick={() => void handleToggleActive()}
                    className={`px-2.5 py-1 rounded text-xs font-medium disabled:opacity-40 cursor-pointer ${
                      selected.status === "ACTIVE"
                        ? "border border-zinc-700 bg-zinc-800 hover:bg-zinc-700 text-zinc-200"
                        : "bg-emerald-500 hover:bg-emerald-400 text-zinc-950"
                    }`}
                  >
                    {selected.status === "ACTIVE" ? "Deactivate" : "Activate"}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleDelete()}
                    className="px-2.5 py-1 rounded text-xs font-medium border border-rose-500/30 bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 disabled:opacity-40 cursor-pointer"
                  >
                    Delete
                  </button>
                </div>
              </div>

              <div className="space-y-1.5">
                <label className="block text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                  Cedar Policy
                </label>
                <textarea
                  rows={10}
                  spellCheck={false}
                  value={cedarText}
                  onChange={(e) => setCedarText(e.target.value)}
                  className="w-full rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs leading-relaxed text-zinc-100 focus:outline-none focus:border-zinc-600"
                />
                {isDirty && (
                  <p className="text-[11px] text-amber-300">
                    Unsaved changes. Saving Cedar edits resets status to DRAFT.
                  </p>
                )}
              </div>

              {verifyResult && (
                <div
                  className={`rounded-md border p-3 text-xs space-y-2 ${
                    verifyResult.verified
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
                      : "border-rose-500/40 bg-rose-500/10 text-rose-200"
                  }`}
                >
                  <div className="font-semibold flex items-center justify-between">
                    <span>
                      {verifyResult.verified ? "Verification Passed" : "Verification Blocked"}
                    </span>
                    <span className="tabular-nums text-[11px]">
                      Tests: {verifyResult.tests_passed}/{verifyResult.tests_run}
                    </span>
                  </div>
                  {verifyResult.errors.map((e, i) => (
                    <div key={`e-${i}`} className="font-mono text-[11px]">
                      • {e}
                    </div>
                  ))}
                  {verifyResult.conflicts.map((c, i) => (
                    <div key={`c-${i}`} className="font-mono text-[11px]">
                      • {c}
                    </div>
                  ))}
                </div>
              )}

              {tests.length > 0 && (
                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
                    Policy Verification Tests ({tests.length})
                  </div>
                  <div className="rounded-md border border-zinc-800 divide-y divide-zinc-800/80 bg-zinc-950">
                    {tests.map((t) => (
                      <div key={t.id} className="px-3 py-2 flex items-center justify-between gap-3 text-xs">
                        <div className="min-w-0">
                          <div className="text-zinc-200 truncate">{t.description || t.id}</div>
                          <div className="font-mono text-[11px] text-zinc-500 truncate">
                            {t.principal} · {t.action} · {JSON.stringify(t.context)}
                          </div>
                        </div>
                        <span
                          className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                            t.expected_verdict === "ALLOW"
                              ? "bg-emerald-500/15 text-emerald-300"
                              : "bg-rose-500/15 text-rose-300"
                          }`}
                        >
                          {t.expected_verdict}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </section>
      </div>
    </div>
  );
}
