export type PolicyStatus = "DRAFT" | "VERIFIED" | "ACTIVE";
export type Verdict = "ALLOW" | "DENY";
export type DecisionMode = "enforce" | "shadow";

export interface Policy {
  id: string;
  name: string;
  source_doc: string;
  cedar_text: string;
  status: PolicyStatus;
  created_at: string;
  updated_at: string;
  activated_at: string | null;
}

export interface PolicyTest {
  id: string;
  policy_id: string;
  description: string;
  principal: string;
  action: string;
  resource: string;
  context: Record<string, unknown>;
  expected_verdict: Verdict;
}

export interface TestExecutionResult {
  test_id: string;
  description: string;
  expected_verdict: Verdict;
  actual_verdict: Verdict;
  passed: boolean;
  matched_policy_ids: string[];
  errors: string[];
}

export interface VerifyResult {
  policy_id: string;
  verified: boolean;
  status: PolicyStatus;
  errors: string[];
  conflicts: string[];
  tests_run: number;
  tests_passed: number;
  test_results: TestExecutionResult[];
}

export interface ExtractResult {
  policy: Policy;
  tests: PolicyTest[];
  concept_map?: Record<string, string>;
}

export interface SimulateResult {
  verdict: Verdict;
  allowed: boolean;
  matched_policy_ids: string[];
  latency_ms: number;
  errors: string[];
  explanation: string;
}

export interface DecisionRecord {
  id: string;
  timestamp: string;
  principal: string;
  tool: string;
  arguments: Record<string, unknown>;
  verdict: Verdict;
  matched_policy_ids: string[];
  latency_ms: number;
  mode: DecisionMode;
  explanation: string;
}

const API_BASE = (import.meta.env.VITE_API_URL as string | undefined)?.replace(/\/+$/, "") || "/api";

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, init);
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const detail =
      data && typeof data === "object" && "detail" in data
        ? typeof data.detail === "string"
          ? data.detail
          : JSON.stringify(data.detail)
        : `HTTP ${res.status}`;
    throw new Error(detail);
  }
  return data as T;
}

export const api = {
  health: () => requestJson<{ status: string }>("/health"),

  listPolicies: (status?: PolicyStatus) =>
    requestJson<Policy[]>(status ? `/policies?status=${status}` : "/policies"),

  createPolicy: (body: { name: string; cedar_text: string; source_doc?: string }) =>
    requestJson<Policy>("/policies", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }),

  updatePolicy: (id: string, body: { name?: string; cedar_text?: string; source_doc?: string }) =>
    requestJson<Policy>(`/policies/${id}`, {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }),

  deletePolicy: (id: string) => requestJson<void>(`/policies/${id}`, { method: "DELETE" }),

  listPolicyTests: (id: string) => requestJson<PolicyTest[]>(`/policies/${id}/tests`),

  verifyPolicy: async (id: string): Promise<VerifyResult> => {
    const res = await fetch(`${API_BASE}/policies/${id}/verify`, { method: "POST" });
    const data = await res.json().catch(() => null);
    if (!res.ok && res.status !== 422) {
      throw new Error(`Verification request failed (HTTP ${res.status})`);
    }
    if (!data || typeof data !== "object") {
      throw new Error("Verification endpoint returned an invalid response.");
    }
    return data as VerifyResult;
  },

  activatePolicy: (id: string) => requestJson<Policy>(`/policies/${id}/activate`, { method: "POST" }),

  deactivatePolicy: (id: string) =>
    requestJson<Policy>(`/policies/${id}/deactivate`, { method: "POST" }),

  extractFromText: (body: { name?: string; document_text: string }) =>
    requestJson<ExtractResult>("/extract", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }),

  extractFromFile: (file: File, name?: string) => {
    const form = new FormData();
    form.append("file", file);
    if (name?.trim()) form.append("name", name.trim());
    return requestJson<ExtractResult>("/extract", { method: "POST", body: form });
  },

  simulate: (body: {
    principal: string;
    action: string;
    resource: string;
    context: Record<string, unknown>;
    policy_ids?: string[];
    cedar_text?: string;
  }) =>
    requestJson<SimulateResult>("/simulate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }),

  listDecisions: (params?: {
    verdict?: Verdict;
    mode?: DecisionMode;
    principal?: string;
    tool?: string;
    limit?: number;
  }) => {
    const q = new URLSearchParams();
    if (params?.verdict) q.set("verdict", params.verdict);
    if (params?.mode) q.set("mode", params.mode);
    if (params?.principal) q.set("principal", params.principal);
    if (params?.tool) q.set("tool", params.tool);
    if (params?.limit) q.set("limit", String(params.limit));
    const qs = q.toString();
    return requestJson<DecisionRecord[]>(qs ? `/decisions?${qs}` : "/decisions");
  },
};

