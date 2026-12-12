import type { GatewayConfig, GatewayMode } from "./config.js";

export type DecisionSource = "policy" | "unmapped" | "malformed" | "backend_error";

export interface ValidateRequestPayload {
  principal: string;
  action: string;
  resource: string;
  context: Record<string, unknown>;
  mode: GatewayMode;
}

export interface PolicyDecision {
  decision_id: string | null;
  verdict: "ALLOW" | "DENY";
  allowed: boolean;
  matched_policy_ids: string[];
  latency_ms: number;
  mode: GatewayMode;
  errors: string[];
  explanation: string;
  source: DecisionSource;
}

interface BackendValidateResponse {
  decision_id: string | null;
  verdict: "ALLOW" | "DENY";
  allowed: boolean;
  matched_policy_ids: unknown[];
  latency_ms: number;
  errors: unknown[];
  explanation?: unknown;
}

function escapeCedarId(value: string): string {
  return value.replaceAll("\\", "\\\\").replaceAll('"', '\\"');
}

export function buildValidatePayload(
  config: GatewayConfig,
  toolName: string,
  args: Record<string, unknown>,
): ValidateRequestPayload | null {
  if (!Object.hasOwn(config.toolMap, toolName)) return null;
  const resource = config.toolMap[toolName];
  if (!resource) return null;

  return {
    principal: config.principal,
    action: `Action::"${escapeCedarId(toolName)}"`,
    resource,
    context: args,
    mode: config.mode,
  };
}

export function failClosedDecision(
  mode: GatewayMode,
  source: Exclude<DecisionSource, "policy">,
  error: string,
): PolicyDecision {
  return {
    decision_id: null,
    verdict: "DENY",
    allowed: false,
    matched_policy_ids: [],
    latency_ms: 0,
    mode,
    errors: [error],
    explanation: error,
    source,
  };
}

function isValidBackendResponse(data: unknown): data is BackendValidateResponse {
  if (!data || typeof data !== "object" || Array.isArray(data)) return false;
  const obj = data as Record<string, unknown>;
  const validDecisionId = obj.decision_id === null || typeof obj.decision_id === "string";
  return (
    validDecisionId &&
    (obj.verdict === "ALLOW" || obj.verdict === "DENY") &&
    typeof obj.allowed === "boolean" &&
    Array.isArray(obj.matched_policy_ids) &&
    typeof obj.latency_ms === "number" &&
    Array.isArray(obj.errors)
  );
}

export async function validateToolCall(
  config: GatewayConfig,
  toolName: string,
  args: Record<string, unknown>,
): Promise<PolicyDecision> {
  const payload = buildValidatePayload(config, toolName, args);
  if (!payload) {
    return failClosedDecision(
      config.mode,
      "unmapped",
      `Unmapped or ungoverned tool "${toolName}" denied by default.`,
    );
  }

  try {
    const response = await fetch(`${config.backendUrl}/validate`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(config.validateTimeoutMs),
    });

    if (!response.ok) {
      return failClosedDecision(
        config.mode,
        "backend_error",
        `Policy API returned HTTP ${response.status}; failing closed.`,
      );
    }

    const parsed: unknown = await response.json();
    if (!isValidBackendResponse(parsed)) {
      return failClosedDecision(
        config.mode,
        "backend_error",
        "Policy API returned malformed decision payload; failing closed.",
      );
    }

    const allowed = parsed.verdict === "ALLOW" && parsed.allowed === true;
    return {
      decision_id: parsed.decision_id,
      verdict: allowed ? "ALLOW" : "DENY",
      allowed,
      matched_policy_ids: parsed.matched_policy_ids.map(String),
      latency_ms: parsed.latency_ms,
      mode: config.mode,
      errors: parsed.errors.map(String),
      explanation: typeof parsed.explanation === "string" ? parsed.explanation : "",
      source: "policy",
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return failClosedDecision(
      config.mode,
      "backend_error",
      `Policy API unreachable (${message}); failing closed.`,
    );
  }
}
