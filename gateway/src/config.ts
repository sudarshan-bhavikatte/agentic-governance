import path from "node:path";

export type GatewayMode = "enforce" | "shadow";

export interface GatewayConfig {
  backendUrl: string;
  principal: string;
  mode: GatewayMode;
  upstreamCommand: string;
  upstreamArgs: string[];
  upstreamApiKey: string;
  upstreamExtraEnv: Record<string, string>;
  toolMap: Record<string, string>;
  validateTimeoutMs: number;
}

export const DEFAULT_TOOL_MAP: Record<string, string> = {
  create_order: 'Tool::"orders/create_order"',
  process_refund: 'Tool::"orders/process_refund"',
  delete_order: 'Tool::"orders/delete_order"',
};

function parseJsonRecord(raw: string | undefined, varName: string): Record<string, string> {
  if (!raw) return {};
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${varName} must be a JSON object mapping strings to strings.`);
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(parsed)) {
    if (typeof v !== "string") {
      throw new Error(`${varName}["${k}"] must be a string.`);
    }
    out[k] = v;
  }
  return out;
}

function parseJsonStringArray(raw: string | undefined, varName: string): string[] | null {
  if (!raw) return null;
  const parsed: unknown = JSON.parse(raw);
  if (!Array.isArray(parsed) || !parsed.every((item) => typeof item === "string")) {
    throw new Error(`${varName} must be a JSON array of strings.`);
  }
  return parsed;
}

export function loadConfigFromEnv(env: NodeJS.ProcessEnv = process.env): GatewayConfig {
  const rawMode = env.AG_MODE ?? "enforce";
  if (rawMode !== "enforce" && rawMode !== "shadow") {
    throw new Error(`Invalid AG_MODE "${rawMode}"; expected "enforce" or "shadow".`);
  }

  const defaultDemoEntry = path.resolve(import.meta.dirname, "../../demo-mcp/dist/index.js");
  const upstreamArgs = parseJsonStringArray(env.AG_UPSTREAM_ARGS_JSON, "AG_UPSTREAM_ARGS_JSON") ?? [
    defaultDemoEntry,
  ];
  const toolMap = env.AG_TOOL_MAP_JSON
    ? parseJsonRecord(env.AG_TOOL_MAP_JSON, "AG_TOOL_MAP_JSON")
    : { ...DEFAULT_TOOL_MAP };

  let validateTimeoutMs = 3000;
  if (env.AG_VALIDATE_TIMEOUT_MS !== undefined && env.AG_VALIDATE_TIMEOUT_MS !== "") {
    const parsedTimeout = Number(env.AG_VALIDATE_TIMEOUT_MS);
    if (!Number.isFinite(parsedTimeout) || parsedTimeout <= 0) {
      throw new Error(
        `Invalid AG_VALIDATE_TIMEOUT_MS "${env.AG_VALIDATE_TIMEOUT_MS}"; expected a positive number.`,
      );
    }
    validateTimeoutMs = parsedTimeout;
  }

  return {
    backendUrl: (env.AG_BACKEND_URL ?? "http://127.0.0.1:8000").replace(/\/+$/, ""),
    principal: env.AG_PRINCIPAL ?? 'Agent::"support-bot"',
    mode: rawMode,
    upstreamCommand: env.AG_UPSTREAM_CMD ?? process.execPath,
    upstreamArgs,
    upstreamApiKey: env.UPSTREAM_API_KEY ?? "",
    upstreamExtraEnv: parseJsonRecord(env.AG_UPSTREAM_ENV_JSON, "AG_UPSTREAM_ENV_JSON"),
    toolMap,
    validateTimeoutMs,
  };
}

