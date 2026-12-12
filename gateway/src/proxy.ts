import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import type { GatewayConfig } from "./config.js";
import { failClosedDecision, validateToolCall, type PolicyDecision } from "./policy.js";

function buildUpstreamEnv(config: GatewayConfig): Record<string, string> {
  const env: Record<string, string> = {};
  for (const key of ["PATH", "HOME", "NODE_ENV", "TMPDIR"]) {
    const val = process.env[key];
    if (val !== undefined) env[key] = val;
  }
  Object.assign(env, config.upstreamExtraEnv);
  if (config.upstreamApiKey) {
    env.UPSTREAM_API_KEY = config.upstreamApiKey;
  }
  return env;
}

function redactSecret(text: string, secret: string): string {
  if (!secret) return text;
  return text.replaceAll(secret, "[REDACTED]");
}

function sanitizeToolResult<T extends Record<string, unknown>>(result: T, secret: string): T {
  if (!secret || !Array.isArray(result.content)) return result;
  return {
    ...result,
    content: result.content.map((item: unknown) => {
      if (
        item &&
        typeof item === "object" &&
        "type" in item &&
        item.type === "text" &&
        "text" in item &&
        typeof item.text === "string"
      ) {
        return { ...item, text: redactSecret(item.text, secret) };
      }
      return item;
    }),
  };
}

function errorResult(payload: Record<string, unknown>) {
  return {
    isError: true,
    content: [{ type: "text" as const, text: JSON.stringify(payload) }],
  };
}

function formatDenial(toolName: string, decision: PolicyDecision) {
  const reason =
    decision.explanation.trim().length > 0
      ? decision.explanation
      : decision.errors.length > 0
        ? decision.errors.join("; ")
        : decision.matched_policy_ids.length > 0
          ? `Denied by active policy (${decision.matched_policy_ids.join(", ")}).`
          : "No active policy permits this tool call (default-deny).";

  return errorResult({
    error: "POLICY_DENIED",
    verdict: "DENY",
    tool: toolName,
    decision_id: decision.decision_id,
    matched_policy_ids: decision.matched_policy_ids,
    reason,
  });
}

export interface RunningGateway {
  close: () => Promise<void>;
}

export async function startGateway(config: GatewayConfig): Promise<RunningGateway> {
  const upstreamTransport = new StdioClientTransport({
    command: config.upstreamCommand,
    args: config.upstreamArgs,
    env: buildUpstreamEnv(config),
    stderr: "pipe",
  });

  const upstreamClient = new Client(
    { name: "agentic-governance-gateway-client", version: "0.1.0" },
    { capabilities: {} },
  );
  await upstreamClient.connect(upstreamTransport);

  const gatewayServer = new Server(
    { name: "agentic-governance-gateway", version: "0.1.0" },
    { capabilities: { tools: {} } },
  );

  gatewayServer.setRequestHandler(ListToolsRequestSchema, async () => {
    return await upstreamClient.listTools();
  });

  gatewayServer.setRequestHandler(CallToolRequestSchema, async (request) => {
    const toolName = request.params.name;
    const rawArgs = request.params.arguments;
    if (
      rawArgs !== undefined &&
      (rawArgs === null || typeof rawArgs !== "object" || Array.isArray(rawArgs))
    ) {
      return formatDenial(
        toolName,
        failClosedDecision(config.mode, "malformed", "Tool arguments must be a JSON object."),
      );
    }
    const args: Record<string, unknown> = rawArgs ?? {};

    const decision = await validateToolCall(config, toolName, args);

    // Shadow mode forwards policy-denied calls only when backend recorded the DENY verdict.
    // Unmapped tools, malformed inputs, and backend failures always fail closed.
    const shouldForward =
      decision.allowed || (config.mode === "shadow" && decision.source === "policy");

    if (!shouldForward) {
      return formatDenial(toolName, decision);
    }

    try {
      const upstreamResult = await upstreamClient.callTool({
        name: toolName,
        arguments: args,
      });
      return sanitizeToolResult(upstreamResult, config.upstreamApiKey);
    } catch (err) {
      const rawMessage = err instanceof Error ? err.message : String(err);
      return errorResult({
        error: "UPSTREAM_ERROR",
        tool: toolName,
        reason: redactSecret(rawMessage, config.upstreamApiKey),
      });
    }
  });

  const serverTransport = new StdioServerTransport();
  try {
    await gatewayServer.connect(serverTransport);
  } catch (err) {
    await upstreamClient.close();
    throw err;
  }

  return {
    close: async () => {
      await gatewayServer.close();
      await upstreamClient.close();
    },
  };
}
