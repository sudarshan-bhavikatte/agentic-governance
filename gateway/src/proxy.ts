import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import type { GatewayConfig } from "./config.js";
import { validateToolCall, type PolicyDecision } from "./policy.js";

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
      if (item && typeof item === "object" && "type" in item && item.type === "text" && "text" in item && typeof item.text === "string") {
        return { ...item, text: redactSecret(item.text, secret) };
      }
      return item;
    }),
  };
}

function formatDenial(toolName: string, decision: PolicyDecision) {
  const reason =
    decision.errors.length > 0
      ? decision.errors.join("; ")
      : decision.matched_policy_ids.length > 0
        ? `Denied by active policy (${decision.matched_policy_ids.join(", ")}).`
        : "No active policy permits this tool call (default-deny).";

  return {
    isError: true,
    content: [
      {
        type: "text" as const,
        text: JSON.stringify({
          error: "POLICY_DENIED",
          verdict: "DENY",
          tool: toolName,
          decision_id: decision.decision_id,
          matched_policy_ids: decision.matched_policy_ids,
          reason,
        }),
      },
    ],
  };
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
    const args: Record<string, unknown> =
      rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs) ? rawArgs : {};

    const decision = await validateToolCall(config, toolName, args);

    // Shadow mode forwards policy-denied calls only when backend recorded the DENY verdict.
    // Unmapped tools and backend failures always fail closed.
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
      return {
        isError: true,
        content: [
          {
            type: "text" as const,
            text: JSON.stringify({
              error: "UPSTREAM_ERROR",
              tool: toolName,
              reason: redactSecret(rawMessage, config.upstreamApiKey),
            }),
          },
        ],
      };
    }
  });

  const serverTransport = new StdioServerTransport();
  await gatewayServer.connect(serverTransport);

  return {
    close: async () => {
      await gatewayServer.close();
      await upstreamClient.close();
    },
  };
}
