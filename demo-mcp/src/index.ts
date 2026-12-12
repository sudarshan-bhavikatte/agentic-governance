import { appendFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

interface OrderRecord {
  order_id: string;
  customer_id: string;
  item_count: number;
  total_amount: number;
  status: "created" | "refunded" | "deleted";
}

const orders = new Map<string, OrderRecord>();

function requireUpstreamApiKey(): string | null {
  const provided = process.env.UPSTREAM_API_KEY?.trim() ?? "";
  if (!provided) {
    return "UNAUTHORIZED: UPSTREAM_API_KEY is required by demo-mcp.";
  }
  const expected = process.env.DEMO_MCP_EXPECTED_API_KEY?.trim();
  if (expected && provided !== expected) {
    return "UNAUTHORIZED: Invalid UPSTREAM_API_KEY.";
  }
  return null;
}

function recordInvocation(tool: string, args: Record<string, unknown>): void {
  const logPath = process.env.DEMO_MCP_CALL_LOG;
  if (!logPath) return;
  appendFileSync(
    logPath,
    `${JSON.stringify({ timestamp: new Date().toISOString(), tool, args })}\n`,
    "utf8",
  );
}

function jsonResult(payload: Record<string, unknown>, isError = false) {
  return {
    isError,
    content: [{ type: "text" as const, text: JSON.stringify(payload) }],
  };
}

function guarded<T extends Record<string, unknown>>(
  toolName: string,
  handler: (args: T) => Record<string, unknown>,
) {
  return async (args: T) => {
    const authError = requireUpstreamApiKey();
    if (authError) return jsonResult({ error: authError }, true);
    recordInvocation(toolName, args);
    return jsonResult(handler(args));
  };
}

function createServer(): McpServer {
  const server = new McpServer({
    name: "demo-orders-mcp",
    version: "0.1.0",
  });

  server.tool(
    "create_order",
    "Create a new customer order.",
    {
      customer_id: z.string().min(1),
      item_count: z.number().int().positive(),
      total_amount: z.number().positive(),
    },
    guarded("create_order", (args) => {
      const order: OrderRecord = {
        order_id: `ord_${randomUUID().slice(0, 8)}`,
        customer_id: args.customer_id,
        item_count: args.item_count,
        total_amount: args.total_amount,
        status: "created",
      };
      orders.set(order.order_id, order);
      return { ...order };
    }),
  );

  server.tool(
    "process_refund",
    "Process a refund for an existing order.",
    {
      order_id: z.string().min(1),
      amount: z.number().positive(),
      reason: z.string().optional(),
      risk_tier: z.string().optional(),
    },
    guarded("process_refund", (args) => {
      const existing = orders.get(args.order_id);
      if (existing) existing.status = "refunded";
      return {
        refund_id: `ref_${randomUUID().slice(0, 8)}`,
        order_id: args.order_id,
        amount: args.amount,
        reason: args.reason ?? "",
        status: "refunded",
      };
    }),
  );

  server.tool(
    "delete_order",
    "Permanently delete an order record.",
    {
      order_id: z.string().min(1),
    },
    guarded("delete_order", (args) => {
      orders.delete(args.order_id);
      return {
        order_id: args.order_id,
        status: "deleted",
      };
    }),
  );

  return server;
}

async function main(): Promise<void> {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error("demo-mcp fatal error:", err);
  process.exit(1);
});
