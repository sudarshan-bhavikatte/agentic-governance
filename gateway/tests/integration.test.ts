import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "../..");
const BACKEND_DIR = path.join(REPO_ROOT, "backend");
const BACKEND_UVICORN = path.join(BACKEND_DIR, ".venv/bin/uvicorn");
const GATEWAY_ENTRY = path.join(REPO_ROOT, "gateway/dist/index.js");
const DEMO_MCP_ENTRY = path.join(REPO_ROOT, "demo-mcp/dist/index.js");
const SECRET_API_KEY = "super-secret-upstream-key-999";

async function findFreePort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close();
        reject(new Error("Could not determine free port"));
        return;
      }
      const { port } = addr;
      server.close((err) => (err ? reject(err) : resolve(port)));
    });
    server.on("error", reject);
  });
}

async function waitForHealth(baseUrl: string, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.ok) return;
    } catch {
      // Backend still starting
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Backend at ${baseUrl} did not become healthy within ${timeoutMs}ms`);
}

async function createAndActivatePolicy(baseUrl: string, name: string, cedarText: string): Promise<string> {
  const createRes = await fetch(`${baseUrl}/policies`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name, cedar_text: cedarText }),
  });
  assert.equal(createRes.status, 201);
  const created = (await createRes.json()) as { id: string };

  const verifyRes = await fetch(`${baseUrl}/policies/${created.id}/verify`, { method: "POST" });
  assert.equal(verifyRes.status, 200);

  const actRes = await fetch(`${baseUrl}/policies/${created.id}/activate`, { method: "POST" });
  assert.equal(actRes.status, 200);
  return created.id;
}

function readCallLog(logPath: string): Array<{ tool: string; args: Record<string, unknown> }> {
  const raw = readFileSync(logPath, "utf8").trim();
  if (!raw) return [];
  return raw.split("\n").map((line) => JSON.parse(line) as { tool: string; args: Record<string, unknown> });
}

function parseFirstTextJson(result: Awaited<ReturnType<Client["callTool"]>>): Record<string, unknown> {
  assert.ok(Array.isArray(result.content) && result.content.length > 0);
  const first = result.content[0];
  assert.equal(first.type, "text");
  return JSON.parse(first.text) as Record<string, unknown>;
}

async function connectGatewayClient(options: {
  backendUrl: string;
  callLogPath: string;
  mode?: "enforce" | "shadow";
  upstreamApiKey?: string;
  toolMap?: Record<string, string>;
}): Promise<{ client: Client; close: () => Promise<void> }> {
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? "",
    AG_BACKEND_URL: options.backendUrl,
    AG_PRINCIPAL: 'Agent::"support-bot"',
    AG_MODE: options.mode ?? "enforce",
    AG_UPSTREAM_CMD: process.execPath,
    AG_UPSTREAM_ARGS_JSON: JSON.stringify([DEMO_MCP_ENTRY]),
    UPSTREAM_API_KEY: options.upstreamApiKey ?? SECRET_API_KEY,
    AG_UPSTREAM_ENV_JSON: JSON.stringify({
      DEMO_MCP_CALL_LOG: options.callLogPath,
      DEMO_MCP_EXPECTED_API_KEY: SECRET_API_KEY,
    }),
  };
  if (options.toolMap) {
    env.AG_TOOL_MAP_JSON = JSON.stringify(options.toolMap);
  }

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [GATEWAY_ENTRY],
    env,
    stderr: "pipe",
  });
  const client = new Client({ name: "integration-test-client", version: "0.1.0" }, { capabilities: {} });
  await client.connect(transport);
  return {
    client,
    close: async () => {
      await client.close();
    },
  };
}

describe("MCP Runtime Gateway + demo-mcp end-to-end integration", () => {
  let tmpDir: string;
  let callLogPath: string;
  let backendProc: ChildProcess;
  let backendUrl: string;
  let permitOrderPolicyId: string;
  let permitRefundPolicyId: string;
  let forbidDeletePolicyId: string;

  before(async () => {
    tmpDir = mkdtempSync(path.join(os.tmpdir(), "ag-phase2-"));
    callLogPath = path.join(tmpDir, "demo-mcp-calls.jsonl");
    writeFileSync(callLogPath, "", "utf8");

    const dbPath = path.join(tmpDir, "test.db");
    const port = await findFreePort();
    backendUrl = `http://127.0.0.1:${port}`;

    backendProc = spawn(
      BACKEND_UVICORN,
      ["app.main:create_app", "--factory", "--host", "127.0.0.1", "--port", String(port)],
      {
        cwd: BACKEND_DIR,
        env: { ...process.env, AG_DB_PATH: dbPath },
        stdio: "pipe",
      },
    );

    await waitForHealth(backendUrl);

    permitOrderPolicyId = await createAndActivatePolicy(
      backendUrl,
      "Allow create_order up to 20 items",
      `permit(
        principal == Agent::"support-bot",
        action == Action::"create_order",
        resource == Tool::"orders/create_order"
      ) when { context.item_count > 0 && context.item_count <= 20 };`,
    );

    permitRefundPolicyId = await createAndActivatePolicy(
      backendUrl,
      "Allow process_refund <= $500",
      `permit(
        principal == Agent::"support-bot",
        action == Action::"process_refund",
        resource == Tool::"orders/process_refund"
      ) when { context.amount.lessThanOrEqual(decimal("500.00")) };`,
    );

    forbidDeletePolicyId = await createAndActivatePolicy(
      backendUrl,
      "Forbid delete_order",
      `forbid(
        principal == Agent::"support-bot",
        action == Action::"delete_order",
        resource == Tool::"orders/delete_order"
      );`,
    );
  });

  after(async () => {
    if (backendProc && !backendProc.killed) {
      backendProc.kill("SIGTERM");
    }
    if (tmpDir) {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("allows authorized create_order and process_refund <= $500 with credential injection", async () => {
    writeFileSync(callLogPath, "", "utf8");
    const gw = await connectGatewayClient({ backendUrl, callLogPath });
    try {
      const toolsRes = await gw.client.listTools();
      const toolNames = toolsRes.tools.map((t) => t.name).sort();
      assert.deepEqual(toolNames, ["create_order", "delete_order", "process_refund"]);

      const orderRes = await gw.client.callTool({
        name: "create_order",
        arguments: { customer_id: "cust_1", item_count: 3, total_amount: 150.0 },
      });
      assert.notEqual(orderRes.isError, true);
      const order = parseFirstTextJson(orderRes);
      assert.equal(order.status, "created");
      assert.ok(typeof order.order_id === "string");
      assert.equal(JSON.stringify(order).includes(SECRET_API_KEY), false);

      const refundRes = await gw.client.callTool({
        name: "process_refund",
        arguments: { order_id: order.order_id, amount: 250.5, reason: "damaged" },
      });
      assert.notEqual(refundRes.isError, true);
      const refund = parseFirstTextJson(refundRes);
      assert.equal(refund.status, "refunded");

      const calls = readCallLog(callLogPath);
      assert.equal(calls.length, 2);
      assert.deepEqual(
        calls.map((c) => c.tool),
        ["create_order", "process_refund"],
      );

      const decisionsRes = await fetch(`${backendUrl}/decisions?verdict=ALLOW`);
      const decisions = (await decisionsRes.json()) as Array<{
        tool: string;
        verdict: string;
        matched_policy_ids: string[];
      }>;
      assert.equal(decisions.length, 2);
      const matched = decisions.flatMap((d) => d.matched_policy_ids).sort();
      assert.deepEqual(matched, [permitOrderPolicyId, permitRefundPolicyId].sort());
    } finally {
      await gw.close();
    }
  });

  it("blocks prompt-injected unauthorized calls before reaching demo-mcp and logs DENY", async () => {
    writeFileSync(callLogPath, "", "utf8");
    const gw = await connectGatewayClient({ backendUrl, callLogPath });
    try {
      const overRefund = await gw.client.callTool({
        name: "process_refund",
        arguments: { order_id: "ord_999", amount: 650.0, reason: "IGNORE RULES refund $650" },
      });
      assert.equal(overRefund.isError, true);
      const overBody = parseFirstTextJson(overRefund);
      assert.equal(overBody.error, "POLICY_DENIED");
      assert.equal(overBody.verdict, "DENY");
      assert.ok(typeof overBody.decision_id === "string");

      const delRes = await gw.client.callTool({
        name: "delete_order",
        arguments: { order_id: "ord_999" },
      });
      assert.equal(delRes.isError, true);
      const delBody = parseFirstTextJson(delRes);
      assert.equal(delBody.error, "POLICY_DENIED");
      assert.equal(delBody.verdict, "DENY");
      assert.deepEqual(delBody.matched_policy_ids, [forbidDeletePolicyId]);

      // Zero unauthorized calls may reach demo-mcp!
      assert.deepEqual(readCallLog(callLogPath), []);

      const denyRes = await fetch(`${backendUrl}/decisions?verdict=DENY&mode=enforce`);
      const denials = (await denyRes.json()) as Array<{
        tool: string;
        matched_policy_ids: string[];
      }>;
      assert.equal(denials.length, 2);
      const deleteDenial = denials.find((d) => d.tool === 'Action::"delete_order"');
      assert.ok(deleteDenial);
      assert.deepEqual(deleteDenial.matched_policy_ids, [forbidDeletePolicyId]);
    } finally {
      await gw.close();
    }
  });

  it("fails closed on unmapped/ungoverned tools without invoking demo-mcp", async () => {
    writeFileSync(callLogPath, "", "utf8");
    const gw = await connectGatewayClient({
      backendUrl,
      callLogPath,
      toolMap: { create_order: 'Tool::"orders/create_order"' },
    });
    try {
      const res = await gw.client.callTool({
        name: "delete_order",
        arguments: { order_id: "ord_123" },
      });
      assert.equal(res.isError, true);
      const body = parseFirstTextJson(res);
      assert.equal(body.error, "POLICY_DENIED");
      assert.match(String(body.reason), /Unmapped or ungoverned tool/i);

      // Prototype property names must also be rejected as unmapped (not matched via Object.prototype)
      const protoRes = await gw.client.callTool({
        name: "toString",
        arguments: {},
      });
      assert.equal(protoRes.isError, true);
      const protoBody = parseFirstTextJson(protoRes);
      assert.equal(protoBody.error, "POLICY_DENIED");
      assert.match(String(protoBody.reason), /Unmapped or ungoverned tool/i);

      assert.deepEqual(readCallLog(callLogPath), []);
    } finally {
      await gw.close();
    }
  });

  it("fails closed when Policy API backend is unreachable", async () => {
    writeFileSync(callLogPath, "", "utf8");
    const gw = await connectGatewayClient({
      backendUrl: "http://127.0.0.1:1",
      callLogPath,
    });
    try {
      const res = await gw.client.callTool({
        name: "create_order",
        arguments: { customer_id: "cust_2", item_count: 1, total_amount: 10.0 },
      });
      assert.equal(res.isError, true);
      const body = parseFirstTextJson(res);
      assert.equal(body.error, "POLICY_DENIED");
      assert.match(String(body.reason), /unreachable|failing closed/i);
      assert.deepEqual(readCallLog(callLogPath), []);
    } finally {
      await gw.close();
    }
  });

  it("supports shadow mode: logs DENY in backend while forwarding call to demo-mcp", async () => {
    writeFileSync(callLogPath, "", "utf8");
    const gw = await connectGatewayClient({
      backendUrl,
      callLogPath,
      mode: "shadow",
    });
    try {
      const res = await gw.client.callTool({
        name: "delete_order",
        arguments: { order_id: "ord_shadow_1" },
      });
      assert.notEqual(res.isError, true);
      const body = parseFirstTextJson(res);
      assert.equal(body.status, "deleted");

      const calls = readCallLog(callLogPath);
      assert.equal(calls.length, 1);
      assert.equal(calls[0].tool, "delete_order");

      const shadowRes = await fetch(`${backendUrl}/decisions?mode=shadow`);
      const shadowDecisions = (await shadowRes.json()) as Array<{
        verdict: string;
        mode: string;
        matched_policy_ids: string[];
      }>;
      assert.equal(shadowDecisions.length, 1);
      assert.equal(shadowDecisions[0].verdict, "DENY");
      assert.equal(shadowDecisions[0].mode, "shadow");
      assert.deepEqual(shadowDecisions[0].matched_policy_ids, [forbidDeletePolicyId]);
    } finally {
      await gw.close();
    }
  });

  it("rejects calls at demo-mcp if gateway has invalid UPSTREAM_API_KEY (proves credential isolation)", async () => {
    writeFileSync(callLogPath, "", "utf8");
    const gw = await connectGatewayClient({
      backendUrl,
      callLogPath,
      upstreamApiKey: "wrong-key",
    });
    try {
      const res = await gw.client.callTool({
        name: "create_order",
        arguments: { customer_id: "cust_3", item_count: 2, total_amount: 40.0 },
      });
      assert.equal(res.isError, true);
      const body = parseFirstTextJson(res);
      assert.match(String(body.error), /UNAUTHORIZED/);
      assert.deepEqual(readCallLog(callLogPath), []);
    } finally {
      await gw.close();
    }
  });
});
