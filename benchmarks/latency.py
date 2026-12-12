#!/usr/bin/env python3
"""Latency benchmark for POST /validate (p50 / p95 / p99).

Measures both Cedar evaluation latency reported by /validate and end-to-end local HTTP
round-trip latency across representative permit/forbid/default-deny payloads.
"""
from __future__ import annotations

import argparse
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
UVICORN_BIN = BACKEND_DIR / ".venv" / "bin" / "uvicorn"

POLICIES = [
    (
        "Allow create_order",
        'permit(principal == Agent::"support-bot", action == Action::"create_order", '
        'resource == Tool::"orders/create_order") when { context.item_count > 0 && context.item_count <= 20 };',
    ),
    (
        "Allow refund <= $500",
        'permit(principal == Agent::"support-bot", action == Action::"process_refund", '
        'resource == Tool::"orders/process_refund") when { context.amount.lessThanOrEqual(decimal("500.00")) };',
    ),
    (
        "Forbid high-risk refund",
        'forbid(principal == Agent::"support-bot", action == Action::"process_refund", '
        'resource == Tool::"orders/process_refund") when { context.risk_tier == "high" };',
    ),
    (
        "Forbid delete_order",
        'forbid(principal == Agent::"support-bot", action == Action::"delete_order", '
        'resource == Tool::"orders/delete_order");',
    ),
]

PAYLOADS = [
    {
        "principal": 'Agent::"support-bot"',
        "action": 'Action::"create_order"',
        "resource": 'Tool::"orders/create_order"',
        "context": {"customer_id": "cust_1", "item_count": 3, "total_amount": 120.0},
    },
    {
        "principal": 'Agent::"support-bot"',
        "action": 'Action::"process_refund"',
        "resource": 'Tool::"orders/process_refund"',
        "context": {"order_id": "ord_1", "amount": 250.5, "risk_tier": "low"},
    },
    {
        "principal": 'Agent::"support-bot"',
        "action": 'Action::"process_refund"',
        "resource": 'Tool::"orders/process_refund"',
        "context": {"order_id": "ord_2", "amount": 650.0, "risk_tier": "low"},
    },
    {
        "principal": 'Agent::"support-bot"',
        "action": 'Action::"process_refund"',
        "resource": 'Tool::"orders/process_refund"',
        "context": {"order_id": "ord_3", "amount": 99.0, "risk_tier": "high"},
    },
    {
        "principal": 'Agent::"support-bot"',
        "action": 'Action::"delete_order"',
        "resource": 'Tool::"orders/delete_order"',
        "context": {"order_id": "ord_4"},
    },
]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_health(client: httpx.Client, base_url: str, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if client.get(f"{base_url}/health").status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"Backend at {base_url} did not become healthy within {timeout_s}s.")


def _seed_policies(client: httpx.Client, base_url: str) -> None:
    for name, cedar_text in POLICIES:
        created = client.post(f"{base_url}/policies", json={"name": name, "cedar_text": cedar_text})
        created.raise_for_status()
        pol_id = created.json()["id"]
        client.post(f"{base_url}/policies/{pol_id}/verify").raise_for_status()
        client.post(f"{base_url}/policies/{pol_id}/activate").raise_for_status()


def _percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int((pct / 100.0) * len(ordered))))
    return ordered[idx]


def run_benchmark(num_requests: int, target_p99_ms: float) -> int:
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="ag-bench-lat-") as tmp_dir:
        db_path = Path(tmp_dir) / "bench.db"
        env = {**os.environ, "AG_DB_PATH": str(db_path)}
        proc = subprocess.Popen(
            [
                str(UVICORN_BIN),
                "app.main:create_app",
                "--factory",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--log-level",
                "warning",
            ],
            cwd=str(BACKEND_DIR),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            with httpx.Client(timeout=5.0) as client:
                _wait_health(client, base_url)
                _seed_policies(client, base_url)

                # Warmup
                for i in range(20):
                    client.post(f"{base_url}/validate", json=PAYLOADS[i % len(PAYLOADS)]).raise_for_status()

                eval_latencies: list[float] = []
                http_latencies: list[float] = []
                for i in range(num_requests):
                    payload = PAYLOADS[i % len(PAYLOADS)]
                    t0 = time.perf_counter()
                    resp = client.post(f"{base_url}/validate", json=payload)
                    http_ms = (time.perf_counter() - t0) * 1000.0
                    resp.raise_for_status()
                    eval_latencies.append(float(resp.json()["latency_ms"]))
                    http_latencies.append(http_ms)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    eval_p50 = statistics.median(eval_latencies)
    eval_p95 = _percentile(eval_latencies, 95)
    eval_p99 = _percentile(eval_latencies, 99)
    http_p50 = statistics.median(http_latencies)
    http_p95 = _percentile(http_latencies, 95)
    http_p99 = _percentile(http_latencies, 99)

    print(f"POST /validate Latency Benchmark ({num_requests} requests, {len(POLICIES)} active policies)")
    print(f"  Cedar eval latency : p50={eval_p50:.3f}ms  p95={eval_p95:.3f}ms  p99={eval_p99:.3f}ms  max={max(eval_latencies):.3f}ms")
    print(f"  Local HTTP RTT     : p50={http_p50:.3f}ms  p95={http_p95:.3f}ms  p99={http_p99:.3f}ms  max={max(http_latencies):.3f}ms")
    print(f"  Target p99         : < {target_p99_ms:.2f}ms -> {'PASS' if eval_p99 < target_p99_ms else 'FAIL'}")

    return 0 if eval_p99 < target_p99_ms else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure POST /validate p50/p95/p99 latency.")
    parser.add_argument("--requests", type=int, default=300, help="Number of measured requests (default: 300)")
    parser.add_argument("--target-p99-ms", type=float, default=5.0, help="Pass threshold for eval p99 in ms")
    args = parser.parse_args()
    return run_benchmark(args.requests, args.target_p99_ms)


if __name__ == "__main__":
    sys.exit(main())
