#!/usr/bin/env python3
"""Latency benchmark for POST /validate (p50 / p95 / p99).

Measures both Cedar evaluation latency reported by /validate and end-to-end local HTTP
round-trip latency across representative permit/forbid/default-deny payloads.
"""
from __future__ import annotations

import argparse
import statistics
import sys
import time

import httpx

from _harness import DEMO_POLICIES, running_backend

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


def _percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int((pct / 100.0) * len(ordered))))
    return ordered[idx]


def run_benchmark(num_requests: int, target_p99_ms: float) -> int:
    with running_backend(DEMO_POLICIES) as (base_url, _tmp):
        with httpx.Client(timeout=5.0) as client:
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

    eval_p50 = statistics.median(eval_latencies)
    eval_p95 = _percentile(eval_latencies, 95)
    eval_p99 = _percentile(eval_latencies, 99)
    http_p50 = statistics.median(http_latencies)
    http_p95 = _percentile(http_latencies, 95)
    http_p99 = _percentile(http_latencies, 99)

    print(f"POST /validate Latency Benchmark ({num_requests} requests, {len(DEMO_POLICIES)} active policies)")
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
