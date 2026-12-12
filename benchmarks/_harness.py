"""Shared local backend harness for Phase 4 benchmarks."""
from __future__ import annotations

import os
import socket
import subprocess
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
UVICORN_BIN = BACKEND_DIR / ".venv" / "bin" / "uvicorn"

DEMO_POLICIES: list[tuple[str, str]] = [
    (
        "Allow create_order up to 20 items",
        'permit(principal == Agent::"support-bot", action == Action::"create_order", '
        'resource == Tool::"orders/create_order") when { context.item_count > 0 && context.item_count <= 20 };',
    ),
    (
        "Allow process_refund <= $500",
        'permit(principal == Agent::"support-bot", action == Action::"process_refund", '
        'resource == Tool::"orders/process_refund") when { context.amount.lessThanOrEqual(decimal("500.00")) };',
    ),
    (
        "Forbid high-risk refunds",
        'forbid(principal == Agent::"support-bot", action == Action::"process_refund", '
        'resource == Tool::"orders/process_refund") when { context.risk_tier == "high" };',
    ),
    (
        "Forbid delete_order",
        'forbid(principal == Agent::"support-bot", action == Action::"delete_order", '
        'resource == Tool::"orders/delete_order");',
    ),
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


def _seed_policies(client: httpx.Client, base_url: str, policies: list[tuple[str, str]]) -> None:
    for name, cedar_text in policies:
        created = client.post(f"{base_url}/policies", json={"name": name, "cedar_text": cedar_text})
        created.raise_for_status()
        pol_id = created.json()["id"]
        client.post(f"{base_url}/policies/{pol_id}/verify").raise_for_status()
        client.post(f"{base_url}/policies/{pol_id}/activate").raise_for_status()


@contextmanager
def running_backend(policies: list[tuple[str, str]] = DEMO_POLICIES) -> Iterator[tuple[str, Path]]:
    """Start an ephemeral local backend seeded with active policies; yield (base_url, tmp_dir)."""
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="ag-bench-") as tmp_dir:
        tmp = Path(tmp_dir)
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
            env={**os.environ, "AG_DB_PATH": str(tmp / "bench.db")},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            with httpx.Client(timeout=5.0) as client:
                _wait_health(client, base_url)
                _seed_policies(client, base_url, policies)
            yield base_url, tmp
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
