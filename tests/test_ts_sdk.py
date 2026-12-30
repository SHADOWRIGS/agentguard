"""TypeScript SDK: its own unit tests, and one run against the real gateway."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parents[1] / "sdk" / "typescript"
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None or not (SDK / "dist" / "index.js").exists(),
                                reason="node or the built SDK is not available")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_ts_sdk_against_real_gateway(tmp_path, monkeypatch):
    import uvicorn

    from marshall_x.gateway import runtime_app as rt_mod
    from tests.test_runtime_gateway import KEY, SAFE_PAY, _reset

    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", str(tmp_path / "v.db"))
    monkeypatch.setenv("MARSHALL_X_COLLECTOR_KEY", KEY)
    monkeypatch.setenv("MARSHALL_X_API_KEYS", "ts-key-" + "a" * 32)
    monkeypatch.setenv("MARSHALL_X_RATE_CAPACITY", "1000")
    _reset()
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(rt_mod.app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    try:
        env = {**os.environ, "MARSHALL_X_E2E_URL": f"http://127.0.0.1:{port}",
               "MARSHALL_X_E2E_KEY": "ts-key-" + "a" * 32,
               "MARSHALL_X_E2E_SAFE": json.dumps({"args": SAFE_PAY,
                                                 "attestation": rt_mod.attest(
                                                     SAFE_PAY, KEY, tenant_id="default", agent_id="ts-bot",
                                                     intent="payment.transfer")})}
        files = sorted(str(p) for p in (SDK / "test").glob("*.test.mjs"))
        # TAP reporter: the default reporter differs between Node versions (spec on the CI runner)
        out = subprocess.run([NODE, "--test", "--test-reporter=tap", *files], cwd=SDK, env=env,
                             capture_output=True, text=True, timeout=120)
        assert out.returncode == 0, out.stdout[-3000:] + out.stderr[-2000:]
        assert "# skipped 0" in out.stdout and "# fail 0" in out.stdout
    finally:
        server.should_exit = True
        t.join(timeout=10)
        _reset()
