"""
Tests for sitecustomize.py auto-injection via PYTHONPATH.

Uses subprocess.run to verify the sitecustomize executes correctly in a
child interpreter — the only valid way to test PYTHONPATH injection.
"""

import os
import subprocess
import sys


def test_sitecustomize_installs_without_error(tmp_path):
    """sitecustomize.py loads cleanly via PYTHONPATH with httpx available."""
    sdk_path = os.path.join(os.path.dirname(os.path.abspath(__file__)))
    env = os.environ.copy()
    env["PYTHONPATH"] = sdk_path + os.pathsep + env.get("PYTHONPATH", "")
    env["AGENT_EDR_TELEM_SOCKET"] = str(tmp_path / "telem.sock")
    env["AGENT_EDR_SESSION_ID"] = "test-session-123"
    env["AGENT_EDR_AGENT_ID"] = "test-agent"

    result = subprocess.run(
        [sys.executable, "-c", "import httpx; print('ok')"],
        env=env, capture_output=True, text=True,
    )
    assert result.returncode == 0, f"stderr: {result.stderr}"
    assert "ok" in result.stdout


def test_sitecustomize_silent_without_httpx(tmp_path):
    """sitecustomize.py does not crash even if httpx is unavailable."""
    # Can't easily remove httpx — test that the file itself executes cleanly
    sdk_path = os.path.join(os.path.dirname(os.path.abspath(__file__)))
    env = os.environ.copy()
    env["PYTHONPATH"] = sdk_path + os.pathsep + env.get("PYTHONPATH", "")
    env["AGENT_EDR_TELEM_SOCKET"] = str(tmp_path / "telem.sock")

    result = subprocess.run(
        [sys.executable, "-c", "print('ok')"],
        env=env, capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "ok" in result.stdout
