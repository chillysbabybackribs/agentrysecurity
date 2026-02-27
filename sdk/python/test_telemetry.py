"""Tests for telemetry.py — TelemetrySocket + event builder functions."""

import json
import socket
import threading

import pytest

from telemetry import (
    TelemetrySocket,
    build_api_response_meta,
    build_health,
    build_session_end,
    build_session_start,
    build_tool_call,
    build_turn_complete,
    build_turn_start,
    detect_provider,
)


# ---------------------------------------------------------------------------
# TelemetrySocket
# ---------------------------------------------------------------------------


def test_telemetry_socket_sends_event(tmp_path):
    """TelemetrySocket.send() delivers a JSON-encoded datagram to a bound server."""
    sock_path = str(tmp_path / "telem.sock")
    received: list[bytes] = []
    ready = threading.Event()
    done = threading.Event()

    def server():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        srv.bind(sock_path)
        srv.settimeout(2.0)
        ready.set()
        try:
            data, _ = srv.recvfrom(65536)
            received.append(data)
        except socket.timeout:
            pass
        finally:
            srv.close()
        done.set()

    t = threading.Thread(target=server, daemon=True)
    t.start()
    ready.wait(timeout=2.0)

    event = {"type": "session_start", "session_id": "s1", "ts": "2026-01-01T00:00:00Z"}
    ts = TelemetrySocket(sock_path)
    ts.send(event)

    done.wait(timeout=2.0)
    t.join(timeout=2.0)

    assert len(received) == 1
    parsed = json.loads(received[0].decode())
    assert parsed["type"] == "session_start"
    assert parsed["session_id"] == "s1"


def test_telemetry_socket_silent_on_missing_socket(tmp_path):
    """send() must not raise when the socket path does not exist."""
    sock_path = str(tmp_path / "nonexistent.sock")
    ts = TelemetrySocket(sock_path)
    # Must not raise — any OSError is silently swallowed after one stderr print
    ts.send({"type": "session_start", "session_id": "x"})


# ---------------------------------------------------------------------------
# detect_provider
# ---------------------------------------------------------------------------


def test_detect_provider_anthropic():
    assert detect_provider("https://api.anthropic.com/v1/messages") == "anthropic"


def test_detect_provider_azure():
    assert detect_provider("https://myendpoint.openai.azure.com/deployments") == "azure-openai"


def test_detect_provider_openai():
    assert detect_provider("https://api.openai.com/v1/chat/completions") == "openai"


def test_detect_provider_google():
    assert detect_provider("https://generativelanguage.googleapis.com/v1beta/models") == "google"


def test_detect_provider_unknown():
    assert detect_provider("https://example.com/v1/messages") == "unknown"


# ---------------------------------------------------------------------------
# Event builders
# ---------------------------------------------------------------------------


def test_build_session_start():
    evt = build_session_start(
        session_id="sess-abc",
        agent_id="agent-1",
        model="claude-opus-4-6",
        provider="anthropic",
        sdk_version="0.1.0",
    )
    assert evt["type"] == "session_start"
    assert evt["session_id"] == "sess-abc"
    assert evt["provider"] == "anthropic"
    assert "ts" in evt
    assert isinstance(evt["started_at_ns"], int)
    assert evt["started_at_ns"] > 0


def test_build_turn_start():
    evt = build_turn_start(
        session_id="sess-abc",
        turn_id="turn-1",
        turn_number=1,
        model="claude-opus-4-6",
        provider="anthropic",
        system_prompt="You are helpful.",
        messages=[{"role": "user", "content": "Hello"}],
        tools_declared=None,
        tool_choice=None,
        temperature=0.7,
        max_tokens=1024,
        thinking_budget=None,
        stream=True,
    )
    assert evt["type"] == "turn_start"
    assert evt["system_prompt_hash"] is not None
    assert evt["message_count"] == 1
    assert evt["stream"] is True
    assert "ts" in evt
    assert isinstance(evt["started_at_ns"], int)
    assert evt["started_at_ns"] > 0


def test_build_turn_start_no_system_prompt():
    evt = build_turn_start(
        session_id="sess-abc",
        turn_id="turn-2",
        turn_number=2,
        model="claude-opus-4-6",
        provider="anthropic",
        system_prompt=None,
        messages=[],
    )
    assert evt["system_prompt_hash"] is None
    assert evt["message_count"] == 0
    assert evt["tools_count"] == 0


def test_build_api_response_meta():
    evt = build_api_response_meta(
        session_id="sess-abc",
        turn_id="turn-1",
        turn_number=1,
        model="claude-opus-4-6",
        provider="anthropic",
        input_tokens=500,
        output_tokens=100,
        cache_read_tokens=0,
        cache_write_tokens=0,
        stop_reason="end_turn",
        api_duration_ms=1200,
        first_chunk_ms=300,
        chunks_received=10,
        block_counts={"text": 1},
        thinking_text=None,
        final_response_text="Hello there",
    )
    assert evt["type"] == "api_response_meta"
    assert evt["input_tokens"] == 500
    assert evt["stop_reason"] == "end_turn"
    assert "ts" in evt


def test_build_tool_call():
    evt = build_tool_call(
        session_id="sess-abc",
        turn_id="turn-1",
        turn_number=1,
        iteration=0,
        tool_call_id="tc-001",
        tool_name="bash",
        tool_input={"command": "ls"},
    )
    assert evt["type"] == "tool_call"
    assert evt["tool_name"] == "bash"
    assert evt["tool_input"] == {"command": "ls"}
    assert evt["tool_input_hash"].startswith("sha256:")
    assert "ts" in evt
    assert isinstance(evt["ts_ns"], int)
    assert evt["ts_ns"] > 0


def test_build_turn_complete():
    evt = build_turn_complete(
        session_id="sess-abc",
        turn_id="turn-1",
        turn_number=1,
        duration_ms=2500,
        tool_call_count=3,
        thinking_blocks=1,
        final_response_text="Done.",
    )
    assert evt["type"] == "turn_complete"
    assert evt["duration_ms"] == 2500
    assert evt["tool_call_count"] == 3
    assert evt["thinking_blocks"] == 1
    assert "ts" in evt
    assert isinstance(evt["ended_at_ns"], int)
    assert evt["ended_at_ns"] > 0


def test_build_session_end():
    evt = build_session_end(
        session_id="sess-abc",
        total_turns=5,
        total_tool_calls=12,
        total_input_tokens=10000,
        total_output_tokens=2000,
        duration_ms=30000,
    )
    assert evt["type"] == "session_end"
    assert evt["total_turns"] == 5
    assert evt["total_input_tokens"] == 10000
    assert "ts" in evt
    assert isinstance(evt["ended_at_ns"], int)
    assert evt["ended_at_ns"] > 0


def test_build_health():
    evt = build_health(
        session_id="sess-abc",
        event="api_error",
        detail="connection timeout",
        value_ms=5000,
    )
    assert evt["type"] == "llm_health"
    assert evt["event"] == "api_error"
    assert evt["detail"] == "connection timeout"
    assert evt["value_ms"] == 5000
    assert "ts" in evt


def test_build_health_minimal():
    evt = build_health(session_id="sess-abc", event="startup")
    assert evt["type"] == "llm_health"
    assert evt.get("detail") is None
    assert evt.get("value_ms") is None
    assert "ts" in evt


# ---------------------------------------------------------------------------
# Internal helpers (imported via module for coverage)
# ---------------------------------------------------------------------------


def test_hash_str_format():
    from telemetry import _hash_str

    h = _hash_str("hello")
    assert h.startswith("sha256:")
    assert len(h) == len("sha256:") + 64  # 64 hex chars = 32 bytes


def test_hash_json_deterministic():
    from telemetry import _hash_json

    h1 = _hash_json({"b": 2, "a": 1})
    h2 = _hash_json({"a": 1, "b": 2})
    assert h1 == h2  # sort_keys=True guarantees stability


def test_tools_count_with_tools():
    evt = build_turn_start(
        session_id="s",
        turn_id="t",
        turn_number=1,
        model="m",
        provider="p",
        system_prompt=None,
        messages=[],
        tools_declared=[{"name": "bash"}, {"name": "read"}],
    )
    assert evt["tools_count"] == 2
