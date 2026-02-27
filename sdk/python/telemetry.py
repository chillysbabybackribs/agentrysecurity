"""
telemetry.py — Python SDK telemetry primitives for AgentEDR.

Provides:
  - TelemetrySocket: non-blocking SOCK_DGRAM Unix socket sender
  - detect_provider(url): maps API URL to provider string
  - Event builder functions: build_session_start, build_turn_start, etc.
  - Internal helpers: _now, _hash_str, _hash_json

All stdlib only: hashlib, json, socket, datetime, uuid.
"""

import hashlib
import json
import socket
import sys
import time
from datetime import datetime, timezone
from typing import Any, Optional


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _now() -> str:
    """Return current UTC time as an ISO8601 string with 'Z' suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _now_ns() -> int:
    """Return current time as integer nanoseconds since the Unix epoch (Python 3.7+)."""
    return time.time_ns()


def _hash_str(s: str) -> str:
    """Return 'sha256:<hex>' digest of the UTF-8 encoding of s."""
    return "sha256:" + hashlib.sha256(s.encode()).hexdigest()


def _hash_json(obj: Any) -> str:
    """Return 'sha256:<hex>' digest of the canonical JSON encoding of obj."""
    return "sha256:" + hashlib.sha256(
        json.dumps(obj, sort_keys=True).encode()
    ).hexdigest()


# ---------------------------------------------------------------------------
# TelemetrySocket
# ---------------------------------------------------------------------------


class TelemetrySocket:
    """Non-blocking SOCK_DGRAM Unix socket sender.

    Creates a new socket per send(), calls sendto(), closes immediately.
    On any OSError the error is printed to stderr once; all subsequent
    send() calls are silently dropped.
    """

    def __init__(self, path: str) -> None:
        self._path = path
        self._failed = False

    def send(self, event: dict) -> None:
        """JSON-encode event and send as a single datagram.

        Silently swallows all errors after printing the first one to stderr.
        """
        if self._failed:
            return
        try:
            payload = json.dumps(event).encode()
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                sock.sendto(payload, self._path)
            finally:
                sock.close()
        except OSError as exc:
            print(f"[telemetry] send error: {exc}", file=sys.stderr)
            self._failed = True


# ---------------------------------------------------------------------------
# Provider detection
# ---------------------------------------------------------------------------


def detect_provider(url: str) -> str:
    """Map an API base URL to a provider string.

    Checks in priority order so that the more-specific 'openai.azure.com'
    is matched before the generic 'api.openai.com'.
    """
    if "api.anthropic.com" in url:
        return "anthropic"
    if "openai.azure.com" in url:
        return "azure-openai"
    if "api.openai.com" in url:
        return "openai"
    if "generativelanguage.googleapis.com" in url:
        return "google"
    return "unknown"


# ---------------------------------------------------------------------------
# Event builders
# ---------------------------------------------------------------------------


def build_session_start(
    session_id: str,
    agent_id: str,
    model: str,
    provider: str,
    sdk_version: str,
) -> dict:
    return {
        "type": "session_start",
        "ts": _now(),
        "started_at_ns": _now_ns(),
        "session_id": session_id,
        "agent_id": agent_id,
        "model": model,
        "provider": provider,
        "sdk_version": sdk_version,
    }


def build_turn_start(
    session_id: str,
    turn_id: str,
    turn_number: int,
    model: str,
    provider: str,
    system_prompt: Optional[str],
    messages: list,
    tools_declared: Optional[list] = None,
    tool_choice: Optional[Any] = None,
    temperature: Optional[float] = None,
    max_tokens: Optional[int] = None,
    thinking_budget: Optional[int] = None,
    stream: bool = False,
) -> dict:
    evt: dict = {
        "type": "turn_start",
        "ts": _now(),
        "started_at_ns": _now_ns(),
        "session_id": session_id,
        "turn_id": turn_id,
        "turn_number": turn_number,
        "model": model,
        "provider": provider,
        "system_prompt_hash": _hash_str(system_prompt) if system_prompt else None,
        "message_count": len(messages),
        "tools_count": len(tools_declared or []),
        "stream": stream,
    }
    if tools_declared is not None:
        evt["tools_declared"] = tools_declared
    if tool_choice is not None:
        evt["tool_choice"] = tool_choice
    if temperature is not None:
        evt["temperature"] = temperature
    if max_tokens is not None:
        evt["max_tokens"] = max_tokens
    if thinking_budget is not None:
        evt["thinking_budget"] = thinking_budget
    return evt


def build_api_response_meta(
    session_id: str,
    turn_id: str,
    turn_number: int,
    model: str,
    provider: str,
    input_tokens: Optional[int],
    output_tokens: Optional[int],
    cache_read_tokens: Optional[int],
    cache_write_tokens: Optional[int],
    stop_reason: Optional[str],
    api_duration_ms: Optional[int],
    first_chunk_ms: Optional[int],
    chunks_received: Optional[int],
    block_counts: Optional[dict],
    thinking_text: Optional[str],
    final_response_text: Optional[str],
) -> dict:
    return {
        "type": "api_response_meta",
        "ts": _now(),
        "session_id": session_id,
        "turn_id": turn_id,
        "turn_number": turn_number,
        "model": model,
        "provider": provider,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_read_tokens": cache_read_tokens,
        "cache_write_tokens": cache_write_tokens,
        "stop_reason": stop_reason,
        "api_duration_ms": api_duration_ms,
        "first_chunk_ms": first_chunk_ms,
        "chunks_received": chunks_received,
        "block_counts": block_counts,
        "thinking_text": thinking_text,
        "final_response_text": final_response_text,
    }


def build_tool_call(
    session_id: str,
    turn_id: str,
    turn_number: int,
    iteration: int,
    tool_call_id: str,
    tool_name: str,
    tool_input: Any,
) -> dict:
    return {
        "type": "tool_call",
        "ts": _now(),
        "ts_ns": _now_ns(),
        "session_id": session_id,
        "turn_id": turn_id,
        "turn_number": turn_number,
        "iteration": iteration,
        "tool_call_id": tool_call_id,
        "tool_name": tool_name,
        "tool_input": tool_input,
        "tool_input_hash": _hash_json(tool_input),
    }


def build_turn_complete(
    session_id: str,
    turn_id: str,
    turn_number: int,
    duration_ms: int,
    tool_call_count: int,
    thinking_blocks: int,
    final_response_text: Optional[str],
) -> dict:
    return {
        "type": "turn_complete",
        "ts": _now(),
        "ended_at_ns": _now_ns(),
        "session_id": session_id,
        "turn_id": turn_id,
        "turn_number": turn_number,
        "duration_ms": duration_ms,
        "tool_call_count": tool_call_count,
        "thinking_blocks": thinking_blocks,
        "final_response_text": final_response_text,
    }


def build_session_end(
    session_id: str,
    total_turns: int,
    total_tool_calls: int,
    total_input_tokens: int,
    total_output_tokens: int,
    duration_ms: int,
) -> dict:
    return {
        "type": "session_end",
        "ts": _now(),
        "ended_at_ns": _now_ns(),
        "session_id": session_id,
        "total_turns": total_turns,
        "total_tool_calls": total_tool_calls,
        "total_input_tokens": total_input_tokens,
        "total_output_tokens": total_output_tokens,
        "duration_ms": duration_ms,
    }


def build_health(
    session_id: str,
    event: str,
    detail: Optional[str] = None,
    value_ms: Optional[int] = None,
) -> dict:
    evt: dict = {
        "type": "llm_health",
        "ts": _now(),
        "session_id": session_id,
        "event": event,
        "detail": detail,
        "value_ms": value_ms,
    }
    return evt
