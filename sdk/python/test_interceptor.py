"""Tests for interceptor.py — AnthropicSSEParser, OpenAISSEParser, HttpxInterceptor."""

import json

import pytest

from interceptor import AnthropicSSEParser, OpenAISSEParser, HttpxInterceptor


# ---------------------------------------------------------------------------
# AnthropicSSEParser
# ---------------------------------------------------------------------------


def test_anthropic_sse_parser_reassembles_tool_call():
    """Feed chunks with partial json_buf, verify complete tool_input at content_block_stop."""
    parser = AnthropicSSEParser()
    chunks = [
        {
            "type": "content_block_start",
            "index": 0,
            "content_block": {
                "type": "tool_use",
                "id": "toolu_abc",
                "name": "bash",
                "input": {},
            },
        },
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "input_json_delta", "partial_json": '{"command":'},
        },
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "input_json_delta", "partial_json": '"ls /etc"}'},
        },
        {"type": "content_block_stop", "index": 0},
        {
            "type": "message_delta",
            "delta": {"stop_reason": "tool_use"},
            "usage": {"output_tokens": 25},
        },
    ]
    tool_calls = []
    for chunk in chunks:
        result = parser.feed(chunk)
        if result:
            tool_calls.extend(result.get("tool_calls", []))

    assert len(tool_calls) == 1
    assert tool_calls[0]["tool_name"] == "bash"
    assert tool_calls[0]["tool_input"] == {"command": "ls /etc"}
    assert tool_calls[0]["tool_call_id"] == "toolu_abc"


def test_anthropic_sse_parser_reassembles_text_block():
    """Accumulate text_delta chunks, get full text at content_block_stop."""
    parser = AnthropicSSEParser()
    chunks = [
        {
            "type": "content_block_start",
            "index": 0,
            "content_block": {"type": "text", "text": ""},
        },
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "text_delta", "text": "Hello, "},
        },
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "text_delta", "text": "world!"},
        },
        {"type": "content_block_stop", "index": 0},
    ]
    final_text = None
    for chunk in chunks:
        result = parser.feed(chunk)
        if result and "final_text" in result:
            final_text = result["final_text"]

    assert final_text == "Hello, world!"


def test_anthropic_sse_parser_thinking_block():
    """Accumulate thinking_delta chunks, get thinking_text at content_block_stop."""
    parser = AnthropicSSEParser()
    chunks = [
        {
            "type": "content_block_start",
            "index": 0,
            "content_block": {"type": "thinking", "thinking": ""},
        },
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "thinking_delta", "thinking": "Let me think..."},
        },
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "thinking_delta", "thinking": " step by step."},
        },
        {"type": "content_block_stop", "index": 0},
    ]
    thinking_text = None
    for chunk in chunks:
        result = parser.feed(chunk)
        if result and "thinking_text" in result:
            thinking_text = result["thinking_text"]

    assert thinking_text == "Let me think... step by step."


def test_anthropic_sse_parser_returns_none_before_stop():
    """feed() returns None for all chunk types before content_block_stop."""
    parser = AnthropicSSEParser()
    chunks = [
        {
            "type": "content_block_start",
            "index": 0,
            "content_block": {"type": "text", "text": ""},
        },
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "text_delta", "text": "partial"},
        },
        {"type": "message_start", "message": {"usage": {"input_tokens": 10}}},
    ]
    for chunk in chunks:
        assert parser.feed(chunk) is None


def test_anthropic_sse_parser_message_delta_updates_usage():
    """message_delta event updates stop_reason and usage."""
    parser = AnthropicSSEParser()
    parser.feed(
        {
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn"},
            "usage": {"output_tokens": 42},
        }
    )
    assert parser.stop_reason == "end_turn"
    assert parser.usage.get("output_tokens") == 42


def test_anthropic_sse_parser_message_start_updates_usage():
    """message_start event updates usage from message.usage."""
    parser = AnthropicSSEParser()
    parser.feed(
        {
            "type": "message_start",
            "message": {"usage": {"input_tokens": 100, "output_tokens": 0}},
        }
    )
    assert parser.usage.get("input_tokens") == 100


def test_anthropic_sse_parser_multiple_blocks():
    """Multiple blocks at different indices are tracked independently."""
    parser = AnthropicSSEParser()
    # Block 0: text
    parser.feed(
        {
            "type": "content_block_start",
            "index": 0,
            "content_block": {"type": "text", "text": ""},
        }
    )
    # Block 1: tool_use
    parser.feed(
        {
            "type": "content_block_start",
            "index": 1,
            "content_block": {
                "type": "tool_use",
                "id": "toolu_xyz",
                "name": "read_file",
                "input": {},
            },
        }
    )
    parser.feed(
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "text_delta", "text": "here"},
        }
    )
    parser.feed(
        {
            "type": "content_block_delta",
            "index": 1,
            "delta": {"type": "input_json_delta", "partial_json": '{"path":"/etc"}'},
        }
    )
    result0 = parser.feed({"type": "content_block_stop", "index": 0})
    result1 = parser.feed({"type": "content_block_stop", "index": 1})

    assert result0["final_text"] == "here"
    assert result1["tool_calls"][0]["tool_name"] == "read_file"
    assert result1["tool_calls"][0]["tool_input"] == {"path": "/etc"}


def test_anthropic_sse_parser_reset():
    """reset() clears all accumulated state."""
    parser = AnthropicSSEParser()
    parser.feed(
        {
            "type": "message_delta",
            "delta": {"stop_reason": "tool_use"},
            "usage": {"output_tokens": 10},
        }
    )
    parser.reset()
    assert parser.stop_reason is None
    assert parser.usage == {}


def test_anthropic_sse_parser_unknown_type_returns_none():
    """Unknown event types return None without error."""
    parser = AnthropicSSEParser()
    result = parser.feed({"type": "ping"})
    assert result is None


# ---------------------------------------------------------------------------
# OpenAISSEParser
# ---------------------------------------------------------------------------


def test_openai_sse_parser_reassembles_tool_call():
    """Accumulate partial arguments across chunks, emit at finish_reason."""
    parser = OpenAISSEParser()
    chunks = [
        {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "call_abc",
                                "function": {"name": "bash", "arguments": ""},
                            }
                        ]
                    },
                    "finish_reason": None,
                }
            ]
        },
        {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "function": {"arguments": '{"command":'},
                            }
                        ]
                    },
                    "finish_reason": None,
                }
            ]
        },
        {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "function": {"arguments": '"ls /tmp"}'},
                            }
                        ]
                    },
                    "finish_reason": None,
                }
            ]
        },
        {
            "choices": [
                {
                    "delta": {},
                    "finish_reason": "tool_calls",
                }
            ]
        },
    ]

    result = None
    for chunk in chunks:
        r = parser.feed(chunk)
        if r is not None:
            result = r

    assert result is not None
    assert len(result["tool_calls"]) == 1
    assert result["tool_calls"][0]["tool_name"] == "bash"
    assert result["tool_calls"][0]["tool_input"] == {"command": "ls /tmp"}
    assert result["tool_calls"][0]["tool_call_id"] == "call_abc"


def test_openai_sse_parser_text_accumulation():
    """Text content accumulates and is emitted at finish_reason."""
    parser = OpenAISSEParser()
    chunks = [
        {
            "choices": [
                {"delta": {"content": "Hello"}, "finish_reason": None}
            ]
        },
        {
            "choices": [
                {"delta": {"content": ", world!"}, "finish_reason": None}
            ]
        },
        {
            "choices": [
                {"delta": {}, "finish_reason": "stop"}
            ]
        },
    ]

    result = None
    for chunk in chunks:
        r = parser.feed(chunk)
        if r is not None:
            result = r

    assert result is not None
    assert result["final_text"] == "Hello, world!"
    assert result["finish_reason"] == "stop"
    assert result["tool_calls"] == []


def test_openai_sse_parser_returns_none_before_finish():
    """feed() returns None for all chunks where finish_reason is None/absent."""
    parser = OpenAISSEParser()
    chunks = [
        {"choices": [{"delta": {"content": "Hello"}, "finish_reason": None}]},
        {"choices": [{"delta": {"content": " there"}, "finish_reason": None}]},
    ]
    for chunk in chunks:
        assert parser.feed(chunk) is None


def test_openai_sse_parser_multiple_tool_calls():
    """Multiple tool calls at different indices are all collected."""
    parser = OpenAISSEParser()
    chunks = [
        {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "call_1",
                                "function": {"name": "bash", "arguments": '{"cmd":"ls"}'},
                            },
                            {
                                "index": 1,
                                "id": "call_2",
                                "function": {"name": "read", "arguments": '{"path":"/"}'},
                            },
                        ]
                    },
                    "finish_reason": None,
                }
            ]
        },
        {
            "choices": [
                {"delta": {}, "finish_reason": "tool_calls"}
            ]
        },
    ]

    result = None
    for chunk in chunks:
        r = parser.feed(chunk)
        if r is not None:
            result = r

    assert result is not None
    assert len(result["tool_calls"]) == 2
    names = {tc["tool_name"] for tc in result["tool_calls"]}
    assert names == {"bash", "read"}


def test_openai_sse_parser_bad_json_fallback():
    """Malformed arguments JSON falls back to empty dict without raising."""
    parser = OpenAISSEParser()
    chunks = [
        {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "call_x",
                                "function": {"name": "broken", "arguments": "{NOT JSON"},
                            }
                        ]
                    },
                    "finish_reason": None,
                }
            ]
        },
        {
            "choices": [
                {"delta": {}, "finish_reason": "tool_calls"}
            ]
        },
    ]

    result = None
    for chunk in chunks:
        r = parser.feed(chunk)
        if r is not None:
            result = r

    assert result is not None
    assert result["tool_calls"][0]["tool_input"] == {}


def test_openai_sse_parser_reset():
    """reset() clears all accumulated state."""
    parser = OpenAISSEParser()
    parser.feed(
        {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "call_x",
                                "function": {"name": "bash", "arguments": '{"x":1}'},
                            }
                        ]
                    },
                    "finish_reason": None,
                }
            ]
        }
    )
    parser.reset()
    assert parser.finish_reason is None
    assert parser._tool_calls == {}
    assert parser._text_buf == ""


# ---------------------------------------------------------------------------
# HttpxInterceptor — install() is silent when httpx not importable
# ---------------------------------------------------------------------------


def test_httpx_interceptor_install_no_httpx(monkeypatch):
    """install() must not raise when httpx is not importable."""
    import sys

    # Remove httpx from sys.modules if present, and block import
    monkeypatch.setitem(sys.modules, "httpx", None)  # None causes ImportError

    from interceptor import HttpxInterceptor
    from telemetry import TelemetrySocket

    interceptor = HttpxInterceptor(sock=TelemetrySocket("/tmp/nonexistent.sock"))
    # Should complete without raising
    interceptor.install()


def test_httpx_interceptor_default_state():
    """HttpxInterceptor initializes with expected default values."""
    from interceptor import HttpxInterceptor
    from telemetry import TelemetrySocket

    sock = TelemetrySocket("/tmp/test.sock")
    interceptor = HttpxInterceptor(sock=sock)

    assert interceptor._agent_id == "unknown"
    assert interceptor._turn_number == 0
    assert interceptor._total_turns == 0
    assert interceptor._total_tool_calls == 0
    assert interceptor._total_input_tokens == 0
    assert interceptor._total_output_tokens == 0
    assert interceptor._session_start_sent is False
    assert isinstance(interceptor._session_id, str)
    assert len(interceptor._session_id) == 36  # UUID4 format


# ---------------------------------------------------------------------------
# Helper methods
# ---------------------------------------------------------------------------


def test_is_llm_url():
    """_is_llm_url returns True for known LLM paths."""
    from interceptor import HttpxInterceptor
    from telemetry import TelemetrySocket

    h = HttpxInterceptor(sock=TelemetrySocket("/tmp/test.sock"))
    assert h._is_llm_url("https://api.anthropic.com/v1/messages") is True
    assert h._is_llm_url("https://api.openai.com/v1/chat/completions") is True
    assert h._is_llm_url("https://api.openai.com/v1/complete") is True
    assert h._is_llm_url("https://example.com/api/data") is False


def test_extract_system_string(monkeypatch):
    """_extract_system handles plain string system prompts."""
    from interceptor import HttpxInterceptor
    from telemetry import TelemetrySocket

    h = HttpxInterceptor(sock=TelemetrySocket("/tmp/test.sock"))
    body = {"system": "You are helpful."}
    assert h._extract_system(body, "anthropic") == "You are helpful."


def test_extract_system_anthropic_blocks(monkeypatch):
    """_extract_system handles Anthropic multi-block system (list of dicts)."""
    from interceptor import HttpxInterceptor
    from telemetry import TelemetrySocket

    h = HttpxInterceptor(sock=TelemetrySocket("/tmp/test.sock"))
    body = {
        "system": [
            {"type": "text", "text": "Block one."},
            {"type": "text", "text": " Block two."},
        ]
    }
    result = h._extract_system(body, "anthropic")
    assert "Block one." in result
    assert "Block two." in result


def test_extract_system_none():
    """_extract_system returns None when system is absent."""
    from interceptor import HttpxInterceptor
    from telemetry import TelemetrySocket

    h = HttpxInterceptor(sock=TelemetrySocket("/tmp/test.sock"))
    assert h._extract_system({}, "anthropic") is None


def test_extract_thinking_budget():
    """_extract_thinking_budget pulls thinking budget from Anthropic body."""
    from interceptor import HttpxInterceptor
    from telemetry import TelemetrySocket

    h = HttpxInterceptor(sock=TelemetrySocket("/tmp/test.sock"))
    body = {
        "thinking": {"type": "enabled", "budget_tokens": 10000}
    }
    assert h._extract_thinking_budget(body, "anthropic") == 10000
    assert h._extract_thinking_budget({}, "anthropic") is None
