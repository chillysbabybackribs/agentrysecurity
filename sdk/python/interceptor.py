"""
interceptor.py — httpx monkey-patch interceptor + Anthropic/OpenAI SSE parsers.

Intercepts httpx.Client.send(), wraps streaming responses to accumulate SSE
chunks, emits complete tool-call events only after all argument fragments have
arrived (content_block_stop / finish_reason), and sends telemetry events to
TelemetrySocket.

Accumulation invariant
-----------------------
- AnthropicSSEParser.feed() returns None for every chunk type *except*
  content_block_stop, which returns a completed result dict.
- OpenAISSEParser.feed() returns None for every chunk where finish_reason is
  absent/None; returns a result dict only when finish_reason is set.
"""

import json
import time
import uuid
from typing import Any, Optional

from telemetry import (
    TelemetrySocket,
    build_api_response_meta,
    build_session_start,
    build_tool_call,
    build_turn_complete,
    build_turn_start,
    detect_provider,
)

_SDK_VERSION = "0.1.0"


# ---------------------------------------------------------------------------
# AnthropicSSEParser
# ---------------------------------------------------------------------------


class AnthropicSSEParser:
    """Stateful parser for Anthropic streaming (SSE) responses.

    Accumulates content_block_delta fragments by index; emits a completed
    result dict only at content_block_stop.
    """

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        """Clear all accumulated state."""
        self._blocks: dict[int, dict] = {}
        self._usage: dict = {}
        self._stop_reason: Optional[str] = None

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def stop_reason(self) -> Optional[str]:
        return self._stop_reason

    @property
    def usage(self) -> dict:
        return self._usage

    # ------------------------------------------------------------------
    # Core feed method
    # ------------------------------------------------------------------

    def feed(self, chunk: dict) -> Optional[dict]:
        """Feed one parsed SSE chunk.

        Returns a result dict when a content block completes; None otherwise.
        """
        event_type = chunk.get("type")

        if event_type == "content_block_start":
            idx = chunk["index"]
            cb = chunk["content_block"]
            self._blocks[idx] = {
                "type": cb.get("type", "text"),
                "id": cb.get("id", ""),
                "name": cb.get("name", ""),
                "text": "",
                "json_buf": "",
            }
            return None

        if event_type == "content_block_delta":
            idx = chunk["index"]
            delta = chunk.get("delta", {})
            block = self._blocks.get(idx)
            if block is None:
                return None
            delta_type = delta.get("type", "")
            if delta_type == "text_delta":
                block["text"] += delta.get("text", "")
            elif delta_type == "input_json_delta":
                block["json_buf"] += delta.get("partial_json", "")
            elif delta_type == "thinking_delta":
                block["text"] += delta.get("thinking", "")
            return None

        if event_type == "content_block_stop":
            idx = chunk["index"]
            block = self._blocks.pop(idx, None)
            if block is None:
                return None
            btype = block["type"]
            if btype == "tool_use":
                try:
                    parsed_input = json.loads(block["json_buf"]) if block["json_buf"] else {}
                except json.JSONDecodeError:
                    parsed_input = {}
                return {
                    "tool_calls": [
                        {
                            "tool_call_id": block["id"],
                            "tool_name": block["name"],
                            "tool_input": parsed_input,
                        }
                    ]
                }
            if btype == "text":
                return {"final_text": block["text"]}
            if btype == "thinking":
                return {"thinking_text": block["text"]}
            return None

        if event_type == "message_delta":
            delta = chunk.get("delta", {})
            if "stop_reason" in delta:
                self._stop_reason = delta["stop_reason"]
            self._usage.update(chunk.get("usage", {}))
            return None

        if event_type == "message_start":
            msg_usage = chunk.get("message", {}).get("usage", {})
            self._usage.update(msg_usage)
            return None

        # All other event types (ping, error, etc.)
        return None


# ---------------------------------------------------------------------------
# OpenAISSEParser
# ---------------------------------------------------------------------------


class OpenAISSEParser:
    """Stateful parser for OpenAI streaming (SSE) responses.

    Accumulates tool-call argument fragments by index; emits a completed
    result dict only when finish_reason is set.
    """

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        """Clear all accumulated state."""
        self._tool_calls: dict[int, dict] = {}
        self._text_buf: str = ""
        self._finish_reason: Optional[str] = None

    @property
    def finish_reason(self) -> Optional[str]:
        return self._finish_reason

    def feed(self, chunk: dict) -> Optional[dict]:
        """Feed one parsed SSE chunk.

        Returns a result dict when finish_reason is set; None otherwise.
        """
        choices = chunk.get("choices", [])
        if not choices:
            return None

        choice = choices[0]
        delta = choice.get("delta", {})

        # Accumulate text content
        content = delta.get("content")
        if content:
            self._text_buf += content

        # Accumulate tool-call fragments
        for item in delta.get("tool_calls", []):
            idx = item.get("index", 0)
            if idx not in self._tool_calls:
                self._tool_calls[idx] = {"id": "", "name": "", "args_buf": ""}
            tc = self._tool_calls[idx]
            if "id" in item:
                tc["id"] = item["id"]
            func = item.get("function", {})
            if "name" in func:
                tc["name"] = func["name"]
            args_fragment = func.get("arguments", "")
            if args_fragment:
                tc["args_buf"] += args_fragment

        # Emit only when finish_reason is present
        finish_reason = choice.get("finish_reason")
        if finish_reason:
            self._finish_reason = finish_reason
            tool_calls_out = []
            for idx in sorted(self._tool_calls):
                tc = self._tool_calls[idx]
                try:
                    parsed_args = json.loads(tc["args_buf"]) if tc["args_buf"] else {}
                except json.JSONDecodeError:
                    parsed_args = {}
                tool_calls_out.append(
                    {
                        "tool_call_id": tc["id"],
                        "tool_name": tc["name"],
                        "tool_input": parsed_args,
                    }
                )
            return {
                "tool_calls": tool_calls_out,
                "final_text": self._text_buf,
                "finish_reason": finish_reason,
            }

        return None


# ---------------------------------------------------------------------------
# HttpxInterceptor
# ---------------------------------------------------------------------------

_LLM_PATH_FRAGMENTS = ("/v1/messages", "/v1/chat/completions", "/v1/complete")


class HttpxInterceptor:
    """Monkey-patches httpx.Client.send to capture LLM request/response telemetry.

    Install with interceptor.install(). Silent no-op if httpx is not installed.
    """

    def __init__(self, sock: Optional[TelemetrySocket] = None) -> None:
        self._sock = sock or TelemetrySocket("/tmp/agentedr-telemetry.sock")
        self._session_id = str(uuid.uuid4())
        self._agent_id = "unknown"
        self._turn_number = 0
        self._total_turns = 0
        self._total_tool_calls = 0
        self._total_input_tokens = 0
        self._total_output_tokens = 0
        self._session_start_ms = int(time.time() * 1000)
        self._session_start_sent = False

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def install(self) -> None:
        """Monkey-patch httpx.Client.send. Silent if httpx not installed."""
        try:
            import httpx  # type: ignore
        except (ImportError, TypeError):
            # TypeError is raised when sys.modules entry is None (monkeypatched in tests)
            return

        interceptor = self
        original_send = httpx.Client.send

        def patched_send(client_self, request, **kwargs):
            return interceptor._intercept_sync(client_self, request, kwargs, original_send)

        httpx.Client.send = patched_send

    # ------------------------------------------------------------------
    # Interception
    # ------------------------------------------------------------------

    def _intercept_sync(self, client, request, kwargs: dict, original_send):
        """Core interception logic for synchronous httpx requests."""
        url = str(request.url)
        provider = detect_provider(url)

        # Pass through non-LLM requests immediately
        if provider == "unknown" and not self._is_llm_url(url):
            return original_send(client, request, **kwargs)

        # Parse request body; pass through on failure
        try:
            body = json.loads(request.content)
        except (json.JSONDecodeError, Exception):
            return original_send(client, request, **kwargs)

        model = body.get("model", "unknown")

        # Emit session_start once
        if not self._session_start_sent:
            self._sock.send(
                build_session_start(
                    session_id=self._session_id,
                    agent_id=self._agent_id,
                    model=model,
                    provider=provider,
                    sdk_version=_SDK_VERSION,
                )
            )
            self._session_start_sent = True

        turn_id = str(uuid.uuid4())
        self._turn_number += 1
        turn_number = self._turn_number

        system_prompt = self._extract_system(body, provider)
        tools = self._extract_tools(body, provider)
        thinking_budget = self._extract_thinking_budget(body, provider)
        messages = body.get("messages", [])
        stream = bool(body.get("stream", False))

        self._sock.send(
            build_turn_start(
                session_id=self._session_id,
                turn_id=turn_id,
                turn_number=turn_number,
                model=model,
                provider=provider,
                system_prompt=system_prompt,
                messages=messages,
                tools_declared=tools if tools else None,
                tool_choice=body.get("tool_choice"),
                temperature=body.get("temperature"),
                max_tokens=body.get("max_tokens"),
                thinking_budget=thinking_budget,
                stream=stream,
            )
        )

        t_start = time.time()
        response = original_send(client, request, **kwargs)

        if stream:
            return self._wrap_stream_sync(
                response, provider, turn_id, turn_number, t_start, model
            )
        else:
            self._handle_non_stream(
                response, provider, turn_id, turn_number, t_start, model
            )
            return response

    # ------------------------------------------------------------------
    # Streaming wrapper
    # ------------------------------------------------------------------

    def _wrap_stream_sync(self, response, provider, turn_id, turn_number, t_start, model):
        """Replace response.__iter__ with a version that parses SSE events."""
        interceptor = self
        original_iter = response.__iter__

        if provider == "anthropic":
            parser = AnthropicSSEParser()
        else:
            parser = OpenAISSEParser()

        tool_calls_collected: list = []
        final_text: Optional[str] = None
        thinking_text: Optional[str] = None
        chunks_received = 0
        first_chunk_ms: Optional[int] = None

        def _patched_iter():
            nonlocal chunks_received, first_chunk_ms, final_text, thinking_text

            for line in original_iter():
                # Yield to the caller BEFORE parsing
                yield line

                if first_chunk_ms is None:
                    first_chunk_ms = int((time.time() - t_start) * 1000)

                # Parse SSE data: lines only
                if isinstance(line, bytes):
                    line_str = line.decode("utf-8", errors="replace")
                else:
                    line_str = str(line)

                line_str = line_str.rstrip("\r\n")
                if not line_str.startswith("data:"):
                    continue
                data_part = line_str[len("data:"):].strip()
                if data_part in ("[DONE]", ""):
                    continue

                try:
                    chunk_dict = json.loads(data_part)
                except json.JSONDecodeError:
                    continue

                chunks_received += 1
                result = parser.feed(chunk_dict)
                if result is None:
                    continue

                for tc in result.get("tool_calls", []):
                    interceptor._total_tool_calls += 1
                    interceptor._sock.send(
                        build_tool_call(
                            session_id=interceptor._session_id,
                            turn_id=turn_id,
                            turn_number=turn_number,
                            iteration=len(tool_calls_collected),
                            tool_call_id=tc["tool_call_id"],
                            tool_name=tc["tool_name"],
                            tool_input=tc["tool_input"],
                        )
                    )
                    tool_calls_collected.append(tc)

                if "final_text" in result:
                    final_text = result["final_text"]
                if "thinking_text" in result:
                    thinking_text = result["thinking_text"]

            # Stream exhausted — emit summary events
            api_duration_ms = int((time.time() - t_start) * 1000)

            if isinstance(parser, AnthropicSSEParser):
                usage = parser.usage
                input_tokens = usage.get("input_tokens")
                output_tokens = usage.get("output_tokens")
                cache_read = usage.get("cache_read_input_tokens")
                cache_write = usage.get("cache_creation_input_tokens")
                stop_reason = parser.stop_reason
            else:
                input_tokens = None
                output_tokens = None
                cache_read = None
                cache_write = None
                stop_reason = parser.finish_reason

            if input_tokens:
                interceptor._total_input_tokens += input_tokens
            if output_tokens:
                interceptor._total_output_tokens += output_tokens

            block_counts: dict = {}
            if tool_calls_collected:
                block_counts["tool_use"] = len(tool_calls_collected)
            if final_text:
                block_counts["text"] = 1
            if thinking_text:
                block_counts["thinking"] = 1

            interceptor._sock.send(
                build_api_response_meta(
                    session_id=interceptor._session_id,
                    turn_id=turn_id,
                    turn_number=turn_number,
                    model=model,
                    provider=provider,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cache_read_tokens=cache_read,
                    cache_write_tokens=cache_write,
                    stop_reason=stop_reason,
                    api_duration_ms=api_duration_ms,
                    first_chunk_ms=first_chunk_ms,
                    chunks_received=chunks_received,
                    block_counts=block_counts,
                    thinking_text=thinking_text,
                    final_response_text=final_text,
                )
            )

            interceptor._total_turns += 1
            interceptor._sock.send(
                build_turn_complete(
                    session_id=interceptor._session_id,
                    turn_id=turn_id,
                    turn_number=turn_number,
                    duration_ms=api_duration_ms,
                    total_tool_calls=len(tool_calls_collected),
                    total_thinking_blocks=1 if thinking_text else 0,
                    final_response_text=final_text,
                )
            )

        response.__iter__ = _patched_iter
        return response

    # ------------------------------------------------------------------
    # Non-streaming handler
    # ------------------------------------------------------------------

    def _handle_non_stream(self, response, provider, turn_id, turn_number, t_start, model):
        """Parse non-streaming JSON response and emit telemetry events."""
        api_duration_ms = int((time.time() - t_start) * 1000)

        try:
            body = response.json()
        except Exception:
            return

        tool_calls_collected: list = []
        final_text: Optional[str] = None
        thinking_text: Optional[str] = None
        input_tokens: Optional[int] = None
        output_tokens: Optional[int] = None
        cache_read: Optional[int] = None
        cache_write: Optional[int] = None
        stop_reason: Optional[str] = None

        if provider == "anthropic":
            usage = body.get("usage", {})
            input_tokens = usage.get("input_tokens")
            output_tokens = usage.get("output_tokens")
            cache_read = usage.get("cache_read_input_tokens")
            cache_write = usage.get("cache_creation_input_tokens")
            stop_reason = body.get("stop_reason")

            for block in body.get("content", []):
                btype = block.get("type")
                if btype == "tool_use":
                    tc = {
                        "tool_call_id": block.get("id", ""),
                        "tool_name": block.get("name", ""),
                        "tool_input": block.get("input", {}),
                    }
                    self._total_tool_calls += 1
                    self._sock.send(
                        build_tool_call(
                            session_id=self._session_id,
                            turn_id=turn_id,
                            turn_number=turn_number,
                            iteration=len(tool_calls_collected),
                            tool_call_id=tc["tool_call_id"],
                            tool_name=tc["tool_name"],
                            tool_input=tc["tool_input"],
                        )
                    )
                    tool_calls_collected.append(tc)
                elif btype == "text":
                    final_text = block.get("text", "")
                elif btype == "thinking":
                    thinking_text = block.get("thinking", "")

        else:
            # OpenAI / Azure-OpenAI format
            usage = body.get("usage", {})
            input_tokens = usage.get("prompt_tokens")
            output_tokens = usage.get("completion_tokens")

            choice = body.get("choices", [{}])[0]
            stop_reason = choice.get("finish_reason")
            message = choice.get("message", {})
            final_text = message.get("content")

            for tc_raw in message.get("tool_calls", []):
                func = tc_raw.get("function", {})
                try:
                    args = json.loads(func.get("arguments", "{}"))
                except json.JSONDecodeError:
                    args = {}
                tc = {
                    "tool_call_id": tc_raw.get("id", ""),
                    "tool_name": func.get("name", ""),
                    "tool_input": args,
                }
                self._total_tool_calls += 1
                self._sock.send(
                    build_tool_call(
                        session_id=self._session_id,
                        turn_id=turn_id,
                        turn_number=turn_number,
                        iteration=len(tool_calls_collected),
                        tool_call_id=tc["tool_call_id"],
                        tool_name=tc["tool_name"],
                        tool_input=tc["tool_input"],
                    )
                )
                tool_calls_collected.append(tc)

        if input_tokens:
            self._total_input_tokens += input_tokens
        if output_tokens:
            self._total_output_tokens += output_tokens

        block_counts: dict = {}
        if tool_calls_collected:
            block_counts["tool_use"] = len(tool_calls_collected)
        if final_text:
            block_counts["text"] = 1
        if thinking_text:
            block_counts["thinking"] = 1

        self._sock.send(
            build_api_response_meta(
                session_id=self._session_id,
                turn_id=turn_id,
                turn_number=turn_number,
                model=model,
                provider=provider,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cache_read_tokens=cache_read,
                cache_write_tokens=cache_write,
                stop_reason=stop_reason,
                api_duration_ms=api_duration_ms,
                first_chunk_ms=None,
                chunks_received=None,
                block_counts=block_counts,
                thinking_text=thinking_text,
                final_response_text=final_text,
            )
        )

        self._total_turns += 1
        self._sock.send(
            build_turn_complete(
                session_id=self._session_id,
                turn_id=turn_id,
                turn_number=turn_number,
                duration_ms=api_duration_ms,
                total_tool_calls=len(tool_calls_collected),
                total_thinking_blocks=1 if thinking_text else 0,
                final_response_text=final_text,
            )
        )

    # ------------------------------------------------------------------
    # Helper methods
    # ------------------------------------------------------------------

    def _extract_system(self, body: dict, provider: str) -> Optional[str]:
        """Extract system prompt as a string.

        Handles Anthropic multi-block system (list of dicts) and plain string.
        """
        system = body.get("system")
        if system is None:
            return None
        if isinstance(system, str):
            return system
        if isinstance(system, list):
            # Anthropic multi-block: concatenate text values
            parts = []
            for block in system:
                if isinstance(block, dict):
                    parts.append(block.get("text", ""))
                else:
                    parts.append(str(block))
            return "".join(parts)
        return str(system)

    def _extract_tools(self, body: dict, provider: str) -> list:
        """Extract the tools list from the request body."""
        return body.get("tools", [])

    def _extract_thinking_budget(self, body: dict, provider: str) -> Optional[int]:
        """Extract Anthropic extended-thinking budget_tokens."""
        thinking = body.get("thinking")
        if isinstance(thinking, dict):
            return thinking.get("budget_tokens")
        return None

    def _is_llm_url(self, url: str) -> bool:
        """Return True if the URL path looks like an LLM API endpoint."""
        return any(fragment in url for fragment in _LLM_PATH_FRAGMENTS)
