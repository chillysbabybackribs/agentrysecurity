"""
Agent EDR — Socket-level network interceptor.

Monkey-patches Python's `socket.socket` to capture all TCP traffic leaving
the agent process.  Reconstructs HTTP request/response pairs, identifies
LLM API calls by host, and emits telemetry events to the enforcer's
telemetry socket.

This is the "nuclear option" — it sees everything.  Use when:
  - The agent may use HTTP libraries other than httpx
  - You need full network visibility for forensic / incident response
  - You want to detect undisclosed egress (data exfiltration, C2 callbacks)

Layer relationship:
  socket.socket.connect / sendall / recv   ← THIS FILE (lowest level)
       ↑ urllib3 / http.client
       ↑ requests / aiohttp
       ↑ httpx                              ← interceptor.py (higher level)
       ↑ anthropic SDK / openai SDK

Design constraints:
  - NEVER raise — all errors are caught and logged to stderr
  - NEVER block the agent — capture is best-effort
  - Minimal memory: ring buffer per connection, evicted on close
  - Thread-safe: one lock per connection tracker
"""

import hashlib
import builtins
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
from typing import Dict, Optional, Tuple


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Hosts we consider LLM API endpoints — traffic to these gets full capture
LLM_HOSTS = {
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
}

# Patterns for Azure OpenAI (wildcard subdomain)
LLM_HOST_PATTERNS = [
    re.compile(r".*\.openai\.azure\.com$"),
]

# Max bytes to buffer per request/response body (prevent OOM on large payloads)
MAX_BODY_CAPTURE = 2 * 1024 * 1024  # 2MB

# Max connections to track simultaneously
MAX_TRACKED_CONNECTIONS = 256

# Telemetry socket path
TELEM_SOCKET = os.environ.get("AGENT_EDR_TELEM_SOCKET", "/tmp/agent-edr-telem.sock")

# Session identity
SESSION_ID = os.environ.get("AGENT_EDR_SESSION_ID", "unknown")
AGENT_ID = os.environ.get("AGENT_EDR_AGENT_ID", "unknown")


# ---------------------------------------------------------------------------
# Telemetry sender (fire-and-forget UDP-style Unix datagram)
# ---------------------------------------------------------------------------

class TelemSender:
    """Non-blocking Unix datagram sender.  Drops silently on any error."""

    def __init__(self, sock_path: str):
        self._path = sock_path
        self._logged = False

    def send(self, event: dict) -> None:
        try:
            raw = json.dumps(event, default=str).encode("utf-8")
            s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                s.sendto(raw, self._path)
            finally:
                s.close()
        except Exception as e:
            if not self._logged:
                print(f"[agent-edr:socket] telem send error: {e}", file=sys.stderr)
                self._logged = True


_sender = TelemSender(TELEM_SOCKET)


# ---------------------------------------------------------------------------
# Cross-layer coverage registry (httpx <-> socket interceptor)
# ---------------------------------------------------------------------------

_COVERAGE_STATE_KEY = "_agent_edr_httpx_coverage_state"
_COVERAGE_THREAD_STACK_KEY = "thread_stack"
_COVERAGE_FD_CLAIMS_KEY = "fd_claims"
_MAX_HEADER_CAPTURE = 64 * 1024


def _get_coverage_state() -> dict:
    state = getattr(builtins, _COVERAGE_STATE_KEY, None)
    if state is None:
        state = {
            "lock": threading.Lock(),
            _COVERAGE_THREAD_STACK_KEY: {},
            _COVERAGE_FD_CLAIMS_KEY: {},
        }
        setattr(builtins, _COVERAGE_STATE_KEY, state)
    return state


def httpx_coverage_enter(host: str, provider: str) -> Tuple[int, int]:
    """Mark current thread as actively handling an httpx LLM request."""
    state = _get_coverage_state()
    tid = threading.get_ident()
    with state["lock"]:
        stack = state[_COVERAGE_THREAD_STACK_KEY].setdefault(tid, [])
        stack.append({"host": host, "provider": provider, "ts": time.time()})
        return tid, len(stack)


def httpx_coverage_exit(token: Optional[Tuple[int, int]] = None) -> None:
    """Pop the current thread's active httpx LLM request marker."""
    state = _get_coverage_state()
    tid = token[0] if token else threading.get_ident()
    with state["lock"]:
        stack = state[_COVERAGE_THREAD_STACK_KEY].get(tid)
        if not stack:
            return
        stack.pop()
        if not stack:
            state[_COVERAGE_THREAD_STACK_KEY].pop(tid, None)


def httpx_coverage_claim_fd(fd: int, host: str, provider: str) -> None:
    """Bind an active httpx LLM request to a concrete socket fd."""
    state = _get_coverage_state()
    with state["lock"]:
        state[_COVERAGE_FD_CLAIMS_KEY][fd] = {
            "host": host,
            "provider": provider,
            "ts": time.time(),
        }


def httpx_coverage_release_fd(fd: int) -> None:
    state = _get_coverage_state()
    with state["lock"]:
        state[_COVERAGE_FD_CLAIMS_KEY].pop(fd, None)


def _httpx_coverage_matches(fd: int, host: str) -> bool:
    state = _get_coverage_state()
    tid = threading.get_ident()
    with state["lock"]:
        claim = state[_COVERAGE_FD_CLAIMS_KEY].get(fd)
        if claim and claim.get("host") == host:
            return True
        stack = state[_COVERAGE_THREAD_STACK_KEY].get(tid, [])
        if stack and stack[-1].get("host") == host:
            return True
    return False


# ---------------------------------------------------------------------------
# Connection tracker
# ---------------------------------------------------------------------------

class HTTPExchange:
    """Buffers one HTTP request + response for a single connection."""

    __slots__ = (
        "fd", "host", "port", "provider", "is_llm",
        "req_buf", "resp_buf", "req_complete", "resp_complete",
        "req_method", "req_path", "req_headers_raw",
        "resp_status", "resp_headers_raw",
        "req_body", "resp_body",
        "connect_ts", "first_byte_ts", "complete_ts",
        "is_tls", "sent_bytes", "recv_bytes",
        "capture_mode", "claimed_by_httpx",
        "req_emitted", "resp_emitted",
        "req_hash", "req_hasher", "req_header_buf", "req_header_done",
        "req_content_length", "req_hashed_body_bytes",
        "resp_hash", "resp_hasher", "resp_header_buf", "resp_header_done",
        "resp_content_length", "resp_hashed_body_bytes",
        "lock",
    )

    def __init__(self, fd: int, host: str, port: int):
        self.fd = fd
        self.host = host
        self.port = port
        self.provider = _detect_provider(host)
        self.is_llm = self.provider != "unknown"
        self.is_tls = port == 443

        self.req_buf = bytearray()
        self.resp_buf = bytearray()
        self.req_complete = False
        self.resp_complete = False

        self.req_method: Optional[str] = None
        self.req_path: Optional[str] = None
        self.req_headers_raw: Optional[bytes] = None
        self.req_body: Optional[bytes] = None

        self.resp_status: Optional[int] = None
        self.resp_headers_raw: Optional[bytes] = None
        self.resp_body: Optional[bytes] = None

        self.connect_ts = time.time()
        self.first_byte_ts: Optional[float] = None
        self.complete_ts: Optional[float] = None

        self.sent_bytes = 0
        self.recv_bytes = 0
        self.capture_mode = "full"
        self.claimed_by_httpx = False
        self.req_emitted = False
        self.resp_emitted = False

        self.req_hash: Optional[str] = None
        self.req_hasher = hashlib.sha256()
        self.req_header_buf = bytearray()
        self.req_header_done = False
        self.req_content_length: Optional[int] = None
        self.req_hashed_body_bytes = 0

        self.resp_hash: Optional[str] = None
        self.resp_hasher = hashlib.sha256()
        self.resp_header_buf = bytearray()
        self.resp_header_done = False
        self.resp_content_length: Optional[int] = None
        self.resp_hashed_body_bytes = 0

        self.lock = threading.Lock()


class ConnectionTracker:
    """Thread-safe registry of active connections being monitored."""

    def __init__(self):
        self._lock = threading.Lock()
        self._conns: Dict[int, HTTPExchange] = {}
        # Map (host, port) resolved via getaddrinfo to original hostname
        self._dns_cache: Dict[Tuple[str, int], str] = {}

    def register(self, fd: int, host: str, port: int) -> Optional[HTTPExchange]:
        """Start tracking a connection. Returns the exchange if it's to an LLM host."""
        with self._lock:
            if len(self._conns) >= MAX_TRACKED_CONNECTIONS:
                # Evict oldest
                oldest_fd = min(self._conns, key=lambda k: self._conns[k].connect_ts)
                del self._conns[oldest_fd]

            ex = HTTPExchange(fd, host, port)
            self._conns[fd] = ex
            return ex

    def get(self, fd: int) -> Optional[HTTPExchange]:
        with self._lock:
            return self._conns.get(fd)

    def remove(self, fd: int) -> Optional[HTTPExchange]:
        with self._lock:
            return self._conns.pop(fd, None)

    def cache_dns(self, ip: str, port: int, hostname: str):
        with self._lock:
            self._dns_cache[(ip, port)] = hostname

    def resolve_host(self, ip: str, port: int) -> str:
        with self._lock:
            return self._dns_cache.get((ip, port), ip)

    @property
    def active_count(self) -> int:
        with self._lock:
            return len(self._conns)


_tracker = ConnectionTracker()


# ---------------------------------------------------------------------------
# Provider detection
# ---------------------------------------------------------------------------

def _detect_provider(host: str) -> str:
    if "anthropic.com" in host:
        return "anthropic"
    if "api.openai.com" in host:
        return "openai"
    if any(p.match(host) for p in LLM_HOST_PATTERNS):
        return "azure-openai"
    if "generativelanguage.googleapis.com" in host:
        return "google"
    # Check exact match
    if host in LLM_HOSTS:
        return "anthropic"  # fallback for direct IP
    return "unknown"


def _is_monitored_host(host: str) -> bool:
    """Returns True if this host should get full HTTP capture."""
    if host in LLM_HOSTS:
        return True
    if any(p.match(host) for p in LLM_HOST_PATTERNS):
        return True
    return False


# ---------------------------------------------------------------------------
# HTTP parsing helpers
# ---------------------------------------------------------------------------

def _parse_request_line(data: bytes) -> Tuple[Optional[str], Optional[str]]:
    """Extract method and path from first line of HTTP request."""
    try:
        first_line = data.split(b"\r\n", 1)[0]
        parts = first_line.decode("utf-8", errors="replace").split(" ")
        if len(parts) >= 2:
            return parts[0], parts[1]
    except Exception:
        pass
    return None, None


def _parse_headers(raw: bytes) -> Dict[str, str]:
    """Parse HTTP headers from raw bytes (after request/status line)."""
    headers = {}
    try:
        lines = raw.split(b"\r\n")
        for line in lines[1:]:  # skip request/status line
            if b":" in line:
                key, _, val = line.partition(b":")
                headers[key.strip().decode("utf-8", errors="replace").lower()] = \
                    val.strip().decode("utf-8", errors="replace")
    except Exception:
        pass
    return headers


def _get_content_length(headers: Dict[str, str]) -> Optional[int]:
    val = headers.get("content-length")
    if val is None:
        return None
    try:
        return int(val)
    except (ValueError, TypeError):
        return None


def _is_chunked(headers: Dict[str, str]) -> bool:
    return "chunked" in headers.get("transfer-encoding", "").lower()


# ---------------------------------------------------------------------------
# Telemetry emission
# ---------------------------------------------------------------------------

def _emit_connection_event(ex: HTTPExchange):
    """Emit a raw network connection event — for ALL connections, not just LLM."""
    event = {
        "type": "net_observe",
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ex.connect_ts)),
        "session_id": SESSION_ID,
        "agent_id": AGENT_ID,
        "host": ex.host,
        "port": ex.port,
        "provider": ex.provider,
        "is_llm": ex.is_llm,
        "is_tls": ex.is_tls,
        "sent_bytes": ex.sent_bytes,
        "recv_bytes": ex.recv_bytes,
        "duration_ms": int((time.time() - ex.connect_ts) * 1000),
    }
    _sender.send(event)


def _emit_llm_request(ex: HTTPExchange, body: dict):
    """Emit detailed LLM request telemetry when we've captured a full request body."""
    event = {
        "type": "socket_llm_request",
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "session_id": SESSION_ID,
        "agent_id": AGENT_ID,
        "host": ex.host,
        "port": ex.port,
        "provider": ex.provider,
        "method": ex.req_method,
        "path": ex.req_path,
        "model": body.get("model", ""),
        "stream": body.get("stream", False),
        "message_count": len(body.get("messages", [])),
        "tools_count": len(body.get("tools", [])),
        "tool_names": [
            t.get("name", t.get("function", {}).get("name", ""))
            for t in body.get("tools", [])
        ],
        "has_system_prompt": bool(body.get("system")),
        "system_prompt_hash": hashlib.sha256(
            json.dumps(body.get("system", ""), sort_keys=True).encode()
        ).hexdigest() if body.get("system") else None,
        "max_tokens": body.get("max_tokens"),
        "temperature": body.get("temperature"),
        "body_size_bytes": len(ex.req_body) if ex.req_body else 0,
        "body_hash": hashlib.sha256(ex.req_body).hexdigest() if ex.req_body else ex.req_hash,
        "capture_mode": ex.capture_mode,
    }
    _sender.send(event)


def _emit_llm_response(ex: HTTPExchange, body: Optional[dict]):
    """Emit LLM response telemetry."""
    event = {
        "type": "socket_llm_response",
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "session_id": SESSION_ID,
        "agent_id": AGENT_ID,
        "host": ex.host,
        "provider": ex.provider,
        "status": ex.resp_status,
        "ttfb_ms": int((ex.first_byte_ts - ex.connect_ts) * 1000) if ex.first_byte_ts else None,
        "total_ms": int((time.time() - ex.connect_ts) * 1000),
        "resp_size_bytes": ex.recv_bytes,
        "request_body_hash": ex.req_hash,
        "request_body_size_bytes": ex.req_hashed_body_bytes if ex.req_hashed_body_bytes else (len(ex.req_body) if ex.req_body else 0),
        "response_body_hash": ex.resp_hash,
        "response_body_size_bytes": ex.resp_hashed_body_bytes if ex.resp_hashed_body_bytes else (len(ex.resp_body) if ex.resp_body else 0),
        "capture_mode": ex.capture_mode,
    }

    if body and isinstance(body, dict):
        # Extract token usage
        usage = body.get("usage", {})
        event["input_tokens"] = usage.get("input_tokens", usage.get("prompt_tokens"))
        event["output_tokens"] = usage.get("output_tokens", usage.get("completion_tokens"))
        event["cache_read_tokens"] = usage.get("cache_read_input_tokens", usage.get("cache_read_tokens"))
        event["stop_reason"] = body.get("stop_reason", (body.get("choices", [{}])[0].get("finish_reason") if body.get("choices") else None))
        event["model"] = body.get("model", "")

        # Count tool calls in response
        content = body.get("content", [])
        if isinstance(content, list):
            tool_uses = [b for b in content if isinstance(b, dict) and b.get("type") == "tool_use"]
            event["tool_call_count"] = len(tool_uses)
            event["tool_names"] = [t.get("name") for t in tool_uses]

    _sender.send(event)


def _emit_egress_alert(ex: HTTPExchange):
    """Emit an alert for unexpected egress — connection to non-LLM host."""
    event = {
        "type": "net_egress_unknown",
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "session_id": SESSION_ID,
        "agent_id": AGENT_ID,
        "host": ex.host,
        "port": ex.port,
        "sent_bytes": ex.sent_bytes,
        "recv_bytes": ex.recv_bytes,
        "severity": "MEDIUM",
    }
    _sender.send(event)


# ---------------------------------------------------------------------------
# Request/response body extraction
# ---------------------------------------------------------------------------

def _try_parse_request_body(ex: HTTPExchange) -> Optional[dict]:
    """Try to parse the JSON body from a captured HTTP request."""
    if not ex.req_body:
        return None
    try:
        return json.loads(ex.req_body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def _try_parse_response_body(ex: HTTPExchange) -> Optional[dict]:
    """Try to parse JSON from a non-streaming HTTP response body."""
    if not ex.resp_body:
        return None
    try:
        return json.loads(ex.resp_body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def _finalize_req_hash(ex: HTTPExchange) -> None:
    if ex.req_hash is None:
        ex.req_hash = ex.req_hasher.hexdigest()


def _finalize_resp_hash(ex: HTTPExchange) -> None:
    if ex.resp_hash is None:
        ex.resp_hash = ex.resp_hasher.hexdigest()


def _maybe_enable_metadata_only(ex: HTTPExchange, fd: int) -> None:
    if ex.capture_mode == "metadata_only":
        return
    if _httpx_coverage_matches(fd, ex.host):
        ex.capture_mode = "metadata_only"
        ex.claimed_by_httpx = True


def _hash_request_body_from_wire(ex: HTTPExchange, data: bytes) -> None:
    if ex.req_header_done:
        if ex.req_content_length is None:
            ex.req_hasher.update(data)
            ex.req_hashed_body_bytes += len(data)
            return
        remaining = ex.req_content_length - ex.req_hashed_body_bytes
        if remaining <= 0:
            return
        chunk = data[:remaining]
        ex.req_hasher.update(chunk)
        ex.req_hashed_body_bytes += len(chunk)
        if ex.req_hashed_body_bytes >= ex.req_content_length:
            _finalize_req_hash(ex)
        return

    if len(ex.req_header_buf) < _MAX_HEADER_CAPTURE:
        ex.req_header_buf.extend(data[: _MAX_HEADER_CAPTURE - len(ex.req_header_buf)])
    header_end = ex.req_header_buf.find(b"\r\n\r\n")
    if header_end < 0:
        return

    header_bytes = bytes(ex.req_header_buf[:header_end])
    headers = _parse_headers(header_bytes)
    ex.req_content_length = _get_content_length(headers)
    ex.req_header_done = True

    body_start = header_end + 4
    body_bytes = bytes(ex.req_header_buf[body_start:])
    ex.req_header_buf.clear()

    if ex.req_content_length == 0:
        _finalize_req_hash(ex)
        return
    if body_bytes:
        if ex.req_content_length is None:
            ex.req_hasher.update(body_bytes)
            ex.req_hashed_body_bytes += len(body_bytes)
            return
        remaining = ex.req_content_length - ex.req_hashed_body_bytes
        if remaining > 0:
            chunk = body_bytes[:remaining]
            ex.req_hasher.update(chunk)
            ex.req_hashed_body_bytes += len(chunk)
        if ex.req_hashed_body_bytes >= ex.req_content_length:
            _finalize_req_hash(ex)


def _hash_response_body_from_wire(ex: HTTPExchange, data: bytes) -> None:
    if ex.resp_header_done:
        if ex.resp_content_length is None:
            ex.resp_hasher.update(data)
            ex.resp_hashed_body_bytes += len(data)
            return
        remaining = ex.resp_content_length - ex.resp_hashed_body_bytes
        if remaining <= 0:
            return
        chunk = data[:remaining]
        ex.resp_hasher.update(chunk)
        ex.resp_hashed_body_bytes += len(chunk)
        if ex.resp_hashed_body_bytes >= ex.resp_content_length:
            _finalize_resp_hash(ex)
        return

    if len(ex.resp_header_buf) < _MAX_HEADER_CAPTURE:
        ex.resp_header_buf.extend(data[: _MAX_HEADER_CAPTURE - len(ex.resp_header_buf)])
    header_end = ex.resp_header_buf.find(b"\r\n\r\n")
    if header_end < 0:
        return

    header_bytes = bytes(ex.resp_header_buf[:header_end])
    ex.resp_headers_raw = header_bytes

    try:
        status_line = header_bytes.split(b"\r\n")[0]
        parts = status_line.decode("utf-8", errors="replace").split(" ")
        if len(parts) >= 2:
            ex.resp_status = int(parts[1])
    except (ValueError, IndexError):
        pass

    headers = _parse_headers(header_bytes)
    ex.resp_content_length = _get_content_length(headers)
    ex.resp_header_done = True

    body_start = header_end + 4
    body_bytes = bytes(ex.resp_header_buf[body_start:])
    ex.resp_header_buf.clear()

    if ex.resp_content_length == 0:
        _finalize_resp_hash(ex)
        ex.resp_complete = True
        return
    if body_bytes:
        if ex.resp_content_length is None:
            ex.resp_hasher.update(body_bytes)
            ex.resp_hashed_body_bytes += len(body_bytes)
            return
        remaining = ex.resp_content_length - ex.resp_hashed_body_bytes
        if remaining > 0:
            chunk = body_bytes[:remaining]
            ex.resp_hasher.update(chunk)
            ex.resp_hashed_body_bytes += len(chunk)
        if ex.resp_hashed_body_bytes >= ex.resp_content_length:
            _finalize_resp_hash(ex)
            ex.resp_complete = True


# ---------------------------------------------------------------------------
# Monkey-patches
# ---------------------------------------------------------------------------

_original_connect = socket.socket.connect
_original_sendall = socket.socket.sendall
_original_send = socket.socket.send
_original_recv = socket.socket.recv
_original_recv_into = socket.socket.recv_into
_original_close = socket.socket.close
_original_getaddrinfo = socket.getaddrinfo

# Also patch ssl.SSLSocket if we can
_original_ssl_write = None
_original_ssl_read = None
_original_ssl_close = None

try:
    _original_ssl_write = ssl.SSLSocket.write
    _original_ssl_read = ssl.SSLSocket.read
    _original_ssl_close = ssl.SSLSocket.close
except AttributeError:
    pass


def _patched_getaddrinfo(*args, **kwargs):
    """Intercept DNS resolution to map IPs back to hostnames."""
    result = _original_getaddrinfo(*args, **kwargs)
    try:
        hostname = args[0] if args else kwargs.get("host", "")
        port = args[1] if len(args) > 1 else kwargs.get("port", 0)
        port_int: Optional[int]
        if isinstance(port, int):
            port_int = port
        elif isinstance(port, str):
            try:
                port_int = int(port)
            except ValueError:
                try:
                    port_int = socket.getservbyname(port)
                except Exception:
                    port_int = None
        else:
            port_int = None
        if isinstance(hostname, str) and hostname:
            for family, socktype, proto, canonname, sockaddr in result:
                ip = sockaddr[0] if sockaddr else ""
                if ip and port_int is not None:
                    _tracker.cache_dns(ip, port_int, hostname)
    except Exception:
        pass
    return result


def _patched_connect(self, address):
    """Intercept socket.connect to detect outbound connections."""
    result = _original_connect(self, address)
    try:
        fd = self.fileno()
        if fd < 0:
            return result

        # address is (host, port) for AF_INET/AF_INET6
        if self.family in (socket.AF_INET, socket.AF_INET6) and isinstance(address, tuple):
            ip = address[0]
            port = int(address[1])

            # Resolve IP back to hostname via our DNS cache
            hostname = _tracker.resolve_host(ip, port)

            _tracker.register(fd, hostname, port)
    except Exception as e:
        _safe_log(f"connect intercept error: {e}")

    return result


def _capture_send(fd: int, data: bytes):
    """Process outbound bytes for a tracked connection."""
    try:
        ex = _tracker.get(fd)
        if ex is None:
            return

        with ex.lock:
            ex.sent_bytes += len(data)
            _maybe_enable_metadata_only(ex, fd)

            if ex.capture_mode == "metadata_only":
                _hash_request_body_from_wire(ex, data)
                return

            # Only do deep capture for LLM hosts
            if not ex.is_llm:
                return

            # Accumulate request bytes (up to limit)
            if not ex.req_complete and len(ex.req_buf) < MAX_BODY_CAPTURE:
                ex.req_buf.extend(data[:MAX_BODY_CAPTURE - len(ex.req_buf)])

                # Check if we have complete headers
                if b"\r\n\r\n" in ex.req_buf and ex.req_method is None:
                    header_end = ex.req_buf.index(b"\r\n\r\n")
                    header_bytes = bytes(ex.req_buf[:header_end])
                    ex.req_headers_raw = header_bytes
                    ex.req_method, ex.req_path = _parse_request_line(header_bytes)

                    headers = _parse_headers(header_bytes)
                    content_length = _get_content_length(headers)

                    body_start = header_end + 4
                    body_bytes = bytes(ex.req_buf[body_start:])

                    if content_length is not None and content_length > 0:
                        if len(body_bytes) >= content_length:
                            ex.req_body = body_bytes[:content_length]
                            ex.req_complete = True
                            ex.req_hash = hashlib.sha256(ex.req_body).hexdigest()
                            ex.req_hashed_body_bytes = len(ex.req_body)
                    elif content_length == 0:
                        ex.req_body = b""
                        ex.req_complete = True
                        _finalize_req_hash(ex)

                # Check if body is complete (for cases where data arrives in chunks)
                elif ex.req_method is not None and not ex.req_complete:
                    header_end = ex.req_buf.index(b"\r\n\r\n")
                    header_bytes = bytes(ex.req_buf[:header_end])
                    headers = _parse_headers(header_bytes)
                    content_length = _get_content_length(headers)
                    body_start = header_end + 4
                    body_bytes = bytes(ex.req_buf[body_start:])

                    if content_length is not None and len(body_bytes) >= content_length:
                        ex.req_body = body_bytes[:content_length]
                        ex.req_complete = True
                        ex.req_hash = hashlib.sha256(ex.req_body).hexdigest()
                        ex.req_hashed_body_bytes = len(ex.req_body)

            # Emit request telemetry once complete
            if ex.req_complete and not ex.req_emitted and ex.req_body is not None:
                ex.req_emitted = True
                body = _try_parse_request_body(ex)
                if body:
                    _emit_llm_request(ex, body)

    except Exception as e:
        _safe_log(f"send capture error: {e}")


def _capture_recv(fd: int, data: bytes):
    """Process inbound bytes for a tracked connection."""
    try:
        ex = _tracker.get(fd)
        if ex is None:
            return

        with ex.lock:
            if ex.first_byte_ts is None and len(data) > 0:
                ex.first_byte_ts = time.time()

            ex.recv_bytes += len(data)

            if ex.capture_mode == "metadata_only":
                _hash_response_body_from_wire(ex, data)
                return

            # For LLM hosts, capture response
            if ex.is_llm and not ex.resp_complete and len(ex.resp_buf) < MAX_BODY_CAPTURE:
                ex.resp_buf.extend(data[:MAX_BODY_CAPTURE - len(ex.resp_buf)])

                # Parse status + headers
                if b"\r\n\r\n" in ex.resp_buf and ex.resp_status is None:
                    header_end = ex.resp_buf.index(b"\r\n\r\n")
                    header_bytes = bytes(ex.resp_buf[:header_end])
                    ex.resp_headers_raw = header_bytes

                    # Parse status code
                    try:
                        status_line = header_bytes.split(b"\r\n")[0]
                        parts = status_line.decode("utf-8", errors="replace").split(" ")
                        if len(parts) >= 2:
                            ex.resp_status = int(parts[1])
                    except (ValueError, IndexError):
                        pass

                    headers = _parse_headers(header_bytes)

                    # For non-streaming responses, try to capture body
                    if not _is_chunked(headers):
                        content_length = _get_content_length(headers)
                        body_start = header_end + 4
                        body_bytes = bytes(ex.resp_buf[body_start:])

                        if content_length is not None and len(body_bytes) >= content_length:
                            ex.resp_body = body_bytes[:content_length]
                            ex.resp_complete = True
                            ex.resp_hash = hashlib.sha256(ex.resp_body).hexdigest()
                            ex.resp_hashed_body_bytes = len(ex.resp_body)

    except Exception as e:
        _safe_log(f"recv capture error: {e}")


def _on_close(fd: int):
    """Handle connection close — emit final telemetry."""
    try:
        ex = _tracker.remove(fd)
        if ex is None:
            return

        with ex.lock:
            ex.complete_ts = time.time()
            if ex.req_hash is None and ex.req_hashed_body_bytes > 0:
                _finalize_req_hash(ex)
            if ex.resp_hash is None and ex.resp_hashed_body_bytes > 0:
                _finalize_resp_hash(ex)

            if ex.is_llm and not ex.resp_emitted:
                ex.resp_emitted = True
                # Try to parse and emit response if we haven't already
                if not ex.resp_complete and ex.resp_buf:
                    # For streaming responses, we won't have a parseable body
                    # but we still emit what we know
                    pass
                resp_body = _try_parse_response_body(ex)
                _emit_llm_response(ex, resp_body)
            elif not ex.is_llm and ex.sent_bytes > 0:
                # Non-LLM connection that sent data — potential exfiltration
                _emit_egress_alert(ex)

            # Always emit the connection event
            _emit_connection_event(ex)
        httpx_coverage_release_fd(fd)

    except Exception as e:
        _safe_log(f"close handler error: {e}")


def _patched_sendall(self, data, flags=0):
    """Intercept socket.sendall."""
    result = _original_sendall(self, data, flags)
    try:
        _capture_send(self.fileno(), data)
    except Exception:
        pass
    return result


def _patched_send(self, data, flags=0):
    """Intercept socket.send."""
    result = _original_send(self, data, flags)
    try:
        _capture_send(self.fileno(), data[:result] if isinstance(result, int) else data)
    except Exception:
        pass
    return result


def _patched_recv(self, bufsize, flags=0):
    """Intercept socket.recv."""
    data = _original_recv(self, bufsize, flags)
    try:
        if data:
            _capture_recv(self.fileno(), data)
    except Exception:
        pass
    return data


def _patched_recv_into(self, buffer, nbytes=0, flags=0):
    """Intercept socket.recv_into."""
    n = _original_recv_into(self, buffer, nbytes, flags)
    try:
        if n and n > 0:
            _capture_recv(self.fileno(), bytes(buffer[:n]))
    except Exception:
        pass
    return n


def _patched_close(self):
    """Intercept socket.close."""
    try:
        fd = self.fileno()
        if fd >= 0:
            _on_close(fd)
    except Exception:
        pass
    return _original_close(self)


# SSL patches — these are the ones that actually carry the cleartext data
def _patched_ssl_write(self, data):
    """Intercept ssl.SSLSocket.write — sees cleartext before encryption."""
    result = _original_ssl_write(self, data)
    try:
        fd = self.fileno()
        _capture_send(fd, data[:result] if isinstance(result, int) else data)
    except Exception:
        pass
    return result


def _patched_ssl_read(self, buflen=1024, buffer=None):
    """Intercept ssl.SSLSocket.read — sees cleartext after decryption."""
    if buffer is not None:
        result = _original_ssl_read(self, buflen, buffer)
        try:
            if result and result > 0:
                _capture_recv(self.fileno(), bytes(buffer[:result]))
        except Exception:
            pass
        return result
    else:
        data = _original_ssl_read(self, buflen)
        try:
            if data:
                _capture_recv(self.fileno(), data)
        except Exception:
            pass
        return data


def _patched_ssl_close(self):
    """Intercept ssl.SSLSocket.close."""
    try:
        fd = self.fileno()
        if fd >= 0:
            _on_close(fd)
    except Exception:
        pass
    return _original_ssl_close(self)


# ---------------------------------------------------------------------------
# Utility
# ---------------------------------------------------------------------------

_log_lock = threading.Lock()


def _safe_log(msg: str):
    """Thread-safe stderr logging."""
    with _log_lock:
        try:
            print(f"[agent-edr:socket] {msg}", file=sys.stderr)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Installation
# ---------------------------------------------------------------------------

_installed = False


def install():
    """
    Install the socket-level interceptor.
    Call once at process startup (typically from sitecustomize.py).

    Patches:
      - socket.getaddrinfo      (DNS → hostname mapping)
      - socket.socket.connect   (connection tracking)
      - socket.socket.sendall   (outbound data capture)
      - socket.socket.send      (outbound data capture)
      - socket.socket.recv      (inbound data capture)
      - socket.socket.recv_into (inbound data capture)
      - socket.socket.close     (cleanup + final telemetry)
      - ssl.SSLSocket.write     (cleartext outbound for TLS)
      - ssl.SSLSocket.read      (cleartext inbound for TLS)
      - ssl.SSLSocket.close     (cleanup for TLS)
    """
    global _installed
    if _installed:
        return
    _installed = True

    socket.getaddrinfo = _patched_getaddrinfo
    socket.socket.connect = _patched_connect
    socket.socket.sendall = _patched_sendall
    socket.socket.send = _patched_send
    socket.socket.recv = _patched_recv
    socket.socket.recv_into = _patched_recv_into
    socket.socket.close = _patched_close

    # SSL patches — critical for seeing cleartext on HTTPS connections
    if _original_ssl_write is not None:
        ssl.SSLSocket.write = _patched_ssl_write
    if _original_ssl_read is not None:
        ssl.SSLSocket.read = _patched_ssl_read
    if _original_ssl_close is not None:
        ssl.SSLSocket.close = _patched_ssl_close

    _safe_log("socket interceptor installed — full network visibility active")


def uninstall():
    """Restore original socket methods.  Mostly useful for testing."""
    global _installed
    if not _installed:
        return
    _installed = False

    socket.getaddrinfo = _original_getaddrinfo
    socket.socket.connect = _original_connect
    socket.socket.sendall = _original_sendall
    socket.socket.send = _original_send
    socket.socket.recv = _original_recv
    socket.socket.recv_into = _original_recv_into
    socket.socket.close = _original_close

    if _original_ssl_write is not None:
        ssl.SSLSocket.write = _original_ssl_write
    if _original_ssl_read is not None:
        ssl.SSLSocket.read = _original_ssl_read
    if _original_ssl_close is not None:
        ssl.SSLSocket.close = _original_ssl_close


def get_stats() -> dict:
    """Return current interceptor stats for health checks."""
    return {
        "installed": _installed,
        "active_connections": _tracker.active_count,
        "telem_socket": TELEM_SOCKET,
        "session_id": SESSION_ID,
    }
