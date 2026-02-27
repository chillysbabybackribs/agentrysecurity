"""
Agent EDR sitecustomize.py — auto-injected via PYTHONPATH.
Executed by Python at interpreter startup before any agent code runs.
Must never crash — any error is printed to stderr and silently suppressed.
"""
import os
import sys


def _install():
    try:
        from interceptor import HttpxInterceptor
        from telemetry import TelemetrySocket, build_session_start
        import time

        sock_path = os.environ.get("AGENT_EDR_TELEM_SOCKET", "/tmp/agent-edr-telem.sock")
        session_id = os.environ.get("AGENT_EDR_SESSION_ID", _random_id())
        agent_id = os.environ.get("AGENT_EDR_AGENT_ID", "unknown")

        sock = TelemetrySocket(sock_path)

        interceptor = HttpxInterceptor(sock=sock)
        interceptor._session_id = session_id
        interceptor._agent_id = agent_id
        interceptor._session_start_ms = int(time.time() * 1000)
        interceptor.install()

        import atexit

        def _on_exit():
            try:
                from telemetry import build_session_end
                import time as _t
                duration_ms = int(_t.time() * 1000) - interceptor._session_start_ms
                sock.send(build_session_end(
                    session_id=session_id,
                    total_turns=interceptor._total_turns,
                    total_tool_calls=interceptor._total_tool_calls,
                    total_input_tokens=interceptor._total_input_tokens,
                    total_output_tokens=interceptor._total_output_tokens,
                    duration_ms=duration_ms,
                ))
            except Exception as e:
                print(f"[agent-edr] session_end error: {e}", file=sys.stderr)

        atexit.register(_on_exit)

    except ImportError:
        pass  # httpx or interceptor not available — skip silently
    except Exception as e:
        print(f"[agent-edr] sitecustomize error: {e}", file=sys.stderr)


def _random_id() -> str:
    import uuid
    return str(uuid.uuid4())


_install()
