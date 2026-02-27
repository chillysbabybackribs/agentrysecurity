import json
import socket
from dataclasses import dataclass
from typing import Any, Dict


@dataclass
class Decision:
    verdict: str
    rule_id: str
    rule_version: str = ""
    reason: str = ""


class EnforcerClient:
    def __init__(self, socket_path: str = "/tmp/agent-edr.sock", timeout_sec: float = 0.25):
        self.socket_path = socket_path
        self.timeout_sec = timeout_sec

    def authorize(self, event: Dict[str, Any]) -> Decision:
        raw = None
        last_err = None
        for sock_type in (socket.SOCK_SEQPACKET, socket.SOCK_STREAM):
            sock = socket.socket(socket.AF_UNIX, sock_type)
            sock.settimeout(self.timeout_sec)
            try:
                sock.connect(self.socket_path)
                sock.send(json.dumps(event).encode("utf-8"))
                raw = sock.recv(65536)
                break
            except OSError as err:
                last_err = err
            finally:
                sock.close()
        if raw is None:
            raise last_err if last_err is not None else RuntimeError("failed to connect to enforcer socket")

        data = json.loads(raw.decode("utf-8"))
        return Decision(
            verdict=data.get("verdict", "DENY"),
            rule_id=data.get("rule_id", "unknown"),
            rule_version=data.get("rule_version", ""),
            reason=data.get("reason", ""),
        )
