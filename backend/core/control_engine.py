"""TWAMP-Control TCP state machine (IPv4/IPv6) with raw override and event recording."""

from __future__ import annotations

import ipaddress
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from . import packet_builder as pb

# Outcome classifications required by spec
OUTCOME_RESPONDED = "responded"
OUTCOME_TCP_FIN = "tcp_fin"
OUTCOME_TCP_RST = "tcp_rst"
OUTCOME_TIMEOUT = "timeout"


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


@dataclass
class ControlEvent:
    """Single TX/RX or lifecycle event recorded on the Control TCP channel."""

    direction: str  # "TX" | "RX" | "SYS"
    action: str
    outcome: str
    timestamp: str
    length: int = 0
    hex_dump: str = ""
    fields: Dict[str, Any] = field(default_factory=dict)
    raw: Optional[bytes] = None
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "direction": self.direction,
            "action": self.action,
            "outcome": self.outcome,
            "timestamp": self.timestamp,
            "length": self.length,
            "hex_dump": self.hex_dump,
            "fields": self.fields,
            "note": self.note,
        }


class TwampControlEngine:
    """Manages a single TWAMP-Control TCP session over IPv4 or IPv6."""

    def __init__(
        self,
        target_ip: str,
        control_port: int = 862,
        ip_version: str = "auto",
        timeout_ms: int = 3000,
        local_ip: str = "",
    ) -> None:
        self.target_ip = target_ip
        self.control_port = control_port
        self.ip_version = self._resolve_ip_version(target_ip, ip_version)
        self.timeout_sec = max(0.05, timeout_ms / 1000.0)
        self.local_ip = local_ip
        self.sock: Optional[socket.socket] = None
        self.events: List[ControlEvent] = []
        self.last_outcome: str = OUTCOME_TIMEOUT
        self.last_parsed: Dict[str, Any] = {}
        self.negotiated_port: Optional[int] = None
        self.bound_local_ip: str = ""

    @staticmethod
    def _resolve_ip_version(target_ip: str, requested: str) -> str:
        req = (requested or "auto").lower()
        if req in ("ipv4", "4"):
            return "ipv4"
        if req in ("ipv6", "6"):
            return "ipv6"
        addr = ipaddress.ip_address(target_ip)
        return "ipv6" if isinstance(addr, ipaddress.IPv6Address) else "ipv4"

    def _family(self) -> int:
        return socket.AF_INET6 if self.ip_version == "ipv6" else socket.AF_INET

    def connect(self, timeout_ms: Optional[int] = None) -> ControlEvent:
        """Open TCP connection to TWAMP-Control port."""
        self.close()
        tout = self.timeout_sec if timeout_ms is None else max(0.05, timeout_ms / 1000.0)
        family = self._family()
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(tout)
        try:
            if self.local_ip:
                sock.bind((self.local_ip, 0))
            sock.connect((self.target_ip, self.control_port))
            self.sock = sock
            self.bound_local_ip = sock.getsockname()[0]
            self.last_outcome = OUTCOME_RESPONDED
            ev = ControlEvent(
                direction="SYS",
                action="connect_control",
                outcome=OUTCOME_RESPONDED,
                timestamp=_utc_iso(),
                note=f"TCP connected to [{self.target_ip}]:{self.control_port} from {self.bound_local_ip}",
            )
        except socket.timeout:
            sock.close()
            self.last_outcome = OUTCOME_TIMEOUT
            ev = ControlEvent(
                direction="SYS",
                action="connect_control",
                outcome=OUTCOME_TIMEOUT,
                timestamp=_utc_iso(),
                note=f"TCP connect timed out after {int(tout * 1000)} ms",
            )
        except ConnectionResetError as exc:
            sock.close()
            self.last_outcome = OUTCOME_TCP_RST
            ev = ControlEvent(
                direction="SYS",
                action="connect_control",
                outcome=OUTCOME_TCP_RST,
                timestamp=_utc_iso(),
                note=f"TCP RST during connect: {exc}",
            )
        except OSError as exc:
            sock.close()
            self.last_outcome = OUTCOME_TCP_RST
            ev = ControlEvent(
                direction="SYS",
                action="connect_control",
                outcome=OUTCOME_TCP_RST,
                timestamp=_utc_iso(),
                note=f"TCP connect error: {exc}",
            )
        self.events.append(ev)
        return ev

    def _recv_exact(self, expected_len: int, timeout_ms: Optional[int] = None) -> tuple[bytes, str, str]:
        """Receive up to expected_len bytes and classify outcome."""
        if self.sock is None:
            return b"", OUTCOME_TCP_FIN, "Socket not connected"
        tout = self.timeout_sec if timeout_ms is None else max(0.05, timeout_ms / 1000.0)
        self.sock.settimeout(tout)
        deadline = time.monotonic() + tout
        buf = bytearray()
        try:
            while len(buf) < expected_len:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    if buf:
                        return bytes(buf), OUTCOME_RESPONDED, f"Partial read ({len(buf)}/{expected_len}B) before timeout"
                    return b"", OUTCOME_TIMEOUT, f"Timed out after {int(tout * 1000)} ms"
                self.sock.settimeout(remaining)
                chunk = self.sock.recv(expected_len - len(buf))
                if not chunk:
                    if buf:
                        return bytes(buf), OUTCOME_TCP_FIN, f"Peer sent FIN after {len(buf)}/{expected_len}B"
                    return b"", OUTCOME_TCP_FIN, "Peer closed connection cleanly (TCP FIN)"
                buf.extend(chunk)
            return bytes(buf), OUTCOME_RESPONDED, ""
        except socket.timeout:
            if buf:
                return bytes(buf), OUTCOME_RESPONDED, f"Partial read ({len(buf)}/{expected_len}B) before timeout"
            return b"", OUTCOME_TIMEOUT, f"Timed out after {int(tout * 1000)} ms"
        except ConnectionResetError as exc:
            return bytes(buf), OUTCOME_TCP_RST, f"Peer reset connection (TCP RST): {exc}"
        except OSError as exc:
            return bytes(buf), OUTCOME_TCP_RST, f"Socket error: {exc}"

    def _send_raw(self, action: str, data: bytes, fields: Dict[str, Any]) -> ControlEvent:
        if self.sock is None:
            self.last_outcome = OUTCOME_TCP_FIN
            ev = ControlEvent(
                direction="TX",
                action=action,
                outcome=OUTCOME_TCP_FIN,
                timestamp=_utc_iso(),
                length=len(data),
                hex_dump=pb.hex_dump(data),
                fields=fields,
                note="Cannot send: socket not connected",
            )
            self.events.append(ev)
            return ev
        try:
            self.sock.sendall(data)
            self.last_outcome = OUTCOME_RESPONDED
            ev = ControlEvent(
                direction="TX",
                action=action,
                outcome=OUTCOME_RESPONDED,
                timestamp=_utc_iso(),
                length=len(data),
                hex_dump=pb.hex_dump(data),
                fields=fields,
                raw=data,
            )
        except (BrokenPipeError, ConnectionResetError) as exc:
            self.last_outcome = OUTCOME_TCP_RST
            ev = ControlEvent(
                direction="TX",
                action=action,
                outcome=OUTCOME_TCP_RST,
                timestamp=_utc_iso(),
                length=len(data),
                hex_dump=pb.hex_dump(data),
                fields=fields,
                note=f"Send failed (RST/BrokenPipe): {exc}",
            )
        except OSError as exc:
            self.last_outcome = OUTCOME_TCP_FIN
            ev = ControlEvent(
                direction="TX",
                action=action,
                outcome=OUTCOME_TCP_FIN,
                timestamp=_utc_iso(),
                length=len(data),
                hex_dump=pb.hex_dump(data),
                fields=fields,
                note=f"Send error: {exc}",
            )
        self.events.append(ev)
        return ev

    def recv_greeting(self, timeout_ms: Optional[int] = None) -> ControlEvent:
        data, outcome, note = self._recv_exact(pb.SERVER_GREETING_SIZE, timeout_ms)
        fields = pb.parse_server_greeting(data) if data else {}
        self.last_outcome = outcome
        self.last_parsed = fields
        ev = ControlEvent(
            direction="RX",
            action="recv_greeting",
            outcome=outcome,
            timestamp=_utc_iso(),
            length=len(data),
            hex_dump=pb.hex_dump(data),
            fields=fields,
            raw=data,
            note=note,
        )
        self.events.append(ev)
        return ev

    def send_setup_response(
        self,
        overrides: Optional[Dict[str, Any]] = None,
        raw_override: Optional[bytes] = None,
    ) -> ControlEvent:
        data = pb.build_setup_response(overrides=overrides, raw_override=raw_override)
        fields = pb.parse_setup_response(data) if raw_override is None else {"raw_override": True, "length": len(data)}
        return self._send_raw("send_setup_response", data, fields)

    def recv_server_start(self, timeout_ms: Optional[int] = None) -> ControlEvent:
        data, outcome, note = self._recv_exact(pb.SERVER_START_SIZE, timeout_ms)
        fields = pb.parse_server_start(data) if data else {}
        self.last_outcome = outcome
        self.last_parsed = fields
        ev = ControlEvent(
            direction="RX",
            action="recv_server_start",
            outcome=outcome,
            timestamp=_utc_iso(),
            length=len(data),
            hex_dump=pb.hex_dump(data),
            fields=fields,
            raw=data,
            note=note,
        )
        self.events.append(ev)
        return ev

    def send_request_tw_session(
        self,
        sender_port: int = 0,
        receiver_port: int = 0,
        sender_ip: Optional[str] = None,
        receiver_ip: Optional[str] = None,
        overrides: Optional[Dict[str, Any]] = None,
        raw_override: Optional[bytes] = None,
    ) -> ControlEvent:
        s_ip = sender_ip or self.bound_local_ip or ("::" if self.ip_version == "ipv6" else "0.0.0.0")
        r_ip = receiver_ip or self.target_ip
        data = pb.build_request_tw_session(
            sender_ip=s_ip,
            receiver_ip=r_ip,
            sender_port=sender_port,
            receiver_port=receiver_port,
            overrides=overrides,
            raw_override=raw_override,
        )
        fields = pb.parse_request_tw_session(data) if raw_override is None else {"raw_override": True, "length": len(data)}
        return self._send_raw("send_request_tw_session", data, fields)

    def recv_accept_session(self, timeout_ms: Optional[int] = None) -> ControlEvent:
        data, outcome, note = self._recv_exact(pb.ACCEPT_SESSION_SIZE, timeout_ms)
        fields = pb.parse_accept_session(data) if data else {}
        if outcome == OUTCOME_RESPONDED and fields.get("accept") == 0 and fields.get("port"):
            self.negotiated_port = int(fields["port"])
        self.last_outcome = outcome
        self.last_parsed = fields
        ev = ControlEvent(
            direction="RX",
            action="recv_accept_session",
            outcome=outcome,
            timestamp=_utc_iso(),
            length=len(data),
            hex_dump=pb.hex_dump(data),
            fields=fields,
            raw=data,
            note=note,
        )
        self.events.append(ev)
        return ev

    def send_start_sessions(
        self,
        overrides: Optional[Dict[str, Any]] = None,
        raw_override: Optional[bytes] = None,
    ) -> ControlEvent:
        data = pb.build_start_sessions(overrides=overrides, raw_override=raw_override)
        fields = {"command": pb.CMD_START_SESSIONS, "length": len(data)} if raw_override is None else {"raw_override": True, "length": len(data)}
        if overrides:
            fields.update(overrides)
        return self._send_raw("send_start_sessions", data, fields)

    def recv_start_ack(self, timeout_ms: Optional[int] = None) -> ControlEvent:
        data, outcome, note = self._recv_exact(pb.START_ACK_SIZE, timeout_ms)
        fields = pb.parse_start_ack(data) if data else {}
        self.last_outcome = outcome
        self.last_parsed = fields
        ev = ControlEvent(
            direction="RX",
            action="recv_start_ack",
            outcome=outcome,
            timestamp=_utc_iso(),
            length=len(data),
            hex_dump=pb.hex_dump(data),
            fields=fields,
            raw=data,
            note=note,
        )
        self.events.append(ev)
        return ev

    def send_stop_sessions(
        self,
        overrides: Optional[Dict[str, Any]] = None,
        raw_override: Optional[bytes] = None,
    ) -> ControlEvent:
        data = pb.build_stop_sessions(overrides=overrides, raw_override=raw_override)
        fields = {"command": pb.CMD_STOP_SESSIONS, "length": len(data)} if raw_override is None else {"raw_override": True, "length": len(data)}
        if overrides:
            fields.update(overrides)
        return self._send_raw("send_stop_sessions", data, fields)

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
