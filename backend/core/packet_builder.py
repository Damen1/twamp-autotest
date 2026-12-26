"""RFC 5357 / RFC 4656 packet builders and parsers with field & raw overrides."""

from __future__ import annotations

import ipaddress
import struct
import time
from typing import Any, Dict, Optional, Tuple

# NTP epoch offset between 1900-01-01 and 1970-01-01
NTP_EPOCH_OFFSET = 2208988800

# TWAMP-Control Command Numbers (RFC 5357 / RFC 4656)
CMD_START_SESSIONS = 2
CMD_STOP_SESSIONS = 3
CMD_REQUEST_TW_SESSION = 5

# Modes bitmask (RFC 5357 Section 3.1)
MODE_UNAUTHENTICATED = 0x01
MODE_AUTHENTICATED = 0x02
MODE_ENCRYPTED = 0x04

# Packet struct definitions (network byte order '!')
SERVER_GREETING_FMT = "!12sI16s16sI12s"      # 64 bytes
SETUP_RESPONSE_FMT = "!I80s64s16s"           # 164 bytes
SERVER_START_FMT = "!15sB16sQQ"              # 48 bytes
REQUEST_TW_SESSION_FMT = "!BBBBIIHH16s16s16sIQQI8s16s"  # 112 bytes
ACCEPT_SESSION_FMT = "!BBH16s12s16s"         # 48 bytes
START_SESSIONS_FMT = "!B15s16s"              # 32 bytes
START_ACK_FMT = "!B15s16s"                   # 32 bytes
STOP_SESSIONS_FMT = "!BBHI8s16s"             # 32 bytes
TEST_SENDER_HDR_FMT = "!IQH"                 # 14 bytes
TEST_REFLECTOR_HDR_FMT = "!IQH2sQIQH2sB"     # 41 bytes

SERVER_GREETING_SIZE = struct.calcsize(SERVER_GREETING_FMT)
SETUP_RESPONSE_SIZE = struct.calcsize(SETUP_RESPONSE_FMT)
SERVER_START_SIZE = struct.calcsize(SERVER_START_FMT)
REQUEST_TW_SESSION_SIZE = struct.calcsize(REQUEST_TW_SESSION_FMT)
ACCEPT_SESSION_SIZE = struct.calcsize(ACCEPT_SESSION_FMT)
START_SESSIONS_SIZE = struct.calcsize(START_SESSIONS_FMT)
START_ACK_SIZE = struct.calcsize(START_ACK_FMT)
STOP_SESSIONS_SIZE = struct.calcsize(STOP_SESSIONS_FMT)
TEST_SENDER_HDR_SIZE = struct.calcsize(TEST_SENDER_HDR_FMT)
TEST_REFLECTOR_HDR_SIZE = struct.calcsize(TEST_REFLECTOR_HDR_FMT)

# RFC 4656 / 5357 Accept code descriptions
ACCEPT_CODES = {
    0: "OK",
    1: "Failure, reason unspecified",
    2: "Internal error",
    3: "Some aspect of request is not supported",
    4: "Cannot perform request due to permanent resource limitations",
    5: "Cannot perform request due to temporary resource limitations",
}


def now_ntp_timestamp() -> int:
    """Return current UTC time encoded as a 64-bit NTP timestamp."""
    ns = time.time_ns()
    secs = ns // 1_000_000_000 + NTP_EPOCH_OFFSET
    frac = int(((ns % 1_000_000_000) / 1_000_000_000) * (1 << 32))
    return ((secs & 0xFFFFFFFF) << 32) | (frac & 0xFFFFFFFF)


def ntp_to_float(ntp_ts: int) -> float:
    """Convert a 64-bit NTP timestamp to Unix epoch seconds (float)."""
    secs = (ntp_ts >> 32) - NTP_EPOCH_OFFSET
    frac = (ntp_ts & 0xFFFFFFFF) / float(1 << 32)
    return secs + frac


def hex_dump(data: bytes, bytes_per_line: int = 16) -> str:
    """Format raw bytes as a readable hex + ASCII dump."""
    if not data:
        return "<empty>"
    lines = []
    for offset in range(0, len(data), bytes_per_line):
        chunk = data[offset : offset + bytes_per_line]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part:<{bytes_per_line * 3 - 1}}  |{ascii_part}|")
    return "\n".join(lines)


def _coerce_bytes(val: Any, length: int, name: str) -> bytes:
    """Convert int/str/hex/bytes override into fixed-length bytes."""
    if isinstance(val, (bytes, bytearray)):
        raw = bytes(val)
    elif isinstance(val, str):
        s = val.strip()
        if s.startswith("0x") or s.startswith("0X"):
            raw = bytes.fromhex(s[2:])
        else:
            try:
                raw = bytes.fromhex(s.replace(" ", ""))
            except ValueError:
                raw = s.encode("utf-8")
    elif isinstance(val, int):
        raw = val.to_bytes(length, byteorder="big", signed=False)
    else:
        raise TypeError(f"Unsupported value type for {name}: {type(val)!r}")

    if len(raw) < length:
        raw = raw + b"\x00" * (length - len(raw))
    elif len(raw) > length:
        raw = raw[:length]
    return raw


def encode_twamp_address(ip_str: str) -> Tuple[bytes, int]:
    """Encode IPv4 or IPv6 string into 16-byte TWAMP address field and ipvn (4 or 6)."""
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv4Address):
        # RFC 4656 Section 3.5: IPv4 address placed in first 4 bytes, remaining 12 bytes zero
        return addr.packed + b"\x00" * 12, 4
    return addr.packed, 6


def is_all_zero(data: bytes) -> bool:
    return all(b == 0 for b in data)


def _apply_overrides(fields: Dict[str, Any], overrides: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not overrides:
        return fields
    merged = dict(fields)
    merged.update(overrides)
    return merged


def _resolve_raw_override(raw_override: Any) -> Optional[bytes]:
    if raw_override is None:
        return None
    if isinstance(raw_override, (bytes, bytearray)):
        return bytes(raw_override)
    if isinstance(raw_override, str):
        s = raw_override.strip().replace(" ", "")
        if s.startswith("0x") or s.startswith("0X"):
            s = s[2:]
        return bytes.fromhex(s)
    raise TypeError(f"raw_override must be bytes or hex str, got {type(raw_override)!r}")


# ---------------------------------------------------------------------------
# 1. Server Greeting (64B, RX)
# ---------------------------------------------------------------------------
def parse_server_greeting(data: bytes) -> Dict[str, Any]:
    """Parse RFC 5357 Server Greeting packet (expected 64 bytes)."""
    result: Dict[str, Any] = {
        "length": len(data),
        "length_valid": len(data) == SERVER_GREETING_SIZE,
    }
    if len(data) < SERVER_GREETING_SIZE:
        result["error"] = f"Truncated Server Greeting: got {len(data)}B, expected {SERVER_GREETING_SIZE}B"
        return result

    unused, modes, challenge, salt, count, mbz = struct.unpack(
        SERVER_GREETING_FMT, data[:SERVER_GREETING_SIZE]
    )
    result.update(
        {
            "unused_hex": unused.hex(),
            "modes": modes,
            "supports_unauthenticated": bool(modes & MODE_UNAUTHENTICATED),
            "supports_authenticated": bool(modes & MODE_AUTHENTICATED),
            "supports_encrypted": bool(modes & MODE_ENCRYPTED),
            "challenge_hex": challenge.hex(),
            "salt_hex": salt.hex(),
            "count": count,
            "mbz_hex": mbz.hex(),
            "mbz_all_zero": is_all_zero(mbz),
        }
    )
    return result


def build_server_greeting(
    overrides: Optional[Dict[str, Any]] = None,
    raw_override: Optional[bytes] = None,
) -> bytes:
    """Build Server Greeting (primarily for unit tests / mock responder)."""
    raw = _resolve_raw_override(raw_override)
    if raw is not None:
        return raw
    f = _apply_overrides(
        {
            "unused": b"\x00" * 12,
            "modes": MODE_UNAUTHENTICATED,
            "challenge": b"\x00" * 16,
            "salt": b"\x00" * 16,
            "count": 1024,
            "mbz": b"\x00" * 12,
        },
        overrides,
    )
    return struct.pack(
        SERVER_GREETING_FMT,
        _coerce_bytes(f["unused"], 12, "unused"),
        int(f["modes"]),
        _coerce_bytes(f["challenge"], 16, "challenge"),
        _coerce_bytes(f["salt"], 16, "salt"),
        int(f["count"]),
        _coerce_bytes(f["mbz"], 12, "mbz"),
    )


# ---------------------------------------------------------------------------
# 2. Set-Up-Response (164B, TX)
# ---------------------------------------------------------------------------
def build_setup_response(
    overrides: Optional[Dict[str, Any]] = None,
    raw_override: Optional[bytes] = None,
) -> bytes:
    """Build RFC 5357 Set-Up-Response (164 bytes)."""
    raw = _resolve_raw_override(raw_override)
    if raw is not None:
        return raw
    f = _apply_overrides(
        {
            "mode": MODE_UNAUTHENTICATED,
            "key_id": b"\x00" * 80,
            "token": b"\x00" * 64,
            "client_iv": b"\x00" * 16,
        },
        overrides,
    )
    return struct.pack(
        SETUP_RESPONSE_FMT,
        int(f["mode"]),
        _coerce_bytes(f["key_id"], 80, "key_id"),
        _coerce_bytes(f["token"], 64, "token"),
        _coerce_bytes(f["client_iv"], 16, "client_iv"),
    )


def parse_setup_response(data: bytes) -> Dict[str, Any]:
    if len(data) < SETUP_RESPONSE_SIZE:
        return {"length": len(data), "error": f"Truncated Set-Up-Response: {len(data)}B"}
    mode, key_id, token, client_iv = struct.unpack(SETUP_RESPONSE_FMT, data[:SETUP_RESPONSE_SIZE])
    return {
        "length": len(data),
        "mode": mode,
        "key_id_hex": key_id.hex(),
        "token_hex": token.hex(),
        "client_iv_hex": client_iv.hex(),
    }


# ---------------------------------------------------------------------------
# 3. Server-Start (48B, RX)
# ---------------------------------------------------------------------------
def parse_server_start(data: bytes) -> Dict[str, Any]:
    """Parse RFC 5357 Server-Start packet (48 bytes)."""
    result: Dict[str, Any] = {
        "length": len(data),
        "length_valid": len(data) == SERVER_START_SIZE,
    }
    if len(data) < SERVER_START_SIZE:
        result["error"] = f"Truncated Server-Start: got {len(data)}B, expected {SERVER_START_SIZE}B"
        return result
    unused, accept, server_iv, start_time, mbz = struct.unpack(
        SERVER_START_FMT, data[:SERVER_START_SIZE]
    )
    result.update(
        {
            "unused_hex": unused.hex(),
            "accept": accept,
            "accept_desc": ACCEPT_CODES.get(accept, f"Unknown ({accept})"),
            "server_iv_hex": server_iv.hex(),
            "start_time": start_time,
            "mbz": mbz,
            "mbz_all_zero": mbz == 0,
        }
    )
    return result


def build_server_start(
    overrides: Optional[Dict[str, Any]] = None,
    raw_override: Optional[bytes] = None,
) -> bytes:
    raw = _resolve_raw_override(raw_override)
    if raw is not None:
        return raw
    f = _apply_overrides(
        {
            "unused": b"\x00" * 15,
            "accept": 0,
            "server_iv": b"\x00" * 16,
            "start_time": now_ntp_timestamp(),
            "mbz": 0,
        },
        overrides,
    )
    return struct.pack(
        SERVER_START_FMT,
        _coerce_bytes(f["unused"], 15, "unused"),
        int(f["accept"]),
        _coerce_bytes(f["server_iv"], 16, "server_iv"),
        int(f["start_time"]),
        int(f["mbz"]),
    )


# ---------------------------------------------------------------------------
# 4. Request-TW-Session (112B, TX)
# ---------------------------------------------------------------------------
def build_request_tw_session(
    sender_ip: str = "0.0.0.0",
    receiver_ip: str = "0.0.0.0",
    sender_port: int = 0,
    receiver_port: int = 0,
    overrides: Optional[Dict[str, Any]] = None,
    raw_override: Optional[bytes] = None,
) -> bytes:
    """Build RFC 5357 Request-TW-Session packet (112 bytes)."""
    raw = _resolve_raw_override(raw_override)
    if raw is not None:
        return raw

    sender_addr_b, ipvn_s = encode_twamp_address(sender_ip)
    receiver_addr_b, _ = encode_twamp_address(receiver_ip)
    f = _apply_overrides(
        {
            "command": CMD_REQUEST_TW_SESSION,
            "ipvn": ipvn_s,
            "conf_sender": 0,
            "conf_receiver": 0,
            "num_slots": 0,
            "num_packets": 0,
            "sender_port": sender_port,
            "receiver_port": receiver_port,
            "sender_addr": sender_addr_b,
            "receiver_addr": receiver_addr_b,
            "sid": b"\x00" * 16,
            "padding_length": 64,
            "start_time": 0,
            "timeout": (2 << 32),  # 2 seconds NTP
            "type_p_descriptor": 0,
            "mbz": b"\x00" * 8,
            "hmac": b"\x00" * 16,
        },
        overrides,
    )
    return struct.pack(
        REQUEST_TW_SESSION_FMT,
        int(f["command"]),
        int(f["ipvn"]),
        int(f["conf_sender"]),
        int(f["conf_receiver"]),
        int(f["num_slots"]),
        int(f["num_packets"]),
        int(f["sender_port"]),
        int(f["receiver_port"]),
        _coerce_bytes(f["sender_addr"], 16, "sender_addr"),
        _coerce_bytes(f["receiver_addr"], 16, "receiver_addr"),
        _coerce_bytes(f["sid"], 16, "sid"),
        int(f["padding_length"]),
        int(f["start_time"]),
        int(f["timeout"]),
        int(f["type_p_descriptor"]),
        _coerce_bytes(f["mbz"], 8, "mbz"),
        _coerce_bytes(f["hmac"], 16, "hmac"),
    )


def parse_request_tw_session(data: bytes) -> Dict[str, Any]:
    if len(data) < REQUEST_TW_SESSION_SIZE:
        return {"length": len(data), "error": f"Truncated Request-TW-Session: {len(data)}B"}
    (
        command,
        ipvn,
        conf_sender,
        conf_receiver,
        num_slots,
        num_packets,
        sender_port,
        receiver_port,
        sender_addr,
        receiver_addr,
        sid,
        padding_length,
        start_time,
        timeout,
        type_p_descriptor,
        mbz,
        hmac,
    ) = struct.unpack(REQUEST_TW_SESSION_FMT, data[:REQUEST_TW_SESSION_SIZE])
    return {
        "length": len(data),
        "command": command,
        "ipvn": ipvn,
        "conf_sender": conf_sender,
        "conf_receiver": conf_receiver,
        "num_slots": num_slots,
        "num_packets": num_packets,
        "sender_port": sender_port,
        "receiver_port": receiver_port,
        "sender_addr_hex": sender_addr.hex(),
        "receiver_addr_hex": receiver_addr.hex(),
        "sid_hex": sid.hex(),
        "padding_length": padding_length,
        "start_time": start_time,
        "timeout": timeout,
        "type_p_descriptor": type_p_descriptor,
        "mbz_hex": mbz.hex(),
        "mbz_all_zero": is_all_zero(mbz),
        "hmac_hex": hmac.hex(),
    }


# ---------------------------------------------------------------------------
# 5. Accept-Session (48B, RX)
# ---------------------------------------------------------------------------
def parse_accept_session(data: bytes) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "length": len(data),
        "length_valid": len(data) == ACCEPT_SESSION_SIZE,
    }
    if len(data) < ACCEPT_SESSION_SIZE:
        result["error"] = f"Truncated Accept-Session: got {len(data)}B, expected {ACCEPT_SESSION_SIZE}B"
        return result
    accept, mbz1, port, sid, mbz2, hmac = struct.unpack(ACCEPT_SESSION_FMT, data[:ACCEPT_SESSION_SIZE])
    result.update(
        {
            "accept": accept,
            "accept_desc": ACCEPT_CODES.get(accept, f"Unknown ({accept})"),
            "mbz1": mbz1,
            "port": port,
            "sid_hex": sid.hex(),
            "mbz2_hex": mbz2.hex(),
            "mbz_all_zero": mbz1 == 0 and is_all_zero(mbz2),
            "hmac_hex": hmac.hex(),
        }
    )
    return result


def build_accept_session(
    overrides: Optional[Dict[str, Any]] = None,
    raw_override: Optional[bytes] = None,
) -> bytes:
    raw = _resolve_raw_override(raw_override)
    if raw is not None:
        return raw
    f = _apply_overrides(
        {
            "accept": 0,
            "mbz1": 0,
            "port": 0,
            "sid": b"\x00" * 16,
            "mbz2": b"\x00" * 12,
            "hmac": b"\x00" * 16,
        },
        overrides,
    )
    return struct.pack(
        ACCEPT_SESSION_FMT,
        int(f["accept"]),
        int(f["mbz1"]),
        int(f["port"]),
        _coerce_bytes(f["sid"], 16, "sid"),
        _coerce_bytes(f["mbz2"], 12, "mbz2"),
        _coerce_bytes(f["hmac"], 16, "hmac"),
    )


# ---------------------------------------------------------------------------
# 6. Start-Sessions & Start-Ack (32B)
# ---------------------------------------------------------------------------
def build_start_sessions(
    overrides: Optional[Dict[str, Any]] = None,
    raw_override: Optional[bytes] = None,
) -> bytes:
    raw = _resolve_raw_override(raw_override)
    if raw is not None:
        return raw
    f = _apply_overrides(
        {
            "command": CMD_START_SESSIONS,
            "mbz": b"\x00" * 15,
            "hmac": b"\x00" * 16,
        },
        overrides,
    )
    return struct.pack(
        START_SESSIONS_FMT,
        int(f["command"]),
        _coerce_bytes(f["mbz"], 15, "mbz"),
        _coerce_bytes(f["hmac"], 16, "hmac"),
    )


def parse_start_ack(data: bytes) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "length": len(data),
        "length_valid": len(data) == START_ACK_SIZE,
    }
    if len(data) < START_ACK_SIZE:
        result["error"] = f"Truncated Start-Ack: got {len(data)}B, expected {START_ACK_SIZE}B"
        return result
    accept, mbz, hmac = struct.unpack(START_ACK_FMT, data[:START_ACK_SIZE])
    result.update(
        {
            "accept": accept,
            "accept_desc": ACCEPT_CODES.get(accept, f"Unknown ({accept})"),
            "mbz_hex": mbz.hex(),
            "mbz_all_zero": is_all_zero(mbz),
            "hmac_hex": hmac.hex(),
        }
    )
    return result


def build_start_ack(
    overrides: Optional[Dict[str, Any]] = None,
    raw_override: Optional[bytes] = None,
) -> bytes:
    raw = _resolve_raw_override(raw_override)
    if raw is not None:
        return raw
    f = _apply_overrides(
        {
            "accept": 0,
            "mbz": b"\x00" * 15,
            "hmac": b"\x00" * 16,
        },
        overrides,
    )
    return struct.pack(
        START_ACK_FMT,
        int(f["accept"]),
        _coerce_bytes(f["mbz"], 15, "mbz"),
        _coerce_bytes(f["hmac"], 16, "hmac"),
    )


# ---------------------------------------------------------------------------
# 7. Stop-Sessions (32B, TX)
# ---------------------------------------------------------------------------
def build_stop_sessions(
    overrides: Optional[Dict[str, Any]] = None,
    raw_override: Optional[bytes] = None,
) -> bytes:
    raw = _resolve_raw_override(raw_override)
    if raw is not None:
        return raw
    f = _apply_overrides(
        {
            "command": CMD_STOP_SESSIONS,
            "accept": 0,
            "mbz1": 0,
            "num_sessions": 1,
            "mbz2": b"\x00" * 8,
            "hmac": b"\x00" * 16,
        },
        overrides,
    )
    return struct.pack(
        STOP_SESSIONS_FMT,
        int(f["command"]),
        int(f["accept"]),
        int(f["mbz1"]),
        int(f["num_sessions"]),
        _coerce_bytes(f["mbz2"], 8, "mbz2"),
        _coerce_bytes(f["hmac"], 16, "hmac"),
    )


# ---------------------------------------------------------------------------
# 8. TWAMP-Test Unauthenticated Packet (UDP)
# ---------------------------------------------------------------------------
def build_test_sender_packet(
    seq_num: int = 0,
    timestamp: Optional[int] = None,
    error_estimate: int = 0x8001,  # S=1, Z=0, Scale=0, Multiplier=1
    padding_length: int = 64,
    padding_byte: int = 0x00,
    overrides: Optional[Dict[str, Any]] = None,
    raw_override: Optional[bytes] = None,
) -> Tuple[bytes, Dict[str, Any]]:
    """Build TWAMP-Test Session-Sender unauthenticated UDP payload."""
    raw = _resolve_raw_override(raw_override)
    if raw is not None:
        return raw, {"raw_override": True, "length": len(raw)}

    ts = now_ntp_timestamp() if timestamp is None else timestamp
    f = _apply_overrides(
        {
            "seq_num": seq_num,
            "timestamp": ts,
            "error_estimate": error_estimate,
            "padding_length": padding_length,
            "padding_byte": padding_byte,
            "padding": None,
        },
        overrides,
    )
    hdr = struct.pack(
        TEST_SENDER_HDR_FMT,
        int(f["seq_num"]) & 0xFFFFFFFF,
        int(f["timestamp"]) & 0xFFFFFFFFFFFFFFFF,
        int(f["error_estimate"]) & 0xFFFF,
    )
    if f["padding"] is not None:
        pad_len = len(f["padding"])
        padding = bytes(f["padding"])
    else:
        pad_len = max(0, int(f["padding_length"]))
        padding = bytes([int(f["padding_byte"]) & 0xFF]) * pad_len

    meta = {
        "seq_num": int(f["seq_num"]) & 0xFFFFFFFF,
        "timestamp": int(f["timestamp"]) & 0xFFFFFFFFFFFFFFFF,
        "error_estimate": int(f["error_estimate"]) & 0xFFFF,
        "padding_length": pad_len,
        "total_length": len(hdr) + len(padding),
    }
    return hdr + padding, meta


def parse_test_reflector_packet(data: bytes) -> Dict[str, Any]:
    """Parse TWAMP-Test Reflector unauthenticated UDP payload (min 41 bytes)."""
    result: Dict[str, Any] = {
        "length": len(data),
        "length_valid": len(data) >= TEST_REFLECTOR_HDR_SIZE,
    }
    if len(data) < TEST_REFLECTOR_HDR_SIZE:
        result["error"] = (
            f"Truncated Reflector packet: got {len(data)}B, min {TEST_REFLECTOR_HDR_SIZE}B"
        )
        return result

    (
        seq_num,
        rx_ts,
        err_est,
        mbz1,
        rx_ts_2,
        sender_seq,
        sender_ts,
        sender_err_est,
        mbz2,
        sender_ttl,
    ) = struct.unpack(TEST_REFLECTOR_HDR_FMT, data[:TEST_REFLECTOR_HDR_SIZE])
    padding = data[TEST_REFLECTOR_HDR_SIZE:]
    result.update(
        {
            "seq_num": seq_num,
            "rx_ts": rx_ts,
            "err_est": err_est,
            "mbz1_hex": mbz1.hex(),
            "mbz1_all_zero": is_all_zero(mbz1),
            "rx_ts_2": rx_ts_2,
            "sender_seq": sender_seq,
            "sender_ts": sender_ts,
            "sender_err_est": sender_err_est,
            "mbz2_hex": mbz2.hex(),
            "mbz2_all_zero": is_all_zero(mbz2),
            "mbz_all_zero": is_all_zero(mbz1) and is_all_zero(mbz2),
            "sender_ttl": sender_ttl,
            "padding_length": len(padding),
        }
    )
    return result


def build_test_reflector_packet(
    sender_payload: bytes,
    seq_num: int = 0,
    sender_ttl: int = 64,
    overrides: Optional[Dict[str, Any]] = None,
    raw_override: Optional[bytes] = None,
) -> bytes:
    """Build Reflector packet from Sender payload (for unit tests / mock reflector)."""
    raw = _resolve_raw_override(raw_override)
    if raw is not None:
        return raw

    if len(sender_payload) >= TEST_SENDER_HDR_SIZE:
        s_seq, s_ts, s_err = struct.unpack(TEST_SENDER_HDR_FMT, sender_payload[:TEST_SENDER_HDR_SIZE])
        pad_len = max(0, len(sender_payload) - TEST_SENDER_HDR_SIZE)
    else:
        s_seq, s_ts, s_err, pad_len = 0, 0, 0, 0

    rx_ts = now_ntp_timestamp()
    f = _apply_overrides(
        {
            "seq_num": seq_num,
            "rx_ts": rx_ts,
            "err_est": 0x8001,
            "mbz1": b"\x00\x00",
            "rx_ts_2": rx_ts,
            "sender_seq": s_seq,
            "sender_ts": s_ts,
            "sender_err_est": s_err,
            "mbz2": b"\x00\x00",
            "sender_ttl": sender_ttl,
            "padding": b"\x00" * pad_len,
        },
        overrides,
    )
    hdr = struct.pack(
        TEST_REFLECTOR_HDR_FMT,
        int(f["seq_num"]) & 0xFFFFFFFF,
        int(f["rx_ts"]) & 0xFFFFFFFFFFFFFFFF,
        int(f["err_est"]) & 0xFFFF,
        _coerce_bytes(f["mbz1"], 2, "mbz1"),
        int(f["rx_ts_2"]) & 0xFFFFFFFFFFFFFFFF,
        int(f["sender_seq"]) & 0xFFFFFFFF,
        int(f["sender_ts"]) & 0xFFFFFFFFFFFFFFFF,
        int(f["sender_err_est"]) & 0xFFFF,
        _coerce_bytes(f["mbz2"], 2, "mbz2"),
        int(f["sender_ttl"]) & 0xFF,
    )
    return hdr + bytes(f["padding"])
