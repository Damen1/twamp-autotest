"""TWAMP-Test and TWAMP Light UDP engine with Scapy IP-layer crafting and RTT stats."""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
import time
from typing import Any, Dict, List, Optional, Tuple

from . import packet_builder as pb

# Optional Scapy import for raw IP layer control (DSCP/ECN/TTL/IPv6 TC/fragmentation)
try:
    from scapy.all import IP, IPv6, Raw, UDP, fragment, send as scapy_send  # type: ignore

    SCAPY_AVAILABLE = True
except Exception:  # noqa: BLE001
    SCAPY_AVAILABLE = False

# Linux SO_TIMESTAMPNS constant (fallback to time.monotonic_ns if unavailable)
SO_TIMESTAMPNS = getattr(socket, "SO_TIMESTAMPNS", 35)


def _compute_tos(dscp: Optional[int], ecn: Optional[int]) -> Optional[int]:
    if dscp is None and ecn is None:
        return None
    d = (int(dscp) & 0x3F) if dscp is not None else 0
    e = (int(ecn) & 0x03) if ecn is not None else 0
    return (d << 2) | e


def _extract_cmsg_timestamp_ns(ancdata: List[Any]) -> Optional[int]:
    for level, ctype, cdata in ancdata:
        if level == socket.SOL_SOCKET and ctype == SO_TIMESTAMPNS and len(cdata) >= 16:
            secs, nsecs = struct.unpack("ll", cdata[:16])
            return secs * 1_000_000_000 + nsecs
    return None


def _extract_cmsg_tos(ancdata: List[Any], ip_version: str) -> Optional[int]:
    ip_tos_opt = getattr(socket, "IP_TOS", 1)
    ipv6_tclass_opt = getattr(socket, "IPV6_TCLASS", 67)
    for level, ctype, cdata in ancdata:
        if ip_version == "ipv4" and level == socket.IPPROTO_IP and ctype == ip_tos_opt and len(cdata) >= 1:
            return cdata[0]
        if ip_version == "ipv6" and level == socket.IPPROTO_IPV6 and ctype == ipv6_tclass_opt and len(cdata) >= 4:
            return struct.unpack("i", cdata[:4])[0] & 0xFF
    return None


class TwampTestEngine:
    """Sends TWAMP-Test / TWAMP Light UDP probes and validates reflected packets."""

    def __init__(
        self,
        target_ip: str,
        target_port: int,
        ip_version: str = "auto",
        timeout_ms: int = 3000,
        local_ip: str = "",
        local_port: int = 0,
        enable_scapy: bool = True,
        iface: str = "",
    ) -> None:
        self.target_ip = target_ip
        self.target_port = target_port
        self.ip_version = self._resolve_ip_version(target_ip, ip_version)
        self.timeout_sec = max(0.05, timeout_ms / 1000.0)
        self.local_ip = local_ip
        self.local_port = local_port
        self.enable_scapy = enable_scapy and SCAPY_AVAILABLE
        self.iface = iface

    @staticmethod
    def _resolve_ip_version(target_ip: str, requested: str) -> str:
        req = (requested or "auto").lower()
        if req in ("ipv4", "4"):
            return "ipv4"
        if req in ("ipv6", "6"):
            return "ipv6"
        addr = ipaddress.ip_address(target_ip)
        return "ipv6" if isinstance(addr, ipaddress.IPv6Address) else "ipv4"

    def _create_socket(
        self,
        tos: Optional[int] = None,
        ttl: Optional[int] = None,
    ) -> socket.socket:
        family = socket.AF_INET6 if self.ip_version == "ipv6" else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout_sec)

        # Request kernel timestamps and TOS/TClass ancillary data where supported
        try:
            sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        except OSError:
            pass

        if self.ip_version == "ipv4":
            if tos is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, tos)
                except OSError:
                    pass
            if ttl is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, int(ttl))
                except OSError:
                    pass
            try:
                sock.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_RECVTOS", 13), 1)
            except OSError:
                pass
            bind_ip = self.local_ip or "0.0.0.0"
        else:
            if tos is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_IPV6, getattr(socket, "IPV6_TCLASS", 67), tos)
                except OSError:
                    pass
            if ttl is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, int(ttl))
                except OSError:
                    pass
            try:
                sock.setsockopt(socket.IPPROTO_IPV6, getattr(socket, "IPV6_RECVTCLASS", 66), 1)
            except OSError:
                pass
            bind_ip = self.local_ip or "::"

        sock.bind((bind_ip, self.local_port))
        return sock

    def _can_use_scapy_raw(self) -> bool:
        return self.enable_scapy and hasattr(os, "geteuid") and os.geteuid() == 0

    def _send_via_scapy(
        self,
        sport: int,
        payload: bytes,
        tos: Optional[int],
        ttl: Optional[int],
        fragsize: Optional[int] = None,
    ) -> None:
        if self.ip_version == "ipv4":
            ip_kwargs: Dict[str, Any] = {"dst": self.target_ip}
            if tos is not None:
                ip_kwargs["tos"] = tos
            if ttl is not None:
                ip_kwargs["ttl"] = int(ttl)
            pkt = IP(**ip_kwargs) / UDP(sport=sport, dport=self.target_port) / Raw(load=payload)
            if fragsize and fragsize > 0:
                frags = fragment(pkt, fragsize=fragsize)
                scapy_send(frags, iface=self.iface or None, verbose=False)
            else:
                scapy_send(pkt, iface=self.iface or None, verbose=False)
        else:
            ip6_kwargs: Dict[str, Any] = {"dst": self.target_ip}
            if tos is not None:
                ip6_kwargs["tc"] = tos
            if ttl is not None:
                ip6_kwargs["hlim"] = int(ttl)
            pkt = IPv6(**ip6_kwargs) / UDP(sport=sport, dport=self.target_port) / Raw(load=payload)
            scapy_send(pkt, iface=self.iface or None, verbose=False)

    def send_and_receive_batch(
        self,
        packets_spec: List[Dict[str, Any]],
        default_padding_length: int = 64,
        default_dscp: Optional[int] = None,
        default_ecn: Optional[int] = None,
        default_ttl: Optional[int] = None,
        default_ipv6_tclass: Optional[int] = None,
        fragsize: Optional[int] = None,
        interval_ms: int = 20,
    ) -> Dict[str, Any]:
        """Send a sequence of UDP test packets and collect reflected packets & metrics."""
        first_tos = (
            default_ipv6_tclass
            if self.ip_version == "ipv6" and default_ipv6_tclass is not None
            else _compute_tos(default_dscp, default_ecn)
        )
        sock = self._create_socket(tos=first_tos, ttl=default_ttl)
        sport = sock.getsockname()[1]

        use_scapy = self._can_use_scapy_raw() and (
            default_dscp is not None
            or default_ecn is not None
            or default_ttl is not None
            or default_ipv6_tclass is not None
            or fragsize is not None
            or any(
                p.get("dscp") is not None
                or p.get("ecn") is not None
                or p.get("ttl") is not None
                or p.get("ipv6_tclass") is not None
                or p.get("fragsize") is not None
                for p in packets_spec
            )
        )

        records: List[Dict[str, Any]] = []
        rtts_ms: List[float] = []
        received_count = 0
        out_of_order_count = 0
        last_reflector_seq: Optional[int] = None
        all_fields_match = True
        all_mbz_zero = True
        observed_tos_values: List[Optional[int]] = []
        observed_sender_ttls: List[Optional[int]] = []

        try:
            for idx, spec in enumerate(packets_spec):
                seq = int(spec.get("seq_num", idx))
                pad_len = int(spec.get("padding_length", default_padding_length))
                pad_byte = int(spec.get("padding_byte", 0))
                err_est = int(spec.get("error_estimate", 0x8001))
                overrides = spec.get("overrides")
                raw_override = spec.get("raw_override")

                dscp = spec.get("dscp", default_dscp)
                ecn = spec.get("ecn", default_ecn)
                ttl = spec.get("ttl", default_ttl)
                v6_tc = spec.get("ipv6_tclass", default_ipv6_tclass)
                p_frag = spec.get("fragsize", fragsize)
                tos = v6_tc if (self.ip_version == "ipv6" and v6_tc is not None) else _compute_tos(dscp, ecn)

                # Apply per-packet socket TOS/TTL if not using Scapy
                if not use_scapy:
                    if self.ip_version == "ipv4":
                        if tos is not None:
                            try:
                                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, tos)
                            except OSError:
                                pass
                        if ttl is not None:
                            try:
                                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, int(ttl))
                            except OSError:
                                pass
                    else:
                        if tos is not None:
                            try:
                                sock.setsockopt(socket.IPPROTO_IPV6, getattr(socket, "IPV6_TCLASS", 67), tos)
                            except OSError:
                                pass
                        if ttl is not None:
                            try:
                                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, int(ttl))
                            except OSError:
                                pass

                payload, tx_meta = pb.build_test_sender_packet(
                    seq_num=seq,
                    error_estimate=err_est,
                    padding_length=pad_len,
                    padding_byte=pad_byte,
                    overrides=overrides,
                    raw_override=raw_override,
                )

                tx_mono_ns = time.monotonic_ns()
                if use_scapy:
                    self._send_via_scapy(sport, payload, tos, ttl, p_frag)
                else:
                    sock.sendto(payload, (self.target_ip, self.target_port))

                rec: Dict[str, Any] = {
                    "index": idx,
                    "tx_seq": tx_meta.get("seq_num", seq),
                    "tx_timestamp": tx_meta.get("timestamp"),
                    "tx_error_estimate": tx_meta.get("error_estimate", err_est),
                    "tx_padding_length": tx_meta.get("padding_length", pad_len),
                    "tx_length": len(payload),
                    "tx_tos": tos,
                    "tx_dscp": dscp,
                    "tx_ecn": ecn,
                    "tx_ttl": ttl,
                    "used_scapy": use_scapy,
                    "tx_hex": pb.hex_dump(payload[:64]),
                    "received": False,
                    "rtt_ms": None,
                }

                try:
                    rx_data, ancdata, _flags, _addr = sock.recvmsg(65535, 1024)
                    rx_mono_ns = time.monotonic_ns()
                    rx_cmsg_tos = _extract_cmsg_tos(ancdata, self.ip_version)
                    rx_parsed = pb.parse_test_reflector_packet(rx_data)
                    _ = _extract_cmsg_timestamp_ns(ancdata)  # captured when kernel SO_TIMESTAMPNS active

                    rtt_ms = round((rx_mono_ns - tx_mono_ns) / 1_000_000.0, 3)
                    rtts_ms.append(rtt_ms)
                    received_count += 1

                    # Compare reflected sender fields against transmitted values
                    seq_match = rx_parsed.get("sender_seq") == rec["tx_seq"]
                    ts_match = rx_parsed.get("sender_ts") == rec["tx_timestamp"]
                    err_match = rx_parsed.get("sender_err_est") == rec["tx_error_estimate"]
                    mbz_ok = bool(rx_parsed.get("mbz_all_zero", False))
                    field_ok = seq_match and ts_match and err_match

                    if not field_ok:
                        all_fields_match = False
                    if not mbz_ok:
                        all_mbz_zero = False

                    refl_seq = rx_parsed.get("seq_num")
                    if refl_seq is not None:
                        if last_reflector_seq is not None and refl_seq <= last_reflector_seq:
                            out_of_order_count += 1
                        last_reflector_seq = refl_seq

                    observed_tos_values.append(rx_cmsg_tos)
                    observed_sender_ttls.append(rx_parsed.get("sender_ttl"))

                    rec.update(
                        {
                            "received": True,
                            "rtt_ms": rtt_ms,
                            "rx_length": len(rx_data),
                            "rx_tos": rx_cmsg_tos,
                            "rx_hex": pb.hex_dump(rx_data[:64]),
                            "rx_fields": rx_parsed,
                            "checks": {
                                "sender_seq_match": seq_match,
                                "sender_ts_match": ts_match,
                                "sender_err_est_match": err_match,
                                "mbz_all_zero": mbz_ok,
                                "length_valid": bool(rx_parsed.get("length_valid", False)),
                            },
                        }
                    )
                except socket.timeout:
                    rec["error"] = f"UDP receive timed out after {int(self.timeout_sec * 1000)} ms"
                    all_fields_match = False
                    all_mbz_zero = False
                except OSError as exc:
                    rec["error"] = f"UDP receive error: {exc}"
                    all_fields_match = False
                    all_mbz_zero = False

                records.append(rec)
                if interval_ms > 0 and idx + 1 < len(packets_spec):
                    time.sleep(interval_ms / 1000.0)
        finally:
            sock.close()

        sent_count = len(packets_spec)
        loss_count = sent_count - received_count
        loss_rate = round((loss_count / sent_count * 100.0), 2) if sent_count else 0.0
        avg_rtt = round(sum(rtts_ms) / len(rtts_ms), 3) if rtts_ms else None
        min_rtt = round(min(rtts_ms), 3) if rtts_ms else None
        max_rtt = round(max(rtts_ms), 3) if rtts_ms else None

        reflector_seqs = [
            r["rx_fields"]["seq_num"] for r in records if r.get("received") and "rx_fields" in r
        ]
        reflector_seq_monotonic = all(
            reflector_seqs[i] < reflector_seqs[i + 1] for i in range(len(reflector_seqs) - 1)
        ) if len(reflector_seqs) >= 2 else (len(reflector_seqs) == 1)

        return {
            "sent_count": sent_count,
            "received_count": received_count,
            "loss_count": loss_count,
            "loss_rate_pct": loss_rate,
            "out_of_order_count": out_of_order_count,
            "rtt_ms_avg": avg_rtt,
            "rtt_ms_min": min_rtt,
            "rtt_ms_max": max_rtt,
            "rtts_ms": rtts_ms,
            "all_fields_match": all_fields_match,
            "all_mbz_zero": all_mbz_zero,
            "reflector_seq_monotonic": reflector_seq_monotonic,
            "observed_tos_values": observed_tos_values,
            "observed_sender_ttls": observed_sender_ttls,
            "used_scapy": use_scapy,
            "packets": records,
        }
