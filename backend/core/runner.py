"""YAML test case loader, executor, and assertion/diff engine."""

from __future__ import annotations

import ipaddress
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import yaml

from .control_engine import TwampControlEngine
from .sniffer import PacketSniffer
from .test_engine import TwampTestEngine

LogCallback = Callable[[Dict[str, Any]], None]


def resolve_ip_version(target_ip: str, requested: str = "auto") -> str:
    req = (requested or "auto").lower()
    if req in ("ipv4", "4"):
        return "ipv4"
    if req in ("ipv6", "6"):
        return "ipv6"
    addr = ipaddress.ip_address(target_ip)
    return "ipv6" if isinstance(addr, ipaddress.IPv6Address) else "ipv4"


def load_cases(
    cases_dir: str | Path,
    suite: Optional[str] = None,
    level: Optional[str] = None,
    protocol: Optional[str] = None,
    case_ids: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Load and optionally filter YAML test cases from cases_dir."""
    root = Path(cases_dir)
    if not root.exists():
        return []
    cases: List[Dict[str, Any]] = []
    for path in sorted(root.rglob("*.yaml")):
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if not isinstance(data, dict) or "case_id" not in data:
            continue
        data["_path"] = str(path)
        if suite and data.get("suite") != suite:
            continue
        if level and str(data.get("level", "")).upper() != level.upper():
            continue
        if protocol and data.get("protocol") != protocol:
            continue
        if case_ids and data.get("case_id") not in case_ids:
            continue
        cases.append(data)
    return cases


def _record_diff(
    diffs: List[Dict[str, Any]],
    field: str,
    expected: Any,
    actual: Any,
    passed: bool,
    detail: str = "",
) -> None:
    diffs.append(
        {
            "field": field,
            "expected": expected,
            "actual": actual,
            "passed": passed,
            "detail": detail,
        }
    )


def evaluate_expectations(
    expect: Dict[str, Any],
    ctrl: Optional[TwampControlEngine],
    test_summary: Optional[Dict[str, Any]],
    reconnected_ok: Optional[bool] = None,
) -> List[Dict[str, Any]]:
    """Compare observed runtime values against YAML `expect` assertions."""
    diffs: List[Dict[str, Any]] = []
    if not expect:
        return diffs

    last_outcome = ctrl.last_outcome if ctrl else None
    last_fields = ctrl.last_parsed if ctrl else {}

    if "last_action_in" in expect:
        allowed = expect["last_action_in"]
        _record_diff(
            diffs,
            "last_action",
            f"in {allowed}",
            last_outcome,
            last_outcome in allowed,
        )

    if "greeting_length" in expect:
        actual = last_fields.get("length")
        _record_diff(diffs, "greeting.length", expect["greeting_length"], actual, actual == expect["greeting_length"])

    if "greeting_mbz_zero" in expect:
        actual = last_fields.get("mbz_all_zero")
        _record_diff(diffs, "greeting.mbz_all_zero", expect["greeting_mbz_zero"], actual, actual == expect["greeting_mbz_zero"])

    if "greeting_supports_unauth" in expect:
        actual = last_fields.get("supports_unauthenticated")
        _record_diff(
            diffs,
            "greeting.supports_unauthenticated",
            expect["greeting_supports_unauth"],
            actual,
            actual == expect["greeting_supports_unauth"],
        )

    if "accept_equal" in expect:
        exp_val = expect["accept_equal"]
        actual = last_fields.get("accept")
        _record_diff(diffs, "accept", exp_val, actual, actual == exp_val)

    if "accept_not_equal" in expect:
        forbidden = expect["accept_not_equal"]
        # If peer closed/reset without replying, spec allows rejection via FIN/RST
        if last_outcome in ("tcp_fin", "tcp_rst") and "accept" not in last_fields:
            _record_diff(
                diffs,
                "accept",
                f"!= {forbidden} (or TCP FIN/RST)",
                f"connection closed ({last_outcome})",
                True,
                "Peer rejected request by closing connection",
            )
        else:
            actual = last_fields.get("accept")
            _record_diff(diffs, "accept", f"!= {forbidden}", actual, actual is not None and actual != forbidden)

    if "reconnect_ok" in expect:
        _record_diff(
            diffs,
            "reconnect_ok",
            expect["reconnect_ok"],
            reconnected_ok,
            reconnected_ok == expect["reconnect_ok"],
        )

    # Test-plane assertions
    if test_summary is not None:
        if "min_received" in expect:
            actual = test_summary.get("received_count", 0)
            _record_diff(diffs, "test.received_count", f">= {expect['min_received']}", actual, actual >= expect["min_received"])

        if "max_loss_rate_pct" in expect:
            actual = test_summary.get("loss_rate_pct", 100.0)
            _record_diff(
                diffs,
                "test.loss_rate_pct",
                f"<= {expect['max_loss_rate_pct']}",
                actual,
                actual <= expect["max_loss_rate_pct"],
            )

        if "fields_match" in expect:
            actual = test_summary.get("all_fields_match")
            _record_diff(diffs, "test.sender_fields_match", expect["fields_match"], actual, actual == expect["fields_match"])

        if "mbz_zero" in expect:
            actual = test_summary.get("all_mbz_zero")
            _record_diff(diffs, "test.mbz_all_zero", expect["mbz_zero"], actual, actual == expect["mbz_zero"])

        if "reflector_seq_monotonic" in expect:
            actual = test_summary.get("reflector_seq_monotonic")
            _record_diff(
                diffs,
                "test.reflector_seq_monotonic",
                expect["reflector_seq_monotonic"],
                actual,
                actual == expect["reflector_seq_monotonic"],
            )

        if "sender_ttl_present" in expect:
            ttls = test_summary.get("observed_sender_ttls", [])
            actual = bool(ttls) and all(isinstance(t, int) and 0 < t <= 255 for t in ttls)
            _record_diff(
                diffs,
                "test.sender_ttl_present",
                expect["sender_ttl_present"],
                ttls,
                actual == expect["sender_ttl_present"],
            )

        if "tos_observed" in expect:
            tos_vals = test_summary.get("observed_tos_values", [])
            actual = bool(tos_vals) and all(t is not None for t in tos_vals)
            _record_diff(
                diffs,
                "test.tos_observed",
                expect["tos_observed"],
                tos_vals,
                actual == expect["tos_observed"],
                detail="Reflector IP TOS/IPv6 TC observed via ancillary data" if actual else "No TOS cmsg (informational on loopback)",
            )

    return diffs


def execute_case(
    case: Dict[str, Any],
    run_id: str,
    target_ip: str,
    control_port: int = 862,
    light_port: int = 862,
    iface: str = "eth0",
    ip_version: str = "auto",
    timeout_ms: int = 3000,
    enable_scapy: bool = True,
    capture_enabled: bool = True,
    reports_dir: str | Path = "backend/reports",
    log_cb: Optional[LogCallback] = None,
) -> Dict[str, Any]:
    """Execute a single YAML test case and return structured result with diffs & events."""
    case_id = case["case_id"]
    expect = case.get("expect", {}) or {}
    step_timeout_ms = int(expect.get("timeout_ms", timeout_ms))
    eff_ip_ver = case.get("ip_version", "auto")
    if eff_ip_ver == "auto":
        eff_ip_ver = resolve_ip_version(target_ip, ip_version)

    def emit(level: str, message: str, extra: Optional[Dict[str, Any]] = None) -> None:
        if log_cb:
            payload: Dict[str, Any] = {
                "run_id": run_id,
                "case_id": case_id,
                "level": level,
                "message": message,
            }
            if extra:
                payload.update(extra)
            log_cb(payload)

    t0 = time.monotonic()
    reports_path = Path(reports_dir)
    reports_path.mkdir(parents=True, exist_ok=True)
    pcap_path = reports_path / f"{run_id}_{case_id}.pcap"
    sniffer: Optional[PacketSniffer] = None
    pcap_file: Optional[str] = None
    pcap_note: str = ""

    if capture_enabled and case.get("capture_pcap", False):
        sniffer = PacketSniffer(iface=iface, target_ip=target_ip, output_path=pcap_path)
        if sniffer.start():
            emit("INFO", f"Started tcpdump capture on {iface} -> {pcap_path.name}")
        else:
            pcap_note = sniffer.error or "tcpdump unavailable"
            emit("WARN", f"PCAP capture skipped: {pcap_note}")

    ctrl = TwampControlEngine(
        target_ip=target_ip,
        control_port=control_port,
        ip_version=eff_ip_ver,
        timeout_ms=step_timeout_ms,
    )
    events_out: List[Dict[str, Any]] = []
    test_summary: Optional[Dict[str, Any]] = None
    reconnected_ok: Optional[bool] = None
    error_msg: Optional[str] = None

    try:
        emit("INFO", f"[{case_id}] Starting: {case.get('title', '')}")
        steps = case.get("steps", [])
        for step in steps:
            action = step.get("action", "")
            override = step.get("override") or step.get("overrides")
            raw_override = step.get("raw_override")
            s_timeout = int(step.get("timeout_ms", step_timeout_ms))

            if action == "connect_control":
                ev = ctrl.connect(timeout_ms=s_timeout)
                events_out.append(ev.to_dict())
                emit("INFO", f"connect_control -> {ev.outcome}", {"event": ev.to_dict()})

            elif action == "recv_greeting":
                ev = ctrl.recv_greeting(timeout_ms=s_timeout)
                events_out.append(ev.to_dict())
                emit("INFO", f"recv_greeting -> {ev.outcome} ({ev.length}B)", {"event": ev.to_dict()})

            elif action == "send_setup_response":
                ev = ctrl.send_setup_response(overrides=override, raw_override=raw_override)
                events_out.append(ev.to_dict())
                emit("INFO", f"send_setup_response -> {ev.outcome}", {"event": ev.to_dict()})

            elif action == "recv_server_start":
                ev = ctrl.recv_server_start(timeout_ms=s_timeout)
                events_out.append(ev.to_dict())
                emit("INFO", f"recv_server_start -> {ev.outcome} accept={ev.fields.get('accept')}", {"event": ev.to_dict()})

            elif action == "send_request_tw_session":
                ev = ctrl.send_request_tw_session(
                    sender_port=int(step.get("sender_port", 0)),
                    receiver_port=int(step.get("receiver_port", 0)),
                    overrides=override,
                    raw_override=raw_override,
                )
                events_out.append(ev.to_dict())
                emit("INFO", f"send_request_tw_session -> {ev.outcome}", {"event": ev.to_dict()})

            elif action == "recv_accept_session":
                ev = ctrl.recv_accept_session(timeout_ms=s_timeout)
                events_out.append(ev.to_dict())
                emit(
                    "INFO",
                    f"recv_accept_session -> {ev.outcome} accept={ev.fields.get('accept')} port={ev.fields.get('port')}",
                    {"event": ev.to_dict()},
                )

            elif action == "send_start_sessions":
                ev = ctrl.send_start_sessions(overrides=override, raw_override=raw_override)
                events_out.append(ev.to_dict())
                emit("INFO", f"send_start_sessions -> {ev.outcome}", {"event": ev.to_dict()})

            elif action == "recv_start_ack":
                ev = ctrl.recv_start_ack(timeout_ms=s_timeout)
                events_out.append(ev.to_dict())
                emit("INFO", f"recv_start_ack -> {ev.outcome} accept={ev.fields.get('accept')}", {"event": ev.to_dict()})

            elif action == "send_stop_sessions":
                ev = ctrl.send_stop_sessions(overrides=override, raw_override=raw_override)
                events_out.append(ev.to_dict())
                emit("INFO", f"send_stop_sessions -> {ev.outcome}", {"event": ev.to_dict()})

            elif action == "close_control":
                ctrl.close()
                emit("INFO", "close_control completed")

            elif action == "verify_reconnect":
                # Open a fresh control connection and verify Greeting + Setup + Server-Start succeed
                probe = TwampControlEngine(
                    target_ip=target_ip,
                    control_port=control_port,
                    ip_version=eff_ip_ver,
                    timeout_ms=s_timeout,
                )
                try:
                    c_ev = probe.connect(timeout_ms=s_timeout)
                    g_ev = probe.recv_greeting(timeout_ms=s_timeout) if c_ev.outcome == "responded" else None
                    reconnected_ok = bool(g_ev and g_ev.outcome == "responded" and g_ev.fields.get("length_valid"))
                    emit("INFO", f"verify_reconnect -> {'OK' if reconnected_ok else 'FAILED'}")
                finally:
                    probe.close()

            elif action == "send_test_packets":
                target_udp_port = int(step.get("port") or ctrl.negotiated_port or light_port)
                packets_spec = step.get("packets")
                if not packets_spec:
                    count = int(step.get("count", 5))
                    packets_spec = [{"seq_num": i} for i in range(count)]

                engine = TwampTestEngine(
                    target_ip=target_ip,
                    target_port=target_udp_port,
                    ip_version=eff_ip_ver,
                    timeout_ms=s_timeout,
                    enable_scapy=enable_scapy,
                    iface=iface,
                )
                test_summary = engine.send_and_receive_batch(
                    packets_spec=packets_spec,
                    default_padding_length=int(step.get("padding_length", 64)),
                    default_dscp=step.get("dscp"),
                    default_ecn=step.get("ecn"),
                    default_ttl=step.get("ttl"),
                    default_ipv6_tclass=step.get("ipv6_tclass"),
                    fragsize=step.get("fragsize"),
                    interval_ms=int(step.get("interval_ms", 20)),
                )
                emit(
                    "INFO",
                    f"send_test_packets (UDP:{target_udp_port}) -> rx={test_summary['received_count']}/{test_summary['sent_count']}, avg_rtt={test_summary['rtt_ms_avg']}ms",
                )

            else:
                raise ValueError(f"Unsupported step action: {action!r}")

    except Exception as exc:  # noqa: BLE001
        error_msg = str(exc)
        emit("ERROR", f"[{case_id}] Error: {error_msg}")
    finally:
        ctrl.close()
        if sniffer is not None:
            pcap_file = sniffer.stop()

    diffs = evaluate_expectations(expect, ctrl, test_summary, reconnected_ok=reconnected_ok)
    if error_msg:
        status = "error"
    elif all(d["passed"] for d in diffs):
        status = "passed"
    else:
        status = "failed"

    duration_ms = round((time.monotonic() - t0) * 1000.0, 2)
    emit(
        "INFO" if status == "passed" else "WARN",
        f"[{case_id}] Completed: {status.upper()} ({duration_ms} ms)",
    )

    return {
        "case_id": case_id,
        "suite": case.get("suite", ""),
        "rfc_ref": case.get("rfc_ref", ""),
        "level": case.get("level", ""),
        "protocol": case.get("protocol", ""),
        "ip_version": eff_ip_ver,
        "title": case.get("title", ""),
        "status": status,
        "duration_ms": duration_ms,
        "pcap_file": pcap_file,
        "pcap_note": pcap_note,
        "error": error_msg,
        "last_outcome": ctrl.last_outcome,
        "diffs": diffs,
        "events": events_out,
        "test_summary": test_summary,
    }
