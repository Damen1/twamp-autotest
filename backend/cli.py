#!/usr/bin/env python3
"""CLI entry point for TWAMP / TWAMP Light conformance test runner."""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import yaml

# Allow running directly as `python3 backend/cli.py`
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.core.runner import execute_case, load_cases, resolve_ip_version
from backend.db import ResultDB


def load_config(config_path: Path) -> Dict[str, Any]:
    if not config_path.exists():
        return {}
    with config_path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def build_summary(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_level: Dict[str, Dict[str, int]] = {}
    by_suite: Dict[str, Dict[str, int]] = {}
    for r in results:
        lv = r.get("level") or "UNKNOWN"
        su = r.get("suite") or "UNKNOWN"
        st = r.get("status", "error")
        by_level.setdefault(lv, {"total": 0, "passed": 0, "failed": 0, "error": 0})
        by_level[lv]["total"] += 1
        by_level[lv][st] = by_level[lv].get(st, 0) + 1
        by_suite.setdefault(su, {"total": 0, "passed": 0, "failed": 0, "error": 0})
        by_suite[su]["total"] += 1
        by_suite[su][st] = by_suite[su].get(st, 0) + 1
    return {"by_level": by_level, "by_suite": by_suite}


def main() -> int:
    parser = argparse.ArgumentParser(description="TWAMP / TWAMP Light Automated Conformance Test CLI")
    parser.add_argument("--config", default=str(ROOT_DIR / "config.yaml"), help="Path to config.yaml")
    parser.add_argument("--target", required=True, help="Target responder IPv4 or IPv6 address")
    parser.add_argument("--ipv6", action="store_true", help="Force IPv6 mode")
    parser.add_argument("--ipv4", action="store_true", help="Force IPv4 mode")
    parser.add_argument("--control-port", type=int, default=None, help="TWAMP-Control TCP port (default 862)")
    parser.add_argument("--light-port", type=int, default=None, help="TWAMP Light UDP port (default 862)")
    parser.add_argument("--iface", default=None, help="Network interface for tcpdump capture")
    parser.add_argument("--timeout", type=int, default=None, help="Timeout per step in ms")
    parser.add_argument("--suite", default=None, help="Filter by suite name")
    parser.add_argument("--level", default=None, help="Filter by RFC level (MUST/SHOULD)")
    parser.add_argument("--case", action="append", dest="cases", default=None, help="Run specific case_id (repeatable)")
    parser.add_argument("--no-pcap", action="store_true", help="Disable tcpdump capture")
    parser.add_argument("--no-scapy", action="store_true", help="Disable Scapy raw socket sending")
    parser.add_argument("--out", default=None, help="Output JSON report path")
    args = parser.parse_args()

    cfg = load_config(Path(args.config))
    target_cfg = cfg.get("target", {})
    net_cfg = cfg.get("network", {})
    paths_cfg = cfg.get("paths", {})

    ip_ver_req = "ipv6" if args.ipv6 else ("ipv4" if args.ipv4 else target_cfg.get("ip_version", "auto"))
    eff_ip_ver = resolve_ip_version(args.target, ip_ver_req)
    control_port = args.control_port if args.control_port is not None else int(target_cfg.get("control_port", 862))
    light_port = args.light_port if args.light_port is not None else int(target_cfg.get("light_port", 862))
    iface = args.iface if args.iface is not None else str(net_cfg.get("iface", "eth0"))
    timeout_ms = args.timeout if args.timeout is not None else int(net_cfg.get("timeout_ms", 3000))
    enable_scapy = (not args.no_scapy) and bool(net_cfg.get("enable_scapy", True))
    capture_enabled = (not args.no_pcap) and bool(cfg.get("capture", {}).get("enabled", True))

    cases_dir = ROOT_DIR / paths_cfg.get("cases_dir", "backend/cases")
    reports_dir = ROOT_DIR / paths_cfg.get("reports_dir", "backend/reports")
    db_path = ROOT_DIR / paths_cfg.get("db_path", "backend/reports/twamp_autotest.db")
    reports_dir.mkdir(parents=True, exist_ok=True)

    selected = load_cases(cases_dir, suite=args.suite, level=args.level, case_ids=args.cases)
    if not selected:
        print("ERROR: No matching test cases found.", file=sys.stderr)
        return 2

    run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db = ResultDB(db_path)
    run_cfg = {
        "target_ip": args.target,
        "ip_version": eff_ip_ver,
        "control_port": control_port,
        "light_port": light_port,
        "iface": iface,
        "timeout_ms": timeout_ms,
        "enable_scapy": enable_scapy,
        "capture_enabled": capture_enabled,
    }
    db.create_run(run_id, args.target, eff_ip_ver, control_port, light_port, iface, started_at, len(selected), run_cfg)

    def log_cb(msg: Dict[str, Any]) -> None:
        print(f"[{msg['level']}] {msg['message']}")

    results: List[Dict[str, Any]] = []
    for case in selected:
        res = execute_case(
            case=case,
            run_id=run_id,
            target_ip=args.target,
            control_port=control_port,
            light_port=light_port,
            iface=iface,
            ip_version=eff_ip_ver,
            timeout_ms=timeout_ms,
            enable_scapy=enable_scapy,
            capture_enabled=capture_enabled,
            reports_dir=reports_dir,
            log_cb=log_cb,
        )
        results.append(res)
        db.save_case_result(run_id, res)

    passed = sum(1 for r in results if r["status"] == "passed")
    failed = sum(1 for r in results if r["status"] == "failed")
    errors = sum(1 for r in results if r["status"] == "error")
    summary = build_summary(results)
    finished_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.finalize_run(run_id, "completed", finished_at, len(results), passed, failed, errors, summary)

    report = {
        "run_id": run_id,
        "status": "completed",
        "target_ip": args.target,
        "ip_version": eff_ip_ver,
        "control_port": control_port,
        "light_port": light_port,
        "iface": iface,
        "started_at": started_at,
        "finished_at": finished_at,
        "total_cases": len(results),
        "passed_cases": passed,
        "failed_cases": failed,
        "error_cases": errors,
        "pass_rate": round((passed / len(results) * 100.0), 2) if results else 0.0,
        "summary": summary,
        "cases": results,
    }

    out_path = Path(args.out) if args.out else (reports_dir / f"{run_id}.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)

    print(f"\nRun {run_id}: {passed}/{len(results)} passed ({failed} failed, {errors} error)")
    print(f"JSON report saved to: {out_path}")
    return 0 if (failed == 0 and errors == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
