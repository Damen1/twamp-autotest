"""tcpdump subprocess wrapper for per-case PCAP capture."""

from __future__ import annotations

import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Optional


class PacketSniffer:
    """Manages tcpdump subprocess lifecycle for a single test case."""

    def __init__(
        self,
        iface: str,
        target_ip: str,
        output_path: Path,
        tcpdump_bin: str = "tcpdump",
        stop_timeout_sec: float = 2.0,
    ) -> None:
        self.iface = iface
        self.target_ip = target_ip
        self.output_path = Path(output_path)
        self.tcpdump_bin = tcpdump_bin
        self.stop_timeout_sec = stop_timeout_sec
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self.started: bool = False
        self.error: Optional[str] = None

    def start(self) -> bool:
        """Start tcpdump capture. Returns True if running, False if unavailable."""
        bin_path = shutil.which(self.tcpdump_bin)
        if not bin_path:
            self.error = f"{self.tcpdump_bin} not found on PATH"
            return False

        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        cmd = [
            bin_path,
            "-i",
            self.iface,
            "-w",
            str(self.output_path),
            "host",
            self.target_ip,
        ]
        try:
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            # Brief delay to let tcpdump bind and report immediate permission errors
            time.sleep(0.1)
            if self._proc.poll() is not None:
                stderr = self._proc.stderr.read().decode("utf-8", errors="replace").strip() if self._proc.stderr else ""
                self.error = stderr or f"tcpdump exited immediately with code {self._proc.returncode}"
                self._proc = None
                return False
            self.started = True
            return True
        except Exception as exc:  # noqa: BLE001
            self.error = str(exc)
            self._proc = None
            return False

    def stop(self) -> Optional[str]:
        """Send SIGTERM and wait up to stop_timeout_sec for clean PCAP flush."""
        if self._proc is None:
            return str(self.output_path) if self.output_path.exists() else None
        try:
            self._proc.send_signal(signal.SIGTERM)
            try:
                self._proc.wait(timeout=self.stop_timeout_sec)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=1.0)
        finally:
            if self._proc.stderr:
                self._proc.stderr.close()
            self._proc = None
            self.started = False
        return self.output_path.name if self.output_path.exists() else None
