from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


class SessionManager:
    """Manages an isolated local session directory, atomic state file, and verified tcpdump PID."""

    MAX_LABEL_LEN = 48

    def __init__(self, base_dir: Path | None = None) -> None:
        self.base_dir = (base_dir or (Path.home() / ".netpeek_session")).expanduser()
        self._assert_not_symlink(self.base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.base_dir, 0o700)

        self.state_file = self.base_dir / "session_state.json"
        self.pid_file = self.base_dir / "tcpdump.pid"
        self.pcap_file = self.base_dir / "capture.pcap"
        self.capture_log_file = self.base_dir / "tcpdump.stderr.log"
        self.scans_dir = self.base_dir / "scans"
        self.exports_dir = self.base_dir / "exports"

        for folder in (self.scans_dir, self.exports_dir):
            self._assert_not_symlink(folder)
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(folder, 0o700)

        for path in (self.state_file, self.pid_file, self.pcap_file, self.capture_log_file):
            self._assert_not_symlink(path)

        self._ensure_state()

    @staticmethod
    def _assert_not_symlink(path: Path) -> None:
        if path.is_symlink():
            raise ValueError(f"Security error: refusing to operate on symlink '{path}'.")

    @staticmethod
    def _default_state() -> dict:
        now = datetime.now(timezone.utc).isoformat()
        return {
            "created_at": now,
            "updated_at": now,
            "active_interface": None,
            "active_filter": None,
            "capture_running": False,
            "scans": [],
            "exports": [],
        }

    def _atomic_write_text(self, target: Path, content: str) -> None:
        self._assert_not_symlink(target)
        fd, tmp_name = tempfile.mkstemp(
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                os.fchmod(handle.fileno(), 0o600)
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    def _ensure_state(self) -> None:
        if not self.state_file.exists():
            self.write_state(self._default_state())
        else:
            os.chmod(self.state_file, 0o600)

    def read_state(self) -> dict:
        self._assert_not_symlink(self.state_file)
        try:
            raw = self.state_file.read_text(encoding="utf-8")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("Session state root must be a JSON object.")
        except (json.JSONDecodeError, ValueError, OSError):
            backup = self.base_dir / "session_state.json.corrupt"
            if self.state_file.exists() and not self.state_file.is_symlink():
                os.replace(self.state_file, backup)
            data = self._default_state()
            self.write_state(data)
            return data

        defaults = self._default_state()
        for key, value in defaults.items():
            data.setdefault(key, value)
        return data

    def write_state(self, data: dict) -> None:
        data["updated_at"] = datetime.now(timezone.utc).isoformat()
        self._atomic_write_text(self.state_file, json.dumps(data, indent=2) + "\n")

    @staticmethod
    def _is_tcpdump_process(pid: int) -> bool:
        """Verifies via /proc (Linux/WSL) or ps (macOS/BSD) that a PID belongs to tcpdump."""
        if pid <= 1 or pid == os.getpid():
            return False
        cmdline_path = Path(f"/proc/{pid}/cmdline")
        parts: list[str] = []
        if cmdline_path.exists():
            try:
                raw = cmdline_path.read_bytes()
            except OSError:
                return False
            parts = [chunk.decode("utf-8", errors="ignore") for chunk in raw.split(b"\x00") if chunk]
        else:
            ps_bin = shutil.which("ps")
            if not ps_bin:
                return False
            res = subprocess.run(
                [ps_bin, "-p", str(pid), "-o", "command="],
                capture_output=True,
                text=True,
                timeout=2,
                shell=False,
                check=False,
            )
            if res.returncode != 0 or not res.stdout.strip():
                return False
            try:
                parts = shlex.split(res.stdout.strip())
            except ValueError:
                parts = res.stdout.strip().split()
        if not parts:
            return False
        first = Path(parts[0]).name
        if first == "tcpdump":
            return True
        if first == "sudo":
            for arg in parts[1:]:
                if arg.startswith("-"):
                    continue
                return Path(arg).name == "tcpdump"
        return False

    def register_capture_pid(self, pid: int, iface: str, bpf_filter: str | None = None) -> None:
        if pid <= 1 or pid == os.getpid():
            raise ValueError(f"Refusing to register invalid capture PID: {pid}")
        self._atomic_write_text(self.pid_file, f"{pid}\n")
        state = self.read_state()
        state["capture_running"] = True
        state["active_interface"] = iface
        state["active_filter"] = bpf_filter
        self.write_state(state)

    @staticmethod
    def _wait_for_exit(pid: int, timeout: float = 1.5) -> None:
        deadline = time.monotonic() + timeout
        stat_path = Path(f"/proc/{pid}/stat")
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            except PermissionError:
                pass
            if stat_path.exists():
                try:
                    stat_text = stat_path.read_text(encoding="utf-8", errors="ignore")
                    rparen = stat_text.rfind(")")
                    if rparen != -1 and len(stat_text) > rparen + 2 and stat_text[rparen + 2] == "Z":
                        return
                except OSError:
                    return
            time.sleep(0.05)

    def stop_capture(self, allow_sudo: bool = False) -> bool:
        """Stops a verified tcpdump process cleanly with SIGINT so pcap buffers flush."""
        self._assert_not_symlink(self.pid_file)
        stopped = False

        if self.pid_file.exists():
            raw_pid = self.pid_file.read_text(encoding="utf-8").strip()
            if raw_pid.isdigit():
                pid = int(raw_pid)
                if self._is_tcpdump_process(pid):
                    try:
                        pgid = os.getpgid(pid)
                        if pgid != os.getpgrp():
                            os.killpg(pgid, signal.SIGINT)
                        else:
                            os.kill(pid, signal.SIGINT)
                        stopped = True
                    except ProcessLookupError:
                        stopped = False
                    except PermissionError as exc:
                        if not allow_sudo:
                            raise PermissionError(
                                f"Cannot stop root-owned tcpdump (PID {pid}) without --sudo."
                            ) from exc
                        sudo_bin = shutil.which("sudo")
                        kill_bin = shutil.which("kill") or "/bin/kill"
                        if not sudo_bin:
                            raise PermissionError("sudo is not available to stop root-owned tcpdump.") from exc
                        target = f"-{pgid}" if pgid != os.getpgrp() else str(pid)
                        res = subprocess.run(
                            [sudo_bin, kill_bin, "-INT", "--", target],
                            capture_output=True,
                            text=True,
                            shell=False,
                            check=False,
                        )
                        if res.returncode != 0:
                            err_msg = res.stderr.strip()
                            if "no such process" not in err_msg.lower():
                                raise PermissionError(
                                    f"Failed to stop root-owned tcpdump (PID {pid}): {err_msg}"
                                ) from exc
                        else:
                            stopped = True
                    if stopped:
                        self._wait_for_exit(pid, timeout=1.5)
            self.pid_file.unlink(missing_ok=True)

        self._set_capture_stopped()
        return stopped

    def is_capture_running(self) -> bool:
        self._assert_not_symlink(self.pid_file)
        if not self.pid_file.exists():
            self._set_capture_stopped()
            return False

        raw_pid = self.pid_file.read_text(encoding="utf-8").strip()
        if not raw_pid.isdigit():
            self.pid_file.unlink(missing_ok=True)
            self._set_capture_stopped()
            return False

        pid = int(raw_pid)
        try:
            os.kill(pid, 0)
            alive = True
        except ProcessLookupError:
            alive = False
        except PermissionError:
            alive = True

        if alive and self._is_tcpdump_process(pid):
            return True

        self.pid_file.unlink(missing_ok=True)
        self._set_capture_stopped()
        return False

    def _set_capture_stopped(self) -> None:
        state = self.read_state()
        if state.get("capture_running"):
            state["capture_running"] = False
            self.write_state(state)

    @classmethod
    def _clean_label(cls, raw: str, fallback: str) -> str:
        collapsed = re.sub(r"[^A-Za-z0-9_-]+", "_", raw)
        collapsed = re.sub(r"_+", "_", collapsed).strip("_")[: cls.MAX_LABEL_LEN]
        return collapsed or fallback

    def next_scan_xml_path(self, target_label: str) -> Path:
        safe_label = self._clean_label(target_label, "target")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        candidate = self.scans_dir / f"scan_{safe_label}_{stamp}_{secrets.token_hex(3)}.xml"

        if not candidate.resolve().is_relative_to(self.scans_dir.resolve()):
            raise ValueError("Security error: scan XML path escaped session scans directory.")
        return candidate

    def record_scan(self, target: str, xml_path: Path, scan_type: str) -> None:
        self._assert_not_symlink(xml_path)
        resolved_xml = xml_path.resolve()
        if not resolved_xml.is_relative_to(self.scans_dir.resolve()):
            raise ValueError("Security error: scan XML path must stay inside session scans directory.")
        state = self.read_state()
        state["scans"].append(
            {
                "target": target,
                "scan_type": scan_type,
                "xml_path": str(resolved_xml),
                "recorded_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        self.write_state(state)

    def next_export_path(self, label: str = "packets", ext: str = "txt") -> Path:
        if ext not in ("txt", "pcap"):
            raise ValueError(f"Unsupported export extension: {ext!r}")
        safe_label = self._clean_label(label, "packets")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        candidate = self.exports_dir / f"export_{safe_label}_{stamp}_{secrets.token_hex(3)}.{ext}"
        if not candidate.resolve().is_relative_to(self.exports_dir.resolve()):
            raise ValueError("Security error: export path escaped session exports directory.")
        return candidate

    def write_export_text(
        self,
        content: str,
        label: str = "packets",
        display_filter: str | None = None,
    ) -> Path:
        target = self.next_export_path(label=label, ext="txt")
        self._atomic_write_text(target, content)
        self.record_export(target, kind="text", display_filter=display_filter)
        return target

    def record_export(
        self,
        export_path: Path,
        kind: str,
        display_filter: str | None = None,
    ) -> None:
        self._assert_not_symlink(export_path)
        resolved = export_path.resolve()
        if not resolved.is_relative_to(self.exports_dir.resolve()):
            raise ValueError("Security error: export path must stay inside session exports directory.")
        state = self.read_state()
        state["exports"].append(
            {
                "kind": kind,
                "display_filter": display_filter,
                "path": str(resolved),
                "recorded_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        self.write_state(state)

    def clear_session(self) -> int:
        """Removes capture, scan XML, and export artifacts and resets session_state.json."""
        if self.is_capture_running():
            raise RuntimeError("Stop the active tcpdump capture before clearing the session.")

        removed = 0
        for folder in (self.scans_dir, self.exports_dir):
            self._assert_not_symlink(folder)
            for item in folder.iterdir():
                if item.is_symlink():
                    raise ValueError(f"Security error: refusing to delete symlink '{item}'.")
                if item.is_file():
                    item.unlink()
                    removed += 1

        for path in (self.pcap_file, self.capture_log_file, self.pid_file):
            self._assert_not_symlink(path)
            if path.exists() and path.is_file():
                path.unlink()
                removed += 1

        self.write_state(self._default_state())
        return removed
