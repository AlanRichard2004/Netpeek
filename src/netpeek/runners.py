from __future__ import annotations

import ipaddress
import os
import pwd
import re
import secrets
import shutil
import stat
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from netpeek.session import SessionManager

IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$")
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
BPF_FORBIDDEN_CHARS = set(";|&`$<>\\\n\r\x00")
BPF_DISPLAY_FILTER_HINTS = ("==", "ip.addr", "ip.src", "ip.dst", "tcp.port", "udp.port", "dns.", "http.")
ALLOWED_TSHARK_FIELDS = frozenset(
    {
        "frame.number",
        "frame.time_relative",
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
        "_ws.col.Protocol",
        "_ws.col.Info",
    }
)
DEFAULT_TSHARK_FIELDS = (
    "frame.number",
    "frame.time_relative",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "_ws.col.Protocol",
    "_ws.col.Info",
)
FORBIDDEN_NCAT_FLAGS = frozenset({"-l", "--listen", "-e", "--exec", "-c", "--sh-exec", "--lua-exec", "--broker", "--chat"})
ALLOWED_EDITORS = frozenset({"nano", "vim", "vi", "less"})
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
MAX_INSPECT_CHARS = 256_000


@dataclass(frozen=True)
class CommandResult:
    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    executed: bool
    artifact_path: Path | None = None


TRUSTED_BIN_DIRS: tuple[str, ...] = (
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/usr/local/bin",
    "/opt/homebrew/bin",
)


def _is_safe_executable(path: Path) -> bool:
    try:
        resolved = path.resolve(strict=True)
        st = resolved.stat()
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or not os.access(resolved, os.X_OK):
        return False
    # Reject world-writable executables or executables inside world-writable directories (CWE-426)
    if st.st_mode & stat.S_IWOTH:
        return False
    try:
        parent_st = resolved.parent.stat()
        if (parent_st.st_mode & stat.S_IWOTH) and not (parent_st.st_mode & stat.S_ISVTX):
            return False
    except OSError:
        return False
    return True


def _resolve_binary(name: str) -> str:
    """Resolves an executable from trusted system paths first, rejecting world-writable paths."""
    if not name or "/" in name or chr(92) in name or name.startswith("."):
        raise ValueError(f"Invalid binary name: {name!r}")
    for directory in TRUSTED_BIN_DIRS:
        candidate = Path(directory) / name
        if _is_safe_executable(candidate):
            return str(candidate)
    found = shutil.which(name)
    if not found:
        raise FileNotFoundError(f"Required tool '{name}' not found on PATH.")
    found_path = Path(found)
    if not found_path.is_absolute() or not _is_safe_executable(found_path):
        raise PermissionError(f"Refusing to execute untrusted or world-writable binary: '{found}'")
    return str(found_path)

def validate_interface(iface: str) -> str:
    cleaned = iface.strip()
    if not IFACE_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid network interface name: {iface!r}")
    return cleaned


def validate_bpf_filter(bpf: str | None) -> str | None:
    if bpf is None:
        return None
    cleaned = bpf.strip()
    if not cleaned:
        return None
    if len(cleaned) > 256:
        raise ValueError("BPF filter exceeds 256-character safety limit.")
    if cleaned.startswith("-"):
        raise ValueError("BPF filter must not start with '-'.")
    if any(ch in BPF_FORBIDDEN_CHARS for ch in cleaned):
        raise ValueError("BPF filter contains forbidden shell or control characters.")
    lowered = cleaned.lower()
    if any(hint in lowered for hint in BPF_DISPLAY_FILTER_HINTS):
        raise ValueError(
            "BPF filter appears to use Wireshark display-filter syntax; use BPF syntax for tcpdump (e.g. 'port 53')."
        )
    return cleaned


def validate_display_filter(expr: str | None) -> str | None:
    if expr is None:
        return None
    cleaned = expr.strip()
    if any(ch in cleaned for ch in (";", "&", "|", "`", "$")):
        raise ValueError("Display filter contains forbidden shell metacharacters; use 'and' / 'or' instead of '&&' / '||'.")
    if not cleaned:
        return None
    if len(cleaned) > 256:
        raise ValueError("Display filter exceeds 256-character safety limit.")
    if any(ch in ("\x00", "\n", "\r") for ch in cleaned):
        raise ValueError("Display filter contains forbidden control characters.")
    if cleaned.startswith("-"):
        raise ValueError("Display filter must not start with '-'.")
    return cleaned


def validate_host(host: str) -> str:
    cleaned = host.strip()
    if not cleaned or cleaned.startswith("-"):
        raise ValueError(f"Invalid host: {host!r}")
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass
    if HOSTNAME_RE.fullmatch(cleaned):
        return cleaned
    raise ValueError(f"Invalid IP address or hostname: {host!r}")


def validate_nmap_target(target: str) -> str:
    cleaned = target.strip()
    if not cleaned or cleaned.startswith("-"):
        raise ValueError(f"Invalid scan target: {target!r}")
    if "/" in cleaned:
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR target: {target!r}") from exc
        if net.version == 4 and net.prefixlen < 24:
            raise ValueError("IPv4 scan scope is restricted to /24 or smaller subnets.")
        if net.version == 6 and net.prefixlen < 120:
            raise ValueError("IPv6 scan scope is restricted to /120 or smaller subnets.")
        return str(net)
    return validate_host(cleaned)


def validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Port must be an integer between 1 and 65535, got: {port!r}")
    return port


def validate_ports_spec(ports: str | None) -> str | None:
    if ports is None:
        return None
    cleaned = ports.strip()
    if not cleaned:
        return None
    normalized: list[str] = []
    for part in cleaned.split(","):
        token = part.strip()
        if "-" in token:
            pieces = token.split("-")
            if len(pieces) != 2 or not all(p.isdigit() for p in pieces):
                raise ValueError(f"Invalid port range: {token!r}")
            start, end = int(pieces[0]), int(pieces[1])
            validate_port(start)
            validate_port(end)
            if start > end:
                raise ValueError(f"Invalid descending port range: {token!r}")
            normalized.append(f"{start}-{end}")
        else:
            if not token.isdigit():
                raise ValueError(f"Invalid port value: {token!r}")
            normalized.append(str(validate_port(int(token))))
    return ",".join(normalized)



def validate_editor(editor: str) -> str:
    cleaned = editor.strip().lower()
    if cleaned not in ALLOWED_EDITORS:
        allowed = ", ".join(sorted(ALLOWED_EDITORS))
        raise ValueError(f"Unsupported editor {editor!r}. Allowed editors: {allowed}.")
    return cleaned


def get_wsl_windows_path(path: Path) -> str | None:
    wslpath_bin = shutil.which("wslpath")
    if not wslpath_bin:
        return None
    res = subprocess.run(
        [wslpath_bin, "-w", str(path.resolve())],
        capture_output=True,
        text=True,
        timeout=5,
        shell=False,
        check=False,
    )
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    return None


class ToolRunners:
    """Safe, boundary-enforced CLI wrappers for tcpdump, tshark, nmap, and ncat."""

    def __init__(self, session: SessionManager) -> None:
        self.session = session
        self._capture_proc: subprocess.Popen | None = None

    def _reap_capture_proc(self, wait_timeout: float = 0.0) -> None:
        proc = self._capture_proc
        if proc is None:
            return
        if proc.poll() is not None:
            self._capture_proc = None
            return
        if wait_timeout > 0 and hasattr(proc, "wait"):
            try:
                proc.wait(timeout=wait_timeout)
                self._capture_proc = None
            except subprocess.TimeoutExpired:
                pass

    # --- 1. tcpdump (Passive Recorder) ---
    def build_tcpdump_cmd(
        self,
        iface: str = "any",
        bpf_filter: str | None = None,
        packet_limit: int = 5000,
        use_sudo: bool = False,
    ) -> list[str]:
        valid_iface = validate_interface(iface)
        valid_bpf = validate_bpf_filter(bpf_filter)
        if isinstance(packet_limit, bool) or not isinstance(packet_limit, int) or not (1 <= packet_limit <= 100000):
            raise ValueError("packet_limit must be between 1 and 100000.")

        tcpdump_bin = _resolve_binary("tcpdump")
        cmd: list[str] = []
        drop_user_args: list[str] = []
        if use_sudo and os.geteuid() != 0:
            cmd.extend([_resolve_binary("sudo"), "-n"])
            invoking_user = pwd.getpwuid(os.getuid()).pw_name
            if USERNAME_RE.fullmatch(invoking_user):
                drop_user_args = ["-Z", invoking_user]
        cmd.extend(
            [
                tcpdump_bin,
                *drop_user_args,
                "-nn",
                "-U",
                "-i",
                valid_iface,
                "-c",
                str(packet_limit),
                "-w",
                str(self.session.pcap_file),
            ]
        )
        if valid_bpf:
            cmd.extend(["--", valid_bpf])
        return cmd

    def start_tcpdump(
        self,
        iface: str = "any",
        bpf_filter: str | None = None,
        packet_limit: int = 5000,
        use_sudo: bool = False,
        dry_run: bool = False,
    ) -> CommandResult:
        self._reap_capture_proc()
        if self.session.is_capture_running():
            raise RuntimeError("A tcpdump capture is already running. Stop it before starting a new one.")

        cmd = self.build_tcpdump_cmd(
            iface=iface,
            bpf_filter=bpf_filter,
            packet_limit=packet_limit,
            use_sudo=use_sudo,
        )
        if dry_run:
            return CommandResult(command=cmd, returncode=0, stdout="", stderr="", executed=False, artifact_path=self.session.pcap_file)

        if use_sudo and os.geteuid() != 0:
            sudo_bin = _resolve_binary("sudo")
            auth = subprocess.run([sudo_bin, "-v"], shell=False, check=False)
            if auth.returncode != 0:
                raise PermissionError("sudo authentication failed; tcpdump was not started.")

        log_path = self.session.capture_log_file
        if log_path.is_symlink():
            raise ValueError(f"Security error: refusing to write symlinked log '{log_path}'.")
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(log_path, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as err_handle:
            os.fchmod(err_handle.fileno(), 0o600)
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=err_handle,
                process_group=0,
                shell=False,
            )

        time.sleep(0.25)
        exit_code = proc.poll()
        if exit_code is not None:
            err_text = log_path.read_text(encoding="utf-8", errors="ignore").strip()
            hint = " Try launching netpeek with --sudo." if "permission" in err_text.lower() else ""
            raise RuntimeError(
                f"tcpdump exited immediately (code {exit_code}): {err_text or 'no stderr output'}.{hint}"
            )

        self._capture_proc = proc
        self.session.register_capture_pid(proc.pid, validate_interface(iface), validate_bpf_filter(bpf_filter))
        return CommandResult(
            command=cmd,
            returncode=0,
            stdout=f"Started tcpdump (PID {proc.pid}) writing to {self.session.pcap_file}",
            stderr="",
            executed=True,
            artifact_path=self.session.pcap_file,
        )

    def stop_tcpdump(self, use_sudo: bool = False) -> bool:
        stopped = self.session.stop_capture(allow_sudo=use_sudo)
        self._reap_capture_proc(wait_timeout=1.5)
        return stopped

    # --- 2. tshark (Read-Only Protocol Dissector & Filter) ---
    def build_tshark_summary_cmd(
        self,
        display_filter: str | None = None,
        fields: tuple[str, ...] = DEFAULT_TSHARK_FIELDS,
        max_packets: int = 200,
        pcap_path: Path | None = None,
    ) -> list[str]:
        target_pcap = pcap_path or self.session.pcap_file
        if target_pcap.is_symlink():
            raise ValueError("Refusing to read symlinked pcap file.")
        valid_filter = validate_display_filter(display_filter)
        if isinstance(max_packets, bool) or not isinstance(max_packets, int) or not (1 <= max_packets <= 5000):
            raise ValueError("max_packets must be between 1 and 5000.")
        for field in fields:
            if field not in ALLOWED_TSHARK_FIELDS:
                raise ValueError(f"Disallowed tshark field: {field!r}")

        cmd = [
            _resolve_binary("tshark"),
            "-n",
            "-r",
            str(target_pcap),
            "-c",
            str(max_packets),
        ]
        if valid_filter:
            cmd.extend(["-Y", valid_filter])
        cmd.extend(["-T", "fields", "-E", "header=y", "-E", "separator=/t"])
        for field in fields:
            cmd.extend(["-e", field])
        return cmd

    def run_tshark_summary(
        self,
        display_filter: str | None = None,
        fields: tuple[str, ...] = DEFAULT_TSHARK_FIELDS,
        max_packets: int = 200,
        pcap_path: Path | None = None,
        dry_run: bool = False,
    ) -> CommandResult:
        target_pcap = pcap_path or self.session.pcap_file
        cmd = self.build_tshark_summary_cmd(
            display_filter=display_filter,
            fields=fields,
            max_packets=max_packets,
            pcap_path=target_pcap,
        )
        if dry_run:
            return CommandResult(command=cmd, returncode=0, stdout="", stderr="", executed=False, artifact_path=target_pcap)
        if not target_pcap.exists():
            raise FileNotFoundError(f"Capture file not found: {target_pcap}")

        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=30, shell=False, check=False)
        return CommandResult(
            command=cmd,
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            executed=True,
            artifact_path=target_pcap,
        )

    def inspect_frame(
        self,
        frame_number: int,
        pcap_path: Path | None = None,
        dry_run: bool = False,
    ) -> CommandResult:
        if isinstance(frame_number, bool) or not isinstance(frame_number, int) or frame_number < 1:
            raise ValueError("frame_number must be a positive integer.")
        target_pcap = pcap_path or self.session.pcap_file
        if target_pcap.is_symlink():
            raise ValueError("Refusing to read symlinked pcap file.")

        cmd = [
            _resolve_binary("tshark"),
            "-n",
            "-r",
            str(target_pcap),
            "-Y",
            f"frame.number == {frame_number}",
            "-V",
        ]
        if dry_run:
            return CommandResult(command=cmd, returncode=0, stdout="", stderr="", executed=False, artifact_path=target_pcap)
        if not target_pcap.exists():
            raise FileNotFoundError(f"Capture file not found: {target_pcap}")

        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=30, shell=False, check=False)
        stdout = completed.stdout
        if len(stdout) > MAX_INSPECT_CHARS:
            stdout = stdout[:MAX_INSPECT_CHARS] + "\n... [output truncated at 256 KB safety limit]\n"
        return CommandResult(
            command=cmd,
            returncode=completed.returncode,
            stdout=stdout,
            stderr=completed.stderr,
            executed=True,
            artifact_path=target_pcap,
        )

    # --- 3. nmap (Bounded Active Host & Service Discovery) ---
    def build_nmap_cmd(
        self,
        target: str,
        mode: str = "service",
        ports: str | None = None,
        xml_path: Path | None = None,
    ) -> tuple[list[str], Path]:
        valid_target = validate_nmap_target(target)
        valid_ports = validate_ports_spec(ports)
        if mode not in ("discover", "service"):
            raise ValueError("nmap mode must be 'discover' or 'service'.")

        if xml_path is None:
            resolved_xml = self.session.next_scan_xml_path(valid_target)
        else:
            if xml_path.is_symlink():
                raise ValueError("Security error: refusing symlinked nmap XML path.")
            if not xml_path.resolve().is_relative_to(self.session.scans_dir.resolve()):
                raise ValueError("Security error: nmap XML path must stay inside session scans directory.")
            resolved_xml = xml_path

        cmd = [_resolve_binary("nmap"), "-n", "-T3"]
        if mode == "discover":
            cmd.append("-sn")
        else:
            cmd.append("-sV")
            if valid_ports:
                cmd.extend(["-p", valid_ports])
            else:
                cmd.extend(["--top-ports", "100"])
        cmd.extend(["-oX", str(resolved_xml), "--", valid_target])
        return cmd, resolved_xml

    def run_nmap(
        self,
        target: str,
        mode: str = "service",
        ports: str | None = None,
        dry_run: bool = False,
        timeout_sec: int = 120,
        xml_path: Path | None = None,
    ) -> CommandResult:
        cmd, xml_path = self.build_nmap_cmd(target=target, mode=mode, ports=ports, xml_path=xml_path)
        if dry_run:
            return CommandResult(command=cmd, returncode=0, stdout="", stderr="", executed=False, artifact_path=xml_path)

        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec, shell=False, check=False)
        if completed.returncode == 0 and xml_path.exists():
            self.session.record_scan(validate_nmap_target(target), xml_path, mode)
        return CommandResult(
            command=cmd,
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            executed=True,
            artifact_path=xml_path,
        )

    # --- 4. ncat (Timeout-Bounded Socket Check) ---
    def build_ncat_check_cmd(
        self,
        host: str,
        port: int,
        timeout_sec: int = 3,
    ) -> list[str]:
        valid_host = validate_host(host)
        valid_port = validate_port(port)
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, int) or not (1 <= timeout_sec <= 10):
            raise ValueError("ncat timeout_sec must be between 1 and 10 seconds.")

        is_ip = True
        try:
            ipaddress.ip_address(valid_host)
        except ValueError:
            is_ip = False
        cmd = [_resolve_binary("ncat")]
        if is_ip:
            cmd.append("-n")
        cmd.extend(["-z", "-v", "-w", str(timeout_sec), valid_host, str(valid_port)])
        if any(flag in FORBIDDEN_NCAT_FLAGS for flag in cmd):
            raise ValueError("Security error: forbidden ncat flag detected.")
        return cmd

    def run_ncat_check(
        self,
        host: str,
        port: int,
        timeout_sec: int = 3,
        dry_run: bool = False,
    ) -> CommandResult:
        cmd = self.build_ncat_check_cmd(host=host, port=port, timeout_sec=timeout_sec)
        if dry_run:
            return CommandResult(command=cmd, returncode=0, stdout="", stderr="", executed=False)

        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec + 2,
            shell=False,
            check=False,
        )
        return CommandResult(
            command=cmd,
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            executed=True,
        )

    # --- 5. Read-Only Export & Editor Handoff ---
    def build_tshark_export_pcap_cmd(
        self,
        display_filter: str | None = None,
        max_packets: int = 5000,
        pcap_path: Path | None = None,
        output_path: Path | None = None,
    ) -> tuple[list[str], Path]:
        target_pcap = pcap_path or self.session.pcap_file
        if target_pcap.is_symlink():
            raise ValueError("Refusing to read symlinked pcap file.")
        valid_filter = validate_display_filter(display_filter)
        if isinstance(max_packets, bool) or not isinstance(max_packets, int) or not (1 <= max_packets <= 100000):
            raise ValueError("max_packets must be between 1 and 100000.")

        if output_path is None:
            resolved_out = self.session.next_export_path(label="slice", ext="pcap")
        else:
            if output_path.is_symlink():
                raise ValueError("Security error: refusing symlinked export pcap path.")
            if not output_path.resolve().is_relative_to(self.session.exports_dir.resolve()):
                raise ValueError("Security error: export pcap path must stay inside session exports directory.")
            if output_path.suffix.lower() != ".pcap":
                raise ValueError("Export slice path must end with '.pcap'.")
            resolved_out = output_path

        if resolved_out.resolve() == target_pcap.resolve():
            raise ValueError("Security error: cannot overwrite source capture.pcap.")

        cmd = [
            _resolve_binary("tshark"),
            "-n",
            "-r",
            str(target_pcap),
            "-c",
            str(max_packets),
        ]
        if valid_filter:
            cmd.extend(["-Y", valid_filter])
        cmd.extend(["-w", str(resolved_out)])
        return cmd, resolved_out

    def export_pcap_slice(
        self,
        display_filter: str | None = None,
        max_packets: int = 5000,
        pcap_path: Path | None = None,
        output_path: Path | None = None,
        dry_run: bool = False,
    ) -> CommandResult:
        target_pcap = pcap_path or self.session.pcap_file
        cmd, resolved_out = self.build_tshark_export_pcap_cmd(
            display_filter=display_filter,
            max_packets=max_packets,
            pcap_path=target_pcap,
            output_path=output_path,
        )
        if dry_run:
            return CommandResult(command=cmd, returncode=0, stdout="", stderr="", executed=False, artifact_path=resolved_out)
        if not target_pcap.exists():
            raise FileNotFoundError(f"Capture file not found: {target_pcap}")

        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=60, shell=False, check=False)
        if completed.returncode == 0 and resolved_out.exists():
            os.chmod(resolved_out, 0o600)
            self.session.record_export(resolved_out, kind="pcap", display_filter=validate_display_filter(display_filter))
        return CommandResult(
            command=cmd,
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            executed=True,
            artifact_path=resolved_out,
        )

    def open_in_editor(
        self,
        file_path: Path,
        editor: str = "nano",
        dry_run: bool = False,
    ) -> CommandResult:
        valid_editor = validate_editor(editor)
        if file_path.is_symlink():
            raise ValueError("Security error: refusing to open symlinked file in editor.")
        resolved = file_path.resolve()
        if not resolved.is_relative_to(self.session.exports_dir.resolve()):
            raise ValueError("Security error: editor handoff is restricted to files inside session exports directory.")
        if not dry_run and not resolved.exists():
            raise FileNotFoundError(f"Export file not found: {resolved}")

        binary = _resolve_binary(valid_editor)
        env = None
        if valid_editor == "nano":
            cmd = [binary, "-v", "--", str(resolved)]
        elif valid_editor == "vim":
            cmd = [binary, "-R", "-n", "--cmd", "set nomodeline modelines=0", "--", str(resolved)]
        elif valid_editor == "vi":
            cmd = [binary, "-R", "--", str(resolved)]
        else:
            cmd = [binary, "--", str(resolved)]
            env = {**os.environ, "LESSSECURE": "1"}
        if dry_run:
            return CommandResult(command=cmd, returncode=0, stdout="", stderr="", executed=False, artifact_path=resolved)

        completed = subprocess.run(cmd, env=env, shell=False, check=False)
        return CommandResult(
            command=cmd,
            returncode=completed.returncode,
            stdout="",
            stderr="",
            executed=True,
            artifact_path=resolved,
        )

    LIVE_WIRESHARK_FIELDS = (
        "frame.number",
        "frame.time_relative",
        "ip.src",
        "ipv6.src",
        "ip.dst",
        "ipv6.dst",
        "_ws.col.Protocol",
        "frame.len",
        "_ws.col.Info",
    )

    @staticmethod
    def _signal_process_group(pid: int, sig: int, allow_sudo: bool) -> None:
        try:
            pgid = os.getpgid(pid)
        except ProcessLookupError:
            return
        try:
            os.killpg(pgid, sig)
            return
        except ProcessLookupError:
            return
        except PermissionError:
            if not allow_sudo:
                return
        try:
            sudo_bin = _resolve_binary("sudo")
            kill_bin = _resolve_binary("kill")
        except (FileNotFoundError, PermissionError):
            return
        if not sudo_bin:
            return
        sig_flag = "-INT" if sig == signal.SIGINT else "-TERM"
        subprocess.run(
            [sudo_bin, "-n", kill_bin, sig_flag, "--", f"-{pgid}"],
            capture_output=True,
            text=True,
            timeout=3,
            shell=False,
            check=False,
        )

    def build_live_wireshark_cmds(
        self,
        iface: str = "any",
        bpf_filter: str | None = None,
        packet_limit: int = 50,
        use_sudo: bool = False,
    ) -> tuple[list[str], list[str]]:
        valid_iface = validate_interface(iface)
        valid_bpf = validate_bpf_filter(bpf_filter)
        if isinstance(packet_limit, bool) or not isinstance(packet_limit, int) or not (1 <= packet_limit <= 100000):
            raise ValueError("packet_limit must be an integer between 1 and 100000.")

        tcpdump_bin = _resolve_binary("tcpdump")
        tshark_bin = _resolve_binary("tshark")

        tcp_cmd: list[str] = []
        drop_user_args: list[str] = []
        if use_sudo and os.geteuid() != 0:
            tcp_cmd.extend([_resolve_binary("sudo"), "-n"])
            invoking_user = pwd.getpwuid(os.getuid()).pw_name
            if USERNAME_RE.fullmatch(invoking_user):
                drop_user_args = ["-Z", invoking_user]
        tcp_cmd.extend([tcpdump_bin, *drop_user_args, "-nn", "-U", "-i", valid_iface, "-c", str(packet_limit), "-w", "-"])
        if valid_bpf:
            tcp_cmd.extend(["--", valid_bpf])

        tshark_cmd = [
            tshark_bin,
            "-l",
            "-n",
            "-r",
            "-",
            "-T",
            "fields",
            "-E",
            "separator=/t",
        ]
        for field in self.LIVE_WIRESHARK_FIELDS:
            tshark_cmd.extend(["-e", field])
        return tcp_cmd, tshark_cmd

    def stream_live_wireshark(
        self,
        iface: str = "any",
        bpf_filter: str | None = None,
        packet_limit: int = 50,
        use_sudo: bool = False,
        on_ready: Callable[[], None] | None = None,
        on_packet: Callable[[dict[str, str]], None] | None = None,
        dry_run: bool = False,
    ) -> CommandResult:
        self._reap_capture_proc()
        if self.session.is_capture_running():
            raise RuntimeError("A background tcpdump capture is already active. Run 'stop tcpdump' first.")

        tcp_cmd, tshark_cmd = self.build_live_wireshark_cmds(
            iface=iface,
            bpf_filter=bpf_filter,
            packet_limit=packet_limit,
            use_sudo=use_sudo,
        )
        if dry_run:
            return CommandResult(
                command=tcp_cmd,
                returncode=0,
                stdout="",
                stderr="",
                executed=False,
                artifact_path=self.session.pcap_file,
            )

        if use_sudo and os.geteuid() != 0:
            sudo_bin = _resolve_binary("sudo")
            auth = subprocess.run([sudo_bin, "-v"], shell=False, check=False)
            if auth.returncode != 0:
                raise PermissionError("sudo authentication failed; live capture was not started.")

        log_path = self.session.capture_log_file
        pcap_path = self.session.pcap_file
        tmp_pcap = pcap_path.with_name(f".capture.{secrets.token_hex(4)}.tmp")
        for target in (log_path, pcap_path, tmp_pcap):
            if target.is_symlink():
                raise ValueError(f"Security error: refusing to write symlink '{target}'.")

        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        err_fd: int | None = None
        pcap_fd: int | None = None
        tcp_proc: subprocess.Popen | None = None
        tshark_proc: subprocess.Popen | None = None

        try:
            err_fd = os.open(log_path, flags, 0o600)
            with os.fdopen(err_fd, "w", encoding="utf-8") as err_handle:
                err_fd = None
                os.fchmod(err_handle.fileno(), 0o600)
                tcp_proc = subprocess.Popen(
                    tcp_cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=err_handle,
                    process_group=0,
                    shell=False,
                )

            tshark_proc = subprocess.Popen(
                tshark_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                shell=False,
            )
            tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            pcap_fd = os.open(tmp_pcap, tmp_flags, 0o600)
        except Exception:
            if err_fd is not None:
                os.close(err_fd)
            if pcap_fd is not None:
                os.close(pcap_fd)
            if tcp_proc is not None and tcp_proc.poll() is None:
                self._signal_process_group(tcp_proc.pid, signal.SIGTERM, allow_sudo=use_sudo)
            if tshark_proc is not None and tshark_proc.poll() is None:
                try:
                    tshark_proc.terminate()
                except OSError:
                    pass
            tmp_pcap.unlink(missing_ok=True)
            raise

        if on_ready is not None:
            on_ready()

        bytes_written = 0

        def _pump() -> None:
            nonlocal bytes_written
            assert tcp_proc is not None and tcp_proc.stdout is not None
            assert tshark_proc is not None and tshark_proc.stdin is not None
            assert pcap_fd is not None
            tcp_fd = tcp_proc.stdout.fileno()
            ts_in_fd = tshark_proc.stdin.fileno()
            tshark_open = True
            with os.fdopen(pcap_fd, "wb") as pcap_handle:
                os.fchmod(pcap_handle.fileno(), 0o600)
                while True:
                    try:
                        chunk = os.read(tcp_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    pcap_handle.write(chunk)
                    pcap_handle.flush()
                    bytes_written += len(chunk)
                    if tshark_open:
                        try:
                            os.write(ts_in_fd, chunk)
                        except OSError:
                            tshark_open = False
            try:
                tshark_proc.stdin.close()
            except OSError:
                pass
            try:
                tcp_proc.stdout.close()
            except OSError:
                pass

        pump_thread = threading.Thread(target=_pump, daemon=True)
        pump_thread.start()

        lower_fields = [f.lower() for f in self.LIVE_WIRESHARK_FIELDS]
        packet_count = 0
        interrupted = False

        try:
            assert tshark_proc.stdout is not None
            for raw_line in tshark_proc.stdout:
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line:
                    continue
                values = line.split("\t", len(lower_fields) - 1)
                row = {
                    col: (values[i] if i < len(values) else "")
                    for i, col in enumerate(lower_fields)
                }
                packet_count += 1
                if on_packet is not None:
                    on_packet(row)
        except KeyboardInterrupt:
            interrupted = True
            if tcp_proc.poll() is None:
                self._signal_process_group(tcp_proc.pid, signal.SIGINT, allow_sudo=use_sudo)
        finally:
            if tcp_proc.poll() is None:
                self._signal_process_group(tcp_proc.pid, signal.SIGINT, allow_sudo=use_sudo)
            pump_thread.join(timeout=2.0)
            try:
                tshark_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                try:
                    tshark_proc.terminate()
                except OSError:
                    pass
            try:
                tcp_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                if tcp_proc.poll() is None:
                    self._signal_process_group(tcp_proc.pid, signal.SIGTERM, allow_sudo=use_sudo)

            if bytes_written > 0 and tmp_pcap.exists():
                os.replace(tmp_pcap, pcap_path)
            else:
                tmp_pcap.unlink(missing_ok=True)

            state = self.session.read_state()
            state["capture_running"] = False
            state["capture_iface"] = validate_interface(iface)
            state["capture_filter"] = validate_bpf_filter(bpf_filter)
            self.session.write_state(state)

        tcp_rc = tcp_proc.returncode if tcp_proc.returncode is not None else 0
        if tcp_rc != 0 and packet_count == 0 and not interrupted:
            err_text = log_path.read_text(encoding="utf-8", errors="ignore").strip()
            hint = " Run 'sudo on' or prefix with 'sudo ' to capture live packets." if "permission" in err_text.lower() else ""
            raise RuntimeError(
                f"Live capture failed (tcpdump exit {tcp_rc}): {err_text or 'no stderr output'}.{hint}"
            )

        msg = (
            f"Live capture stopped ({packet_count} packet(s)). Saved to {pcap_path}"
            if interrupted
            else f"Live capture complete ({packet_count} packet(s)). Saved to {pcap_path}"
        )
        return CommandResult(
            command=tcp_cmd,
            returncode=0,
            stdout=msg,
            stderr="",
            executed=True,
            artifact_path=pcap_path,
        )

    LOCAL_NETINFO_SPECS: dict[str, tuple[tuple[str, ...], ...]] = {
        "interfaces": (("ip", "-brief", "addr"), ("ifconfig",)),
        "routes": (("ip", "route"), ("netstat", "-rn")),
        "sockets": (("ss", "-tuln"), ("netstat", "-tuln")),
        "neighbors": (("ip", "neigh"), ("arp", "-an")),
    }

    def run_local_netinfo(self, kind: str, dry_run: bool = False) -> CommandResult:
        if kind not in self.LOCAL_NETINFO_SPECS:
            raise ValueError(f"Unsupported local diagnostic: {kind!r}")
        cmd: list[str] | None = None
        for spec in self.LOCAL_NETINFO_SPECS[kind]:
            try:
                found = _resolve_binary(spec[0])
                cmd = [found, *spec[1:]]
                break
            except FileNotFoundError:
                continue
        if cmd is None:
            needed = " or ".join(s[0] for s in self.LOCAL_NETINFO_SPECS[kind])
            raise FileNotFoundError(f"Required local diagnostic tool not found ({needed}).")
        if dry_run:
            return CommandResult(command=cmd, returncode=0, stdout="", stderr="", executed=False)

        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=5, shell=False, check=False)
        stdout = completed.stdout
        if len(stdout) > 65_536:
            stdout = stdout[:65_536] + "\n... [output truncated at 64 KB safety limit]\n"
        return CommandResult(
            command=cmd,
            returncode=completed.returncode,
            stdout=stdout,
            stderr=completed.stderr,
            executed=True,
        )
