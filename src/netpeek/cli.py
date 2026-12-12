from __future__ import annotations

import argparse
import shlex
import subprocess
import sys

try:
    import readline
except ImportError:
    readline = None
from typing import Callable

from netpeek.agent import PROTOCOL_DICTIONARY, ParsedAction, parse_command
from netpeek.correlator import (
    correlate_packets,
    load_session_hosts,
    parse_nmap_xml,
    parse_tshark_tsv,
)
from netpeek.runners import ToolRunners, get_wsl_windows_path
from netpeek.session import SessionManager
from netpeek.ui import (
    HELP_TEXT,
    format_banner,
    format_hosts_summary,
    format_packet_table,
    format_table,
    format_prompt,
    format_wireshark_header,
    format_wireshark_row,
    sanitize_terminal_text,
    style_text,
    supports_color,
)

ConfirmFn = Callable[[str], bool]
OutputFn = Callable[[str], None]


def _default_confirm(prompt: str) -> bool:
    try:
        answer = input(f"{prompt} [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("y", "yes")


class NetPeekCLI:
    """Interactive terminal orchestrator for tcpdump, tshark, nmap, and ncat."""

    def __init__(
        self,
        session: SessionManager | None = None,
        runners: ToolRunners | None = None,
        use_sudo: bool = False,
        confirm_fn: ConfirmFn = _default_confirm,
        output_fn: OutputFn = print,
    ) -> None:
        self.session = session or SessionManager()
        self.runners = runners or ToolRunners(self.session)
        self.use_sudo = use_sudo
        self.confirm = confirm_fn
        self.out = output_fn

    def handle_line(self, raw_line: str) -> bool:
        """Executes one simple English command. Returns False when user exits."""
        try:
            action = parse_command(raw_line)
        except ValueError as exc:
            self.out(f"[Input error] {exc}")
            return True

        try:
            return self._dispatch(action)
        except (ValueError, RuntimeError, FileNotFoundError, PermissionError, subprocess.TimeoutExpired, OSError) as exc:
            self.out(f"[Error] {exc}")
            return True

    def _dispatch(self, action: ParsedAction) -> bool:
        effective_sudo = self.use_sudo or action.use_sudo
        if action.intent == "help":
            self.out(HELP_TEXT.rstrip())
            return True

        if action.intent == "exit":
            if self.session.is_capture_running():
                if self.confirm("tcpdump is still running. Stop capture cleanly before exiting?"):
                    self.runners.stop_tcpdump()
                    self.out("Stopped tcpdump capture cleanly.")
            self.out("Goodbye.")
            return False

        if action.intent == "status":
            running = self.session.is_capture_running()
            state = self.session.read_state()
            pcap_size = self.session.pcap_file.stat().st_size if self.session.pcap_file.exists() else 0
            self.out(f"Session dir   : {self.session.base_dir}")
            self.out(f"Capture active: {running} (iface={state.get('active_interface')}, filter={state.get('active_filter')})")
            self.out(f"Capture file  : {self.session.pcap_file} ({pcap_size} bytes)")
            self.out(f"Recorded scans: {len(state.get('scans', []))}")
            hosts = load_session_hosts(self.session)
            if hosts:
                self.out("")
                self.out(format_hosts_summary(hosts))
            return True

        if action.intent == "clear_session":
            if self.session.is_capture_running():
                self.out("[Error] Stop the active tcpdump capture before clearing the session.")
                return True
            if not self.confirm("Delete capture.pcap, recorded scans, and exports in this session?"):
                self.out("Clear session cancelled.")
                return True
            removed = self.session.clear_session()
            self.out(f"Session cleared ({removed} file(s) removed).")
            return True

        if action.intent == "start_tcpdump":
            preview = self.runners.start_tcpdump(**action.args, use_sudo=effective_sudo, dry_run=True)
            self.out(f"Command: {shlex.join(preview.command)}")
            result = self.runners.start_tcpdump(**action.args, use_sudo=effective_sudo, dry_run=False)
            self.out(result.stdout)
            return True

        if action.intent == "stop_tcpdump":
            stopped = self.runners.stop_tcpdump()
            if stopped:
                self.out(f"Stopped tcpdump cleanly. Capture saved at {self.session.pcap_file}")
            else:
                self.out("No active tcpdump capture was running.")
            return True

        if action.intent == "tshark_filter":
            preview = self.runners.run_tshark_summary(**action.args, dry_run=True)
            self.out(f"Command: {shlex.join(preview.command)}")
            result = self.runners.run_tshark_summary(**action.args, dry_run=False)
            if result.returncode != 0:
                self.out(f"[tshark error] {sanitize_terminal_text(result.stderr)}")
                return True
            headers, rows = parse_tshark_tsv(result.stdout)
            if not rows:
                self.out("No matching packets found.")
                return True
            hosts = load_session_hosts(self.session)
            if hosts:
                rows = correlate_packets(rows, hosts)
                headers = [*headers, "scan_context"]
            self.out(format_packet_table(headers, rows, color=self._use_color))
            return True

        if action.intent == "show_protocols":
            rows = [[name, bpf, disp, desc] for name, (bpf, disp, desc) in PROTOCOL_DICTIONARY.items()]
            self.out(format_table(["Shortcut", "BPF (tcpdump)", "Display (tshark)", "Description"], rows, max_col_width=44))
            return True

        if action.intent == "local_netinfo":
            res = self.runners.run_local_netinfo(action.args["kind"], dry_run=False)
            self.out(style_text(f"Command: {shlex.join(res.command)}", "dim", color=self._use_color))
            if res.returncode != 0:
                self.out(f"[Error] {sanitize_terminal_text(res.stderr.strip() or 'Command failed.')}")
                return True
            out_txt = sanitize_terminal_text(res.stdout).rstrip()
            self.out(out_txt or "(no output)")
            return True

        if action.intent == "set_sudo":
            self.use_sudo = bool(action.args["enabled"])
            state_txt = "ENABLED" if self.use_sudo else "DISABLED"
            self.out(f"Sudo capture mode {state_txt} for this session (analysis tools remain unprivileged).")
            return True

        if action.intent == "live_wireshark":
            tcp_cmd, tshark_cmd = self.runners.build_live_wireshark_cmds(
                **action.args,
                use_sudo=effective_sudo,
            )
            self.out(style_text(f"Capture : {shlex.join(tcp_cmd)}", "dim", color=self._use_color))
            self.out(style_text(f"Display : {shlex.join(tshark_cmd)}", "dim", color=self._use_color))

            hosts = load_session_hosts(self.session)

            def _on_stream_ready() -> None:
                self.out(style_text("Streaming live packets (press Ctrl+C to stop)...", "green", color=self._use_color))
                self.out("")
                self.out(format_wireshark_header(color=self._use_color))

            def _render_live_row(row: dict[str, str]) -> None:
                notes: list[str] = []
                for ip_col in ("ip.src", "ipv6.src", "ip.dst", "ipv6.dst"):
                    ip_val = row.get(ip_col, "").strip()
                    if ip_val in hosts:
                        svcs = hosts[ip_val].open_services()
                        if svcs:
                            summary = ", ".join(f"{s.port}/{s.protocol}({s.service})" for s in svcs[:2])
                            note = f"{ip_val}: {summary}"
                            if note not in notes:
                                notes.append(note)
                self.out(format_wireshark_row(row, scan_note="; ".join(notes), color=self._use_color))

            result = self.runners.stream_live_wireshark(
                **action.args,
                use_sudo=effective_sudo,
                on_ready=_on_stream_ready,
                on_packet=_render_live_row,
                dry_run=False,
            )
            self.out("")
            self.out(style_text(result.stdout, "green", color=self._use_color))
            return True

        if action.intent == "export_text":
            display_filter = action.args["display_filter"]
            max_packets = action.args["max_packets"]
            editor = action.args["editor"]
            preview = self.runners.run_tshark_summary(
                display_filter=display_filter,
                max_packets=max_packets,
                dry_run=True,
            )
            self.out(f"Command: {shlex.join(preview.command)}")
            result = self.runners.run_tshark_summary(
                display_filter=display_filter,
                max_packets=max_packets,
                dry_run=False,
            )
            if result.returncode != 0:
                self.out(f"[tshark error] {sanitize_terminal_text(result.stderr)}")
                return True
            headers, rows = parse_tshark_tsv(result.stdout)
            if not rows:
                self.out("No matching packets to export.")
                return True
            hosts = load_session_hosts(self.session)
            if hosts:
                rows = correlate_packets(rows, hosts)
                headers = [*headers, "scan_context"]
            table_text = format_packet_table(headers, rows)
            report = (
                f"# NetPeek Filtered Export\n"
                f"# Source pcap : {self.session.pcap_file}\n"
                f"# Filter      : {display_filter or '(none)'}\n"
                f"# Rows        : {len(rows)}\n\n"
                f"{table_text}\n"
            )
            label = display_filter or "all"
            export_path = self.session.write_export_text(
                report,
                label=label,
                display_filter=display_filter,
            )
            self.out(f"Exported text report ({len(rows)} rows): {export_path}")
            if editor:
                self.out(f"Opening in {editor}...")
                self.runners.open_in_editor(export_path, editor=editor, dry_run=False)
            return True

        if action.intent == "export_pcap":
            preview = self.runners.export_pcap_slice(**action.args, dry_run=True)
            self.out(f"Command: {shlex.join(preview.command)}")
            result = self.runners.export_pcap_slice(
                **action.args,
                output_path=preview.artifact_path,
                dry_run=False,
            )
            if result.returncode != 0:
                self.out(f"[tshark error] {sanitize_terminal_text(result.stderr)}")
                return True
            out_path = result.artifact_path
            self.out(f"Exported filtered pcap slice: {out_path}")
            if out_path:
                win_path = get_wsl_windows_path(out_path)
                if win_path:
                    self.out(f"Windows Wireshark path     : {win_path}")
            return True

        if action.intent == "handoff_pcap":
            pcap = self.session.pcap_file
            if pcap.is_symlink():
                raise ValueError("Security error: refusing to inspect symlinked capture.pcap.")
            if not pcap.exists():
                self.out(f"No capture file found yet at {pcap}. Run 'start tcpdump' first.")
                return True
            size = pcap.stat().st_size
            self.out(f"Read-only Linux path  : {pcap} ({size} bytes)")
            win_path = get_wsl_windows_path(pcap)
            if win_path:
                self.out(f"Windows Wireshark path: {win_path}")
            self.out("Tip: Open this path read-only in Wireshark, or run 'export pcap <filter>' for a smaller slice.")
            return True

        if action.intent == "inspect_frame":
            preview = self.runners.inspect_frame(**action.args, dry_run=True)
            self.out(f"Command: {shlex.join(preview.command)}")
            result = self.runners.inspect_frame(**action.args, dry_run=False)
            if result.returncode != 0:
                self.out(f"[tshark error] {sanitize_terminal_text(result.stderr)}")
                return True
            output = sanitize_terminal_text(result.stdout)
            self.out(output if output.strip() else "Frame not found in capture.")
            return True

        if action.intent in ("nmap_discover", "nmap_scan"):
            preview = self.runners.run_nmap(**action.args, dry_run=True)
            self.out(f"Planned active scan: {shlex.join(preview.command)}")
            self.out("Authorized targets only: confirm you own or have permission to scan this target.")
            if not self.confirm("Run this nmap scan?"):
                self.out("Scan cancelled.")
                return True
            result = self.runners.run_nmap(**action.args, dry_run=False)
            if result.returncode != 0:
                self.out(f"[nmap error] {sanitize_terminal_text(result.stderr)}")
                return True
            if result.artifact_path and result.artifact_path.exists():
                hosts = parse_nmap_xml(result.artifact_path)
                self.out(format_hosts_summary(hosts))
                self.out(f"Saved XML: {result.artifact_path}")
            return True

        if action.intent == "ncat_check":
            preview = self.runners.run_ncat_check(**action.args, dry_run=True)
            self.out(f"Planned socket check: {shlex.join(preview.command)}")
            if not self.confirm("Run this ncat check?"):
                self.out("Check cancelled.")
                return True
            result = self.runners.run_ncat_check(**action.args, dry_run=False)
            status = "REACHABLE" if result.returncode == 0 else "UNREACHABLE / CLOSED"
            self.out(f"Result: {status}")
            details = sanitize_terminal_text((result.stdout + "\n" + result.stderr).strip())
            if details:
                self.out(details)
            return True

        self.out(f"[Error] Unhandled intent: {action.intent}")
        return True

    @property
    def _use_color(self) -> bool:
        return self.out is print and supports_color()

    def run_repl(self) -> int:
        if readline is not None:
            readline.set_history_length(200)
        self.out(format_banner(color=self._use_color))
        while True:
            try:
                line = input(format_prompt(self.use_sudo, color=self._use_color, readline_safe=readline is not None))
            except EOFError:
                self.out("")
                self.handle_line("exit")
                return 0
            except KeyboardInterrupt:
                self.out("\n(Use 'exit' to quit, or 'stop tcpdump' to stop capture.)")
                continue
            if not line.strip():
                continue
            if not self.handle_line(line):
                return 0


def main(argv: list[str] | None = None) -> int:
    if sys.platform == "win32":
        print(
            "[Warning] NetPeek CLI requires a POSIX environment (Linux, WSL 2, or macOS). On Windows, run it inside WSL 2.",
            file=sys.stderr,
        )
    parser = argparse.ArgumentParser(
        prog="netpeek",
        description="Zero-server CLI orchestrator for tcpdump, tshark, nmap, and ncat.",
    )
    parser.add_argument(
        "--sudo",
        action="store_true",
        help="Prefix tcpdump capture commands with sudo (keeps tshark/parsing unprivileged).",
    )
    parser.add_argument(
        "-c",
        "--command",
        help="Run a single simple English command and exit.",
    )
    args = parser.parse_args(argv)
    cli = NetPeekCLI(use_sudo=args.sudo)
    if args.command:
        cli.handle_line(args.command)
        return 0
    return cli.run_repl()


if __name__ == "__main__":
    raise SystemExit(main())
