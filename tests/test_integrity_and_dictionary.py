import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netpeek.agent import PROTOCOL_DICTIONARY, parse_command
from netpeek.cli import NetPeekCLI
from netpeek.runners import CommandResult, ToolRunners, validate_bpf_filter, validate_display_filter
from netpeek.session import SessionManager


class IntegrityAndDictionaryTests(unittest.TestCase):
    def test_every_protocol_dictionary_entry_passes_strict_validators(self) -> None:
        self.assertGreaterEqual(len(PROTOCOL_DICTIONARY), 25)
        for name, (bpf, disp, _desc) in PROTOCOL_DICTIONARY.items():
            self.assertEqual(validate_bpf_filter(bpf), bpf, msg=f"Invalid BPF for {name}")
            self.assertEqual(validate_display_filter(disp), disp, msg=f"Invalid display filter for {name}")

    def test_capture_interface_works_in_any_clause_position(self) -> None:
        cases = [
            ("sniff http traffic on lo", "lo", "tcp port 80"),
            ("watch dns on eth0 limit 12", "eth0", "port 53"),
            ("start tcpdump for smb on any", "any", "tcp port 445"),
            ("listen on lo for dhcp", "lo", "udp port 67 or udp port 68"),
        ]
        for phrase, expected_iface, expected_bpf in cases:
            act = parse_command(phrase)
            self.assertEqual(act.args["iface"], expected_iface, msg=phrase)
            self.assertEqual(act.args["bpf_filter"], expected_bpf, msg=phrase)

        with self.assertRaises(ValueError):
            parse_command("watch dns on lo on eth0")

    def test_one_off_sudo_prefix_does_not_persist_for_next_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            runners = ToolRunners(sess)
            logs: list[str] = []
            cli = NetPeekCLI(session=sess, runners=runners, use_sudo=False, output_fn=logs.append)

            seen_sudo: list[bool] = []

            def fake_stream(*args, use_sudo=False, **kwargs):
                seen_sudo.append(use_sudo)
                return CommandResult(command=["/usr/bin/tcpdump"], returncode=0, stdout="ok", stderr="", executed=True)

            with patch.object(runners, "build_live_wireshark_cmds", return_value=(["/usr/bin/tcpdump"], ["/usr/bin/tshark"])), \
                 patch.object(runners, "stream_live_wireshark", side_effect=fake_stream):
                cli.handle_line("sudo watch dns")
                cli.handle_line("watch dns")

            self.assertEqual(seen_sudo, [True, False])
            self.assertFalse(cli.use_sudo)

    def test_local_netinfo_allowlist_and_protocols_command(self) -> None:
        for phrase, kind in (
            ("interfaces", "interfaces"),
            ("routes", "routes"),
            ("listening ports", "sockets"),
            ("arp table", "neighbors"),
        ):
            act = parse_command(phrase)
            self.assertEqual(act.intent, "local_netinfo")
            self.assertEqual(act.args["kind"], kind)

        # Ensure 'show arp' still filters capture.pcap instead of local ARP table
        self.assertEqual(parse_command("show arp").intent, "tshark_filter")

        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            runners = ToolRunners(sess)
            with self.assertRaises(ValueError):
                runners.run_local_netinfo("evil;id")

            logs: list[str] = []
            cli = NetPeekCLI(session=sess, runners=runners, output_fn=logs.append)
            cli.handle_line("protocols")
            joined = "\n".join(logs)
            self.assertIn("dhcp", joined)
            self.assertIn("smb", joined)
            self.assertIn("quic", joined)



    def test_resolve_binary_rejects_world_writable_and_path_traversal(self) -> None:
        import os
        from netpeek import runners as run_mod

        with self.assertRaises(ValueError):
            run_mod._resolve_binary("../evil")

        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "fake_tool"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_bin, 0o777)
            with patch.object(run_mod, "TRUSTED_BIN_DIRS", ()), \
                 patch("netpeek.runners.shutil.which", return_value=str(fake_bin)):
                with self.assertRaises(PermissionError):
                    run_mod._resolve_binary("fake_tool")



    def test_status_and_live_stream_correlate_real_service_info(self) -> None:
        from netpeek.correlator import load_session_hosts
        from netpeek.ui import format_hosts_summary

        xml_data = (
            '<?xml version="1.0"?>\n'
            '<nmaprun><host><status state="up"/>'
            '<address addr="127.0.0.1" addrtype="ipv4"/>'
            '<ports><port protocol="tcp" portid="8080">'
            '<state state="open"/><service name="http"/>'
            '</port></ports></host></nmaprun>\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            scan_file = sess.base_dir / "scans" / "nmap_regression.xml"
            scan_file.write_text(xml_data, encoding="utf-8")
            sess.record_scan("127.0.0.1", scan_file, "service")

            hosts = load_session_hosts(sess)
            self.assertIn("8080/tcp(http)", format_hosts_summary(hosts))

            runners = ToolRunners(sess)
            logs: list[str] = []
            cli = NetPeekCLI(session=sess, runners=runners, output_fn=logs.append)
            cli.handle_line("status")
            self.assertIn("8080/tcp(http)", "\n".join(logs))

            live_logs: list[str] = []
            cli_live = NetPeekCLI(session=sess, runners=runners, output_fn=live_logs.append)

            def fake_stream(*args, on_ready=None, on_packet=None, **kwargs):
                if on_ready:
                    on_ready()
                if on_packet:
                    on_packet({
                        "frame.number": "1",
                        "frame.time_relative": "0.001",
                        "ip.src": "127.0.0.1",
                        "ipv6.src": "",
                        "ip.dst": "127.0.0.1",
                        "ipv6.dst": "",
                        "_ws.col.protocol": "HTTP",
                        "frame.len": "120",
                        "_ws.col.info": "GET / HTTP/1.1",
                    })
                return CommandResult(command=["/usr/bin/tcpdump"], returncode=0, stdout="done", stderr="", executed=True)

            with patch.object(runners, "build_live_wireshark_cmds", return_value=(["/usr/bin/tcpdump"], ["/usr/bin/tshark"])), \
                 patch.object(runners, "stream_live_wireshark", side_effect=fake_stream):
                cli_live.handle_line("watch http on lo limit 1")

            self.assertIn("127.0.0.1: 8080/tcp(http)", "\n".join(live_logs))


if __name__ == "__main__":
    unittest.main()
