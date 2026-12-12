import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netpeek.agent import parse_command
from netpeek.cli import NetPeekCLI
from netpeek.runners import ToolRunners
from netpeek.session import SessionManager
from netpeek.ui import format_wireshark_header, format_wireshark_row


class LiveWiresharkAndSudoTests(unittest.TestCase):
    def test_natural_wireshark_dns_query_and_sudo_prefix(self) -> None:
        a1 = parse_command("start a wireshark to catch a dns query")
        self.assertEqual(a1.intent, "live_wireshark")
        self.assertEqual(a1.args["iface"], "any")
        self.assertEqual(a1.args["bpf_filter"], "port 53")
        self.assertFalse(a1.use_sudo)

        a2 = parse_command("sudo start a wireshark to catch a dns query limit 10")
        self.assertEqual(a2.intent, "live_wireshark")
        self.assertEqual(a2.args["bpf_filter"], "port 53")
        self.assertEqual(a2.args["packet_limit"], 10)
        self.assertTrue(a2.use_sudo)

        a3 = parse_command("sudo on")
        self.assertEqual(a3.intent, "set_sudo")
        self.assertTrue(a3.args["enabled"])

        a4 = parse_command("netpeek --sudo")
        self.assertEqual(a4.intent, "set_sudo")
        self.assertTrue(a4.args["enabled"])

        # Bare 'start wireshark' stays offline read-only display
        a5 = parse_command("start wireshark")
        self.assertEqual(a5.intent, "tshark_filter")

    def test_sudo_prefix_blocked_for_non_capture_commands(self) -> None:
        for bad in ("sudo show dns", "sudo export tcp in nano", "sudo scan 127.0.0.1"):
            with self.assertRaises(ValueError):
                parse_command(bad)

    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_live_wireshark_keeps_tshark_unprivileged(self, _mock_bin) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            runners = ToolRunners(sess)
            tcp_cmd, tshark_cmd = runners.build_live_wireshark_cmds(
                iface="any",
                bpf_filter="port 53",
                packet_limit=20,
                use_sudo=True,
            )
            self.assertIn("-w", tcp_cmd)
            self.assertIn("-", tcp_cmd)
            self.assertEqual(tshark_cmd[0], "/usr/bin/tshark")
            self.assertNotIn("sudo", " ".join(tshark_cmd))
            self.assertIn("-l", tshark_cmd)

    def test_wireshark_live_row_formatting_and_sanitization(self) -> None:
        header = format_wireshark_header()
        for col in ("No.", "Time", "Source", "Destination", "Protocol", "Len", "Info"):
            self.assertIn(col, header)

        row = format_wireshark_row(
            {
                "frame.number": "1",
                "frame.time_relative": "0.0042",
                "ip.src": "",
                "ipv6.src": "::1",
                "ip.dst": "",
                "ipv6.dst": "::1",
                "_ws.col.protocol": "DNS",
                "frame.len": "84",
                "_ws.col.info": "Standard query \x1b[31mA example.com\x1b[0m",
            }
        )
        self.assertIn("::1", row)
        self.assertIn("DNS", row)
        self.assertIn("0.004200", row)
        self.assertNotIn("\x1b", row)

    def test_cli_toggles_sudo_mode_inside_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            logs: list[str] = []
            cli = NetPeekCLI(session=sess, use_sudo=False, output_fn=logs.append)
            cli.handle_line("netpeek --sudo")
            self.assertTrue(cli.use_sudo)
            cli.handle_line("sudo off")
            self.assertFalse(cli.use_sudo)


if __name__ == "__main__":
    unittest.main()
