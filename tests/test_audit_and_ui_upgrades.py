import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netpeek.agent import parse_command
from netpeek.runners import ToolRunners
from netpeek.session import SessionManager
from netpeek.ui import format_banner, format_packet_table, format_prompt, format_wireshark_row


class AuditAndUiUpgradeTests(unittest.TestCase):
    def test_banner_omits_zero_server_label_and_prompt_shows_sudo(self) -> None:
        banner = format_banner(color=False)
        self.assertNotIn("zero-server", banner.lower())
        self.assertEqual(format_prompt(use_sudo=False, color=False), "netpeek> ")
        self.assertEqual(format_prompt(use_sudo=True, color=False), "netpeek [sudo]> ")
        colored_prompt = format_prompt(use_sudo=True, color=True, readline_safe=True)
        self.assertIn("\x01", colored_prompt)
        self.assertIn("\x02", colored_prompt)

    def test_upgraded_natural_english_commands_and_strict_guards(self) -> None:
        self.assertEqual(parse_command("watch dns limit 15").intent, "live_wireshark")
        self.assertEqual(parse_command("sniff http traffic on lo").args["iface"], "lo")
        self.assertEqual(parse_command("listen on eth0 for ssh").args["bpf_filter"], "tcp port 22")
        self.assertEqual(parse_command("show dns queries limit 10").args["display_filter"], "dns")
        self.assertEqual(parse_command("details of frame 3").args["frame_number"], 3)
        self.assertEqual(parse_command("ping sweep 192.168.1.0/24").intent, "nmap_discover")
        self.assertEqual(parse_command("find devices on 192.168.1.0/24").intent, "nmap_discover")

        ncat_act = parse_command("check if port 8080 is open on localhost")
        self.assertEqual(ncat_act.intent, "ncat_check")
        self.assertEqual(ncat_act.args["port"], 8080)
        self.assertTrue(ncat_act.requires_confirmation)

        self.assertEqual(parse_command("clear").intent, "clear_session")
        self.assertTrue(parse_command("clear").requires_confirmation)

        # Injection still blocked
        for bad in ("watch dns; id", "show dns && whoami", "ping sweep 10.0.0.0/8"):
            with self.assertRaises(ValueError):
                parse_command(bad)

    def test_plain_tables_have_zero_ansi_and_tty_mode_colors_protocols(self) -> None:
        row = {
            "frame.number": "1",
            "frame.time_relative": "0.01",
            "ip.src": "127.0.0.1",
            "ipv6.src": "",
            "ip.dst": "127.0.0.1",
            "ipv6.dst": "",
            "_ws.col.protocol": "DNS",
            "frame.len": "76",
            "_ws.col.info": "Standard query A example.com",
        }
        plain = format_wireshark_row(row, color=False)
        colored = format_wireshark_row(row, color=True)
        self.assertNotIn("\x1b[", plain)
        self.assertIn("\x1b[36m", colored)

        tbl_plain = format_packet_table(["frame.number", "ip.src", "_ws.col.protocol"], [row], color=False)
        self.assertNotIn("\x1b[", tbl_plain)

    def test_failed_live_capture_preserves_existing_pcap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            original = b"\xd4\xc3\xb2\xa1EXISTING_CAPTURE"
            sess.pcap_file.write_bytes(original)
            runners = ToolRunners(sess)

            with patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}"), \
                 patch("netpeek.runners.subprocess.Popen", side_effect=OSError("spawn failed")):
                with self.assertRaises(OSError):
                    runners.stream_live_wireshark(iface="lo", use_sudo=False)

            self.assertEqual(sess.pcap_file.read_bytes(), original)
            tmp_leftovers = list(sess.base_dir.glob(".capture.*.tmp"))
            self.assertEqual(tmp_leftovers, [])


if __name__ == "__main__":
    unittest.main()
