import os
import shutil
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netpeek.agent import parse_command
from netpeek.cli import NetPeekCLI
from netpeek.correlator import load_session_hosts, parse_tshark_tsv
from netpeek.runners import MAX_INSPECT_CHARS, ToolRunners
from netpeek.session import SessionManager
from netpeek.ui import sanitize_terminal_text

PORT_SCAN_XML = """<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="8080">
        <state state="open"/><service name="http"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

DISCOVERY_XML = """<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="localhost" type="PTR"/></hostnames>
  </host>
</nmaprun>
"""


class RealWorldBugTests(unittest.TestCase):
    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_sudo_tcpdump_drops_privileges_to_invoking_user(self, _mock_bin) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            runners = ToolRunners(sess)
            if os.geteuid() != 0:
                cmd = runners.build_tcpdump_cmd(iface="lo", use_sudo=True)
                self.assertEqual(cmd[:2], ["/usr/bin/sudo", "-n"])
                self.assertIn("-Z", cmd)

    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_ncat_uses_nodns_for_ip_and_allows_dns_for_hostnames(self, _mock_bin) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            runners = ToolRunners(sess)
            ip_cmd = runners.build_ncat_check_cmd("127.0.0.1", 8080)
            host_cmd = runners.build_ncat_check_cmd("localhost", 8080)
            self.assertIn("-n", ip_cmd)
            self.assertNotIn("-n", host_cmd)

    def test_live_ncat_connects_to_localhost_hostname(self) -> None:
        if not shutil.which("ncat"):
            self.skipTest("ncat not installed")
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            runners = ToolRunners(sess)
            res = runners.run_ncat_check("localhost", port, timeout_sec=2, dry_run=False)
            self.assertEqual(res.returncode, 0, msg=f"ncat localhost failed: {res.stderr}")

    def test_correlator_merges_discovery_without_wiping_open_ports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            p1 = sess.next_scan_xml_path("127.0.0.1")
            p2 = sess.next_scan_xml_path("127.0.0.1")
            self.assertNotEqual(p1, p2)  # Same-second nonce uniqueness
            p1.write_text(PORT_SCAN_XML, encoding="utf-8")
            p2.write_text(DISCOVERY_XML, encoding="utf-8")
            sess.record_scan("127.0.0.1", p1, "service")
            sess.record_scan("127.0.0.1", p2, "discover")

            hosts = load_session_hosts(sess)
            self.assertEqual(len(hosts["127.0.0.1"].open_services()), 1)
            self.assertIn("localhost", hosts["127.0.0.1"].hostnames)

    def test_tsv_preserves_tabs_inside_last_info_column(self) -> None:
        tsv = "frame.number\tip.src\t_ws.col.Info\n1\t127.0.0.1\tGET /\tHTTP/1.1\tEXTRA\n"
        _, rows = parse_tshark_tsv(tsv)
        self.assertEqual(rows[0]["_ws.col.Info"], "GET /\tHTTP/1.1\tEXTRA")

    def test_agent_clause_order_and_typo_target_protection(self) -> None:
        a = parse_command("show tcp excluding arp for 127.0.0.1 limit 15")
        self.assertEqual(a.args["display_filter"], "tcp and ip.addr == 127.0.0.1 and not arp")
        self.assertEqual(a.args["max_packets"], 15)

        for typo in ("scan ports 8080", "scan host", "scan hosts"):
            with self.assertRaises(ValueError):
                parse_command(typo)

    def test_cli_handles_subprocess_timeout_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            runners = ToolRunners(sess)
            logs: list[str] = []
            cli = NetPeekCLI(session=sess, runners=runners, confirm_fn=lambda _: True, output_fn=logs.append)
            def fake_ncat(*args, dry_run=False, **kwargs):
                if dry_run:
                    return runners.build_ncat_check_cmd("127.0.0.1", 80) and type("R", (), {"command": ["/usr/bin/ncat"]})()
                raise subprocess.TimeoutExpired(cmd=["/usr/bin/ncat"], timeout=5)

            with patch.object(runners, "run_ncat_check", side_effect=fake_ncat):
                keep_running = cli.handle_line("check port 80 on 127.0.0.1")
            self.assertTrue(keep_running)
            self.assertTrue(any("[Error]" in line for line in logs))

    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_inspect_frame_truncates_huge_output_and_strips_bidi_chars(self, _mock_bin) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            sess.pcap_file.write_bytes(b"\xd4\xc3\xb2\xa1")
            runners = ToolRunners(sess)
            huge = "A" * (MAX_INSPECT_CHARS + 5000)
            fake_done = subprocess.CompletedProcess(["/usr/bin/tshark"], 0, huge, "")
            with patch("netpeek.runners.subprocess.run", return_value=fake_done):
                res = runners.inspect_frame(1, dry_run=False)
            self.assertIn("truncated at 256 KB", res.stdout)

        spoofed = "normal \u202eGNIRTS\u202c text"
        cleaned = sanitize_terminal_text(spoofed, single_line=True)
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("\u202c", cleaned)


if __name__ == "__main__":
    unittest.main()
