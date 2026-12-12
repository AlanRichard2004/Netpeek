import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netpeek.cli import NetPeekCLI
from netpeek.correlator import (
    correlate_packets,
    load_session_hosts,
    parse_nmap_xml,
    parse_tshark_tsv,
)
from netpeek.runners import CommandResult, ToolRunners
from netpeek.session import SessionManager
from netpeek.ui import format_table, sanitize_terminal_text

SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap">
  <host>
    <status state="up" />
    <address addr="127.0.0.1" addrtype="ipv4" />
    <hostnames><hostname name="localhost" type="PTR" /></hostnames>
    <ports>
      <port protocol="tcp" portid="8080">
        <state state="open" />
        <service name="http-proxy" />
      </port>
    </ports>
  </host>
</nmaprun>
"""


class CorrelatorUiCliTests(unittest.TestCase):
    def test_parses_standard_nmap_xml_and_correlates_packets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            xml_path = sess.next_scan_xml_path("127.0.0.1")
            xml_path.write_text(SAMPLE_NMAP_XML, encoding="utf-8")
            sess.record_scan("127.0.0.1", xml_path, "service")

            hosts = load_session_hosts(sess)
            self.assertIn("127.0.0.1", hosts)
            self.assertEqual(hosts["127.0.0.1"].open_services()[0].port, 8080)

            tsv = "frame.number\tip.src\tip.dst\t_ws.col.Protocol\n1\t127.0.0.1\t10.0.0.5\tTCP\n"
            headers, rows = parse_tshark_tsv(tsv)
            self.assertEqual(headers[0], "frame.number")
            correlated = correlate_packets(rows, hosts)
            self.assertIn("8080/tcp(http-proxy)", correlated[0]["scan_context"])

    def test_blocks_xml_entity_and_external_doctype(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            evil_entity = Path(tmp) / "xxe.xml"
            evil_entity.write_text(
                '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><a/>',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                parse_nmap_xml(evil_entity)

            evil_dtd = Path(tmp) / "dtd.xml"
            evil_dtd.write_text(
                '<?xml version="1.0"?><!DOCTYPE nmaprun SYSTEM "http://example.com/evil.dtd"><nmaprun/>',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                parse_nmap_xml(evil_dtd)

    def test_terminal_sanitization_strips_ansi_and_control_chars(self) -> None:
        dirty = "GET / \x1b[31mRED\x1b[0m \x1b]0;pwned\x07\x00hello"
        clean = sanitize_terminal_text(dirty, single_line=True)
        self.assertNotIn("\x1b", clean)
        self.assertNotIn("\x07", clean)
        self.assertNotIn("\x00", clean)
        self.assertIn("RED", clean)

        table = format_table(["Info"], [[dirty]])
        self.assertNotIn("\x1b", table)

    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_cli_active_scan_respects_user_cancellation(self, _mock_bin) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            runners = ToolRunners(sess)
            logs: list[str] = []
            cli = NetPeekCLI(
                session=sess,
                runners=runners,
                confirm_fn=lambda _prompt: False,
                output_fn=logs.append,
            )
            keep_going = cli.handle_line("scan 127.0.0.1")
            self.assertTrue(keep_going)
            self.assertTrue(any("Planned active scan:" in line for line in logs))
            self.assertTrue(any("Scan cancelled." in line for line in logs))

    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_cli_tshark_output_includes_scan_correlation(self, _mock_bin) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            xml_path = sess.next_scan_xml_path("127.0.0.1")
            xml_path.write_text(SAMPLE_NMAP_XML, encoding="utf-8")
            sess.record_scan("127.0.0.1", xml_path, "service")

            runners = ToolRunners(sess)
            fake_tsv = "frame.number\tip.src\tip.dst\t_ws.col.Protocol\n1\t127.0.0.1\t127.0.0.1\tTCP\n"
            fake_res = CommandResult(["/usr/bin/tshark"], 0, fake_tsv, "", True, sess.pcap_file)
            logs: list[str] = []
            cli = NetPeekCLI(session=sess, runners=runners, output_fn=logs.append)

            def fake_summary(*args, dry_run=False, **kwargs):
                if dry_run:
                    return CommandResult(["/usr/bin/tshark", "-r", str(sess.pcap_file)], 0, "", "", False)
                return fake_res

            with patch.object(runners, "run_tshark_summary", side_effect=fake_summary):
                cli.handle_line("show tcp")

            joined = "\n".join(logs)
            self.assertIn("Scan Context", joined)
            self.assertIn("8080/tcp(http-proxy)", joined)


if __name__ == "__main__":
    unittest.main()
