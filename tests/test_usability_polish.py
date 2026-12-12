import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netpeek.agent import parse_command
from netpeek.cli import NetPeekCLI
from netpeek.correlator import parse_tshark_tsv
from netpeek.runners import ToolRunners
from netpeek.session import SessionManager
from netpeek.ui import format_packet_table


class UsabilityPolishTests(unittest.TestCase):
    def test_ipv6_fallback_and_readable_headers(self) -> None:
        tsv = (
            "frame.number\tframe.time_relative\tip.src\tipv6.src\tip.dst\tipv6.dst\t"
            "_ws.col.protocol\t_ws.col.info\n"
            "1\t0.001\t127.0.0.1\t\t127.0.0.1\t\tHTTP\tGET /\n"
            "2\t0.002\t\t::1\t\t::1\tTCP\tSYN\n"
        )
        headers, rows = parse_tshark_tsv(tsv)
        table = format_packet_table(headers, rows)
        header_line = table.splitlines()[0]
        for label in ("Frame", "Time", "Src", "Dst", "Proto", "Info"):
            self.assertIn(label, header_line)
        self.assertNotIn("_ws.col.protocol", header_line)
        self.assertIn("::1", table)

    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_tshark_uses_clean_separator_and_includes_ipv6_fields(self, _mock_bin) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            runners = ToolRunners(sess)
            cmd = runners.build_tshark_summary_cmd()
            self.assertIn("separator=/t", cmd)
            self.assertIn("ipv6.src", cmd)
            self.assertIn("ipv6.dst", cmd)

    def test_export_and_scan_filenames_collapse_underscores(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            exp = sess.next_export_path(label="tcp and ip.addr == 127.0.0.1", ext="txt")
            scan = sess.next_scan_xml_path("127.0.0.1 /// test")
            self.assertNotIn("__", exp.name)
            self.assertNotIn("__", scan.name)

    def test_clear_session_requires_confirmation_and_removes_artifacts(self) -> None:
        action = parse_command("clear session")
        self.assertEqual(action.intent, "clear_session")
        self.assertTrue(action.requires_confirmation)

        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            sess.pcap_file.write_bytes(b"pcap")
            xml = sess.next_scan_xml_path("127.0.0.1")
            xml.write_text("<nmaprun/>", encoding="utf-8")
            sess.record_scan("127.0.0.1", xml, "service")
            sess.write_export_text("report\n", label="tcp")

            logs: list[str] = []
            cli_cancel = NetPeekCLI(session=sess, confirm_fn=lambda _: False, output_fn=logs.append)
            cli_cancel.handle_line("clear session")
            self.assertTrue(sess.pcap_file.exists())

            cli_ok = NetPeekCLI(session=sess, confirm_fn=lambda _: True, output_fn=logs.append)
            cli_ok.handle_line("clear session")
            self.assertFalse(sess.pcap_file.exists())
            self.assertEqual(list(sess.scans_dir.iterdir()), [])
            self.assertEqual(list(sess.exports_dir.iterdir()), [])
            self.assertEqual(sess.read_state()["scans"], [])
            self.assertEqual(sess.read_state()["exports"], [])

    def test_clear_session_refuses_while_capture_running(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            with patch.object(sess, "is_capture_running", return_value=True):
                with self.assertRaises(RuntimeError):
                    sess.clear_session()

    def test_main_warns_on_native_windows_only(self) -> None:
        from io import StringIO
        from netpeek import cli as cli_mod

        err_buf = StringIO()
        with patch.object(cli_mod.sys, "platform", "win32"), \
             patch("sys.stderr", err_buf), \
             patch.object(cli_mod.NetPeekCLI, "handle_line", return_value=True):
            cli_mod.main(["-c", "help"])
        self.assertIn("WSL 2", err_buf.getvalue())

    def test_is_tcpdump_process_falls_back_to_ps_when_proc_absent(self) -> None:
        import subprocess
        fake_ps = subprocess.CompletedProcess(["/bin/ps"], 0, "/usr/sbin/tcpdump -nn -i lo\n", "")
        with patch("netpeek.session.Path.exists", return_value=False), \
             patch("netpeek.session.shutil.which", return_value="/bin/ps"), \
             patch("netpeek.session.subprocess.run", return_value=fake_ps):
            self.assertTrue(SessionManager._is_tcpdump_process(99999))


if __name__ == "__main__":
    unittest.main()
