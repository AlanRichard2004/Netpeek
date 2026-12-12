import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netpeek.agent import parse_command
from netpeek.cli import NetPeekCLI
from netpeek.runners import CommandResult, ToolRunners
from netpeek.session import SessionManager


class ExportAndHandoffTests(unittest.TestCase):
    def test_agent_parses_export_and_blocks_disallowed_editors(self) -> None:
        a1 = parse_command("export tcp for 127.0.0.1 limit 40 in nano")
        self.assertEqual(a1.intent, "export_text")
        self.assertEqual(a1.args["display_filter"], "tcp and ip.addr == 127.0.0.1")
        self.assertEqual(a1.args["max_packets"], 40)
        self.assertEqual(a1.args["editor"], "nano")

        a2 = parse_command("export pcap dns limit 100")
        self.assertEqual(a2.intent, "export_pcap")
        self.assertEqual(a2.args["display_filter"], "dns")
        self.assertEqual(a2.args["max_packets"], 100)

        a3 = parse_command("handoff pcap")
        self.assertEqual(a3.intent, "handoff_pcap")

        for bad in ("export tcp in bash", "export tcp in python3", "export pcap tcp in nano"):
            with self.assertRaises(ValueError, msg=f"Should reject: {bad!r}"):
                parse_command(bad)

    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_editor_handoff_restricts_directory_and_editor_allowlist(self, _mock_bin) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            runners = ToolRunners(sess)
            self.assertEqual(stat.S_IMODE(sess.exports_dir.stat().st_mode), 0o700)

            exported = sess.write_export_text("table content\n", label="dns", display_filter="dns")
            self.assertEqual(stat.S_IMODE(exported.stat().st_mode), 0o600)

            res = runners.open_in_editor(exported, editor="vim", dry_run=True)
            self.assertEqual(res.command, ["/usr/bin/vim", "-R", "-n", "--cmd", "set nomodeline modelines=0", "--", str(exported.resolve())])

            with self.assertRaises(ValueError):
                runners.open_in_editor(exported, editor="sh", dry_run=True)

            outside = Path(tmp) / "outside.txt"
            outside.write_text("nope", encoding="utf-8")
            with self.assertRaises(ValueError):
                runners.open_in_editor(outside, editor="nano", dry_run=True)

    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_pcap_slice_never_overwrites_source_capture(self, _mock_bin) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            runners = ToolRunners(sess)
            preview = runners.export_pcap_slice(display_filter="tcp", max_packets=50, dry_run=True)
            self.assertIn("-w", preview.command)
            self.assertEqual(preview.artifact_path.parent.resolve(), sess.exports_dir.resolve())

            with self.assertRaises(ValueError):
                runners.export_pcap_slice(output_path=sess.pcap_file, dry_run=True)

    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_cli_export_writes_sanitized_report_and_invokes_editor(self, _mock_bin) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess = SessionManager(base_dir=Path(tmp) / "sess")
            runners = ToolRunners(sess)
            fake_tsv = "frame.number\tip.src\tip.dst\t_ws.col.Info\n1\t127.0.0.1\t127.0.0.1\tGET /\x1b[31mred\x1b[0m\n"
            logs: list[str] = []
            cli = NetPeekCLI(session=sess, runners=runners, output_fn=logs.append)

            def fake_summary(*args, dry_run=False, **kwargs):
                if dry_run:
                    return CommandResult(["/usr/bin/tshark", "-r", str(sess.pcap_file)], 0, "", "", False)
                return CommandResult(["/usr/bin/tshark"], 0, fake_tsv, "", True, sess.pcap_file)

            with patch.object(runners, "run_tshark_summary", side_effect=fake_summary), \
                 patch.object(runners, "open_in_editor") as mock_editor:
                cli.handle_line("export tcp in nano")

            mock_editor.assert_called_once()
            exported_files = list(sess.exports_dir.glob("export_*.txt"))
            self.assertEqual(len(exported_files), 1)
            body = exported_files[0].read_text(encoding="utf-8")
            self.assertNotIn("\x1b", body)
            self.assertIn("GET /red", body)


if __name__ == "__main__":
    unittest.main()
