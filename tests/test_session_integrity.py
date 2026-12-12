import os
import stat
import tempfile
import unittest
from pathlib import Path

from netpeek.session import SessionManager


class SessionIntegrityTests(unittest.TestCase):
    def test_owner_only_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sess_dir = Path(tmp) / "sess"
            s = SessionManager(base_dir=sess_dir)
            self.assertEqual(stat.S_IMODE(s.base_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(s.scans_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(s.state_file.stat().st_mode), 0o600)

    def test_symlink_directory_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            link_dir = Path(tmp) / "link"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(ValueError):
                SessionManager(base_dir=link_dir)

    def test_stale_pid_resets_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s = SessionManager(base_dir=Path(tmp) / "sess")
            s.register_capture_pid(999999, "eth0", "port 53")
            self.assertFalse(s.is_capture_running())
            self.assertFalse(s.read_state()["capture_running"])
            self.assertFalse(s.pid_file.exists())

    def test_refuses_to_kill_non_tcpdump_process(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s = SessionManager(base_dir=Path(tmp) / "sess")
            # Manually spoof pid_file with our own Python process PID
            s.pid_file.write_text(str(os.getpid()), encoding="utf-8")
            self.assertFalse(s.stop_capture())
            self.assertFalse(s.pid_file.exists())

    def test_corrupt_state_json_recovers_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s = SessionManager(base_dir=Path(tmp) / "sess")
            s.state_file.write_text("{corrupted json", encoding="utf-8")
            state = s.read_state()
            self.assertIs(state["capture_running"], False)
            self.assertTrue((s.base_dir / "session_state.json.corrupt").exists())

    def test_path_traversal_neutralized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s = SessionManager(base_dir=Path(tmp) / "sess")
            xml_path = s.next_scan_xml_path("../../etc/passwd;rm -rf /")
            self.assertEqual(xml_path.parent.resolve(), s.scans_dir.resolve())
            self.assertNotIn("..", xml_path.name)

    def test_record_scan_blocks_outside_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s = SessionManager(base_dir=Path(tmp) / "sess")
            good_xml = s.next_scan_xml_path("127.0.0.1")
            good_xml.write_text("<nmaprun/>", encoding="utf-8")
            s.record_scan("127.0.0.1", good_xml, "port_scan")
            self.assertEqual(len(s.read_state()["scans"]), 1)

            outside_xml = Path(tmp) / "outside.xml"
            outside_xml.write_text("<nmaprun/>", encoding="utf-8")
            with self.assertRaises(ValueError):
                s.record_scan("127.0.0.1", outside_xml, "port_scan")


if __name__ == "__main__":
    unittest.main()
