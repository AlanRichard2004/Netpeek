import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netpeek.runners import (
    FORBIDDEN_NCAT_FLAGS,
    ToolRunners,
    validate_bpf_filter,
    validate_interface,
    validate_nmap_target,
    validate_port,
    validate_ports_spec,
)
from netpeek.session import SessionManager


class RunnersSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.session = SessionManager(base_dir=Path(self.tmp.name) / "sess")
        self.runners = ToolRunners(self.session)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_interface_blocks_injection_and_flags(self) -> None:
        self.assertEqual(validate_interface("eth0"), "eth0")
        for bad in ("-i", "eth0;id", "eth0 | ls", "$(whoami)", "a" * 20):
            with self.assertRaises(ValueError):
                validate_interface(bad)

    def test_bpf_blocks_shell_chars_and_display_filters(self) -> None:
        self.assertEqual(validate_bpf_filter("port 53 and host 127.0.0.1"), "port 53 and host 127.0.0.1")
        for bad in ("port 80; rm -rf /", "port 80 | cat", "$(id)", "ip.addr == 127.0.0.1", "tcp.port == 80", "-w /tmp/x"):
            with self.assertRaises(ValueError):
                validate_bpf_filter(bad)

    def test_nmap_target_blocks_wide_subnets_and_option_injection(self) -> None:
        self.assertEqual(validate_nmap_target("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_nmap_target("192.168.1.0/24"), "192.168.1.0/24")
        for bad in ("10.0.0.0/8", "192.168.0.0/16", "-iL", "--script=vuln", "127.0.0.1;id"):
            with self.assertRaises(ValueError):
                validate_nmap_target(bad)

    def test_port_and_ports_spec_validation(self) -> None:
        self.assertEqual(validate_port(443), 443)
        self.assertEqual(validate_ports_spec("80,443,8000-8080"), "80,443,8000-8080")
        for bad_port in (0, -1, 65536, True):
            with self.assertRaises(ValueError):
                validate_port(bad_port)
        for bad_spec in ("80-20", "80;id", "99999"):
            with self.assertRaises(ValueError):
                validate_ports_spec(bad_spec)

    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_tcpdump_command_enforces_numeric_unbuffered_and_cap(self, _mock_bin) -> None:
        res = self.runners.start_tcpdump(iface="lo", bpf_filter="port 53", packet_limit=100, dry_run=True)
        self.assertFalse(res.executed)
        self.assertIn("-nn", res.command)
        self.assertIn("-U", res.command)
        self.assertIn("-c", res.command)
        self.assertEqual(res.command[-2:], ["--", "port 53"])

    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_tshark_summary_and_frame_inspection_bounds(self, _mock_bin) -> None:
        res = self.runners.run_tshark_summary(display_filter="dns", max_packets=50, dry_run=True)
        self.assertIn("-r", res.command)
        self.assertIn("-Y", res.command)
        self.assertIn("-c", res.command)

        frame_res = self.runners.inspect_frame(12, dry_run=True)
        self.assertIn("frame.number == 12", frame_res.command)
        self.assertIn("-V", frame_res.command)

        with self.assertRaises(ValueError):
            self.runners.inspect_frame(0, dry_run=True)

    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_nmap_and_ncat_dry_run_enforce_boundaries(self, _mock_bin) -> None:
        nmap_res = self.runners.run_nmap("127.0.0.1", mode="service", ports="80,443", dry_run=True)
        self.assertIn("-oX", nmap_res.command)
        self.assertEqual(nmap_res.command[-2:], ["--", "127.0.0.1"])
        self.assertEqual(nmap_res.artifact_path.parent.resolve(), self.session.scans_dir.resolve())

        ncat_res = self.runners.run_ncat_check("127.0.0.1", 80, timeout_sec=3, dry_run=True)
        self.assertIn("-z", ncat_res.command)
        self.assertIn("-w", ncat_res.command)
        self.assertFalse(any(flag in FORBIDDEN_NCAT_FLAGS for flag in ncat_res.command))

        with self.assertRaises(ValueError):
            self.runners.run_ncat_check("127.0.0.1", 80, timeout_sec=30, dry_run=True)


    @patch("netpeek.runners.time.sleep", return_value=None)
    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_tcpdump_immediate_failure_raises_and_does_not_register_pid(self, _mock_bin, _mock_sleep) -> None:
        class DeadProc:
            pid = 42424
            returncode = 1
            def poll(self):
                return 1

        def fake_popen(cmd, **kwargs):
            kwargs["stderr"].write("tcpdump: lo: You don't have permission to capture on that device\n")
            kwargs["stderr"].flush()
            return DeadProc()

        with patch("netpeek.runners.subprocess.Popen", side_effect=fake_popen):
            with self.assertRaises(RuntimeError) as ctx:
                self.runners.start_tcpdump(iface="lo", packet_limit=10, dry_run=False)
        self.assertIn("--sudo", str(ctx.exception))
        self.assertFalse(self.session.is_capture_running())

    @patch("netpeek.runners._resolve_binary", side_effect=lambda name: f"/usr/bin/{name}")
    def test_nmap_reuses_preview_xml_path_and_blocks_outside_path(self, _mock_bin) -> None:
        preview = self.runners.run_nmap("127.0.0.1", mode="service", ports="8080", dry_run=True)
        rerun = self.runners.run_nmap("127.0.0.1", mode="service", ports="8080", xml_path=preview.artifact_path, dry_run=True)
        self.assertEqual(preview.artifact_path, rerun.artifact_path)

        outside = Path(self.tmp.name) / "escape.xml"
        with self.assertRaises(ValueError):
            self.runners.run_nmap("127.0.0.1", mode="service", xml_path=outside, dry_run=True)

if __name__ == "__main__":
    unittest.main()
