import unittest

from netpeek.agent import parse_command


class AgentTranslationTests(unittest.TestCase):
    def test_tcpdump_start_and_stop(self) -> None:
        a1 = parse_command("start tcpdump")
        self.assertEqual(a1.intent, "start_tcpdump")
        self.assertEqual(a1.args, {"iface": "any", "bpf_filter": None, "packet_limit": 5000})
        self.assertFalse(a1.requires_confirmation)

        a2 = parse_command("start tcpdump on lo for dns limit 50")
        self.assertEqual(a2.args, {"iface": "lo", "bpf_filter": "port 53", "packet_limit": 50})

        a3 = parse_command("stop tcpdump")
        self.assertEqual(a3.intent, "stop_tcpdump")

    def test_tshark_filters_and_frame_inspect(self) -> None:
        a1 = parse_command("start wireshark")
        self.assertEqual(a1.intent, "tshark_filter")
        self.assertIsNone(a1.args["display_filter"])

        a2 = parse_command("show tcp for 192.168.1.10 excluding arp limit 25")
        self.assertEqual(a2.args["display_filter"], "tcp and ip.addr == 192.168.1.10 and not arp")
        self.assertEqual(a2.args["max_packets"], 25)
        self.assertFalse(a2.requires_confirmation)

        a3 = parse_command("inspect frame 12")
        self.assertEqual(a3.intent, "inspect_frame")
        self.assertEqual(a3.args["frame_number"], 12)

    def test_nmap_and_ncat_require_confirmation(self) -> None:
        d = parse_command("discover hosts 192.168.1.0/24")
        self.assertEqual(d.intent, "nmap_discover")
        self.assertTrue(d.requires_confirmation)

        s1 = parse_command("scan 127.0.0.1")
        self.assertEqual(s1.intent, "nmap_scan")
        self.assertIsNone(s1.args["ports"])
        self.assertTrue(s1.requires_confirmation)

        s2 = parse_command("scan ports 80,443 on 127.0.0.1")
        self.assertEqual(s2.args["ports"], "80,443")
        self.assertEqual(s2.args["target"], "127.0.0.1")

        n = parse_command("check port 80 on 127.0.0.1 timeout 5")
        self.assertEqual(n.intent, "ncat_check")
        self.assertEqual(n.args, {"host": "127.0.0.1", "port": 80, "timeout_sec": 5})
        self.assertTrue(n.requires_confirmation)

    def test_rejects_injection_wide_subnets_and_bad_syntax(self) -> None:
        bad_inputs = [
            "",
            "start tcpdump on eth0; id",
            "start tcpdump on eth0 for ip.addr == 127.0.0.1",
            "discover hosts 10.0.0.0/8",
            "scan 127.0.0.1 --script=vuln",
            "check port 80 on 127.0.0.1 -e /bin/sh",
            "check port 99999 on 127.0.0.1",
            "inspect frame 0",
            "a" * 350,
            "show dns\nrm -rf /",
        ]
        for bad in bad_inputs:
            with self.assertRaises(ValueError, msg=f"Failed to reject: {bad!r}"):
                parse_command(bad)


if __name__ == "__main__":
    unittest.main()
