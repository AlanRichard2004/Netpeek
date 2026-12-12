from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from netpeek.runners import (
    validate_bpf_filter,
    validate_display_filter,
    validate_editor,
    validate_host,
    validate_interface,
    validate_nmap_target,
    validate_port,
    validate_ports_spec,
)

MAX_INPUT_LEN = 300

# protocol -> (tcpdump BPF filter, tshark display filter, description)
PROTOCOL_DICTIONARY: dict[str, tuple[str, str, str]] = {
    "dns": ("port 53", "dns", "Domain Name System (TCP/UDP 53)"),
    "http": ("tcp port 80", "http", "Hypertext Transfer Protocol (TCP 80)"),
    "http-alt": ("tcp port 8080", "http", "Alternate HTTP / local dev (TCP 8080)"),
    "https": ("tcp port 443", "tls", "HTTPS / TLS encrypted web (TCP 443)"),
    "tls": ("tcp port 443", "tls", "Transport Layer Security (TCP 443)"),
    "quic": ("udp port 443", "quic", "HTTP/3 / QUIC transport (UDP 443)"),
    "ssh": ("tcp port 22", "ssh", "Secure Shell (TCP 22)"),
    "ftp": ("tcp port 21", "ftp", "File Transfer Protocol control (TCP 21)"),
    "telnet": ("tcp port 23", "telnet", "Telnet cleartext remote login (TCP 23)"),
    "smtp": ("tcp port 25", "smtp", "Simple Mail Transfer Protocol (TCP 25)"),
    "imap": ("tcp port 143", "imap", "Internet Message Access Protocol (TCP 143)"),
    "pop3": ("tcp port 110", "pop", "Post Office Protocol v3 (TCP 110)"),
    "dhcp": ("udp port 67 or udp port 68", "dhcp", "Dynamic Host Configuration (UDP 67/68)"),
    "ntp": ("udp port 123", "ntp", "Network Time Protocol (UDP 123)"),
    "snmp": ("udp port 161 or udp port 162", "snmp", "Simple Network Management (UDP 161/162)"),
    "mdns": ("udp port 5353", "mdns", "Multicast DNS LAN discovery (UDP 5353)"),
    "smb": ("tcp port 445", "smb2", "SMB/CIFS Windows file sharing (TCP 445)"),
    "rdp": ("tcp port 3389", "rdp", "Remote Desktop Protocol (TCP 3389)"),
    "ldap": ("tcp port 389", "ldap", "Lightweight Directory Access (TCP 389)"),
    "syslog": ("udp port 514", "syslog", "Syslog event forwarding (UDP 514)"),
    "mysql": ("tcp port 3306", "mysql", "MySQL database traffic (TCP 3306)"),
    "postgres": ("tcp port 5432", "pgsql", "PostgreSQL database traffic (TCP 5432)"),
    "redis": ("tcp port 6379", "resp", "Redis in-memory store (TCP 6379)"),
    "tcp": ("tcp", "tcp", "All TCP segments"),
    "udp": ("udp", "udp", "All UDP datagrams"),
    "icmp": ("icmp", "icmp", "ICMPv4 echo/control messages"),
    "icmpv6": ("icmp6", "icmpv6", "ICMPv6 neighbor/echo messages"),
    "ping": ("icmp", "icmp", "Ping / ICMPv4 echo alias"),
    "arp": ("arp", "arp", "Address Resolution Protocol (L2/L3)"),
    "ipv4": ("ip", "ip", "All IPv4 packets"),
    "ipv6": ("ip6", "ipv6", "All IPv6 packets"),
}

BPF_SHORTCUTS: dict[str, str] = {k: v[0] for k, v in PROTOCOL_DICTIONARY.items()}
DISPLAY_SHORTCUTS: dict[str, str] = {k: v[1] for k, v in PROTOCOL_DICTIONARY.items()}

CAPTURE_FILLER_RE = re.compile(
    r"\b(?:a|an|the|some|all|live|query|queries|traffic|packets?|frames?|requests?|responses?)\b",
    flags=re.IGNORECASE,
)


@dataclass(frozen=True)
class ParsedAction:
    intent: str
    tool: str | None
    args: dict[str, Any]
    requires_confirmation: bool
    summary: str
    use_sudo: bool = False


def _translate_bpf(raw_filter: str) -> str:
    cleaned = raw_filter.strip()
    lowered = cleaned.lower()
    if lowered in BPF_SHORTCUTS:
        return BPF_SHORTCUTS[lowered]
    simplified = " ".join(CAPTURE_FILLER_RE.sub("", lowered).split())
    if simplified in BPF_SHORTCUTS:
        return BPF_SHORTCUTS[simplified]
    valid = validate_bpf_filter(cleaned)
    if valid is None:
        raise ValueError("BPF filter cannot be empty.")
    return valid


def _translate_display_atom(token: str) -> str:
    lowered = token.strip().lower()
    if lowered in DISPLAY_SHORTCUTS:
        return DISPLAY_SHORTCUTS[lowered]
    valid = validate_display_filter(token)
    if valid is None:
        raise ValueError("Display filter cannot be empty.")
    return valid


def _ip_display_clause(raw_ip: str) -> str:
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
    except ValueError as exc:
        raise ValueError(f"Expected a valid IPv4 or IPv6 address for packet filtering, got: {raw_ip!r}") from exc
    field = "ipv6.addr" if addr.version == 6 else "ip.addr"
    return f"{field} == {addr}"


def _parse_capture_options(rest: str, default_limit: int) -> tuple[str, str | None, int]:
    iface = "any"
    bpf_filter: str | None = None
    packet_limit = default_limit

    m_limit = re.search(r"\b(?:limit|count)\s+(\S+)$", rest, flags=re.IGNORECASE)
    if m_limit:
        raw_limit = m_limit.group(1)
        if not raw_limit.isdigit():
            raise ValueError(f"Capture packet limit must be a positive integer, got: {raw_limit!r}")
        packet_limit = int(raw_limit)
        if not (1 <= packet_limit <= 100000):
            raise ValueError("Capture packet limit must be between 1 and 100000.")
        rest = rest[: m_limit.start()].strip()

    m_on = re.search(r"(?:^|\s)on\s+(\S+)", rest, flags=re.IGNORECASE)
    if m_on:
        iface = validate_interface(m_on.group(1))
        rest = f"{rest[: m_on.start()].strip()} {rest[m_on.end() :].strip()}".strip()
        if re.search(r"(?:^|\s)on\s+\S+", rest, flags=re.IGNORECASE):
            raise ValueError("Specify only one capture interface ('on <iface>').")

    rest = re.sub(r"^(?:for|to\s+catch|catch)\s+", "", rest, flags=re.IGNORECASE).strip()

    if rest:
        bpf_filter = _translate_bpf(rest)

    return iface, bpf_filter, packet_limit


def _parse_tshark_filter_clause(
    rest: str,
    default_limit: int = 200,
    max_limit: int = 5000,
) -> tuple[str | None, int]:
    max_packets = default_limit
    clauses: list[str] = []
    excluded_clause: str | None = None
    host_clause: str | None = None
    seen_limit = False

    while True:
        m_limit = re.search(r"\blimit\s+(\S+)$", rest, flags=re.IGNORECASE)
        if m_limit and not seen_limit:
            raw_limit = m_limit.group(1)
            if not raw_limit.isdigit() or not (1 <= int(raw_limit) <= max_limit):
                raise ValueError(f"Packet limit must be an integer between 1 and {max_limit}.")
            max_packets = int(raw_limit)
            seen_limit = True
            rest = rest[: m_limit.start()].strip()
            continue

        m_excl = re.search(r"\b(?:excluding|without)\s+(\S+)$", rest, flags=re.IGNORECASE)
        if m_excl and excluded_clause is None:
            excluded_clause = f"not {_translate_display_atom(m_excl.group(1))}"
            rest = rest[: m_excl.start()].strip()
            continue

        m_host = re.search(r"\bfor\s+(\S+)$", rest, flags=re.IGNORECASE)
        if m_host and host_clause is None:
            host_clause = _ip_display_clause(m_host.group(1))
            rest = rest[: m_host.start()].strip()
            continue
        break

    cleaned_base = re.sub(
        r"\b(?:packets?|frames?|queries|query|traffic|requests?|responses?)\b",
        "",
        rest,
        flags=re.IGNORECASE,
    ).strip()
    cleaned_base = " ".join(cleaned_base.split())
    if cleaned_base:
        clauses.append(_translate_display_atom(cleaned_base))
    if host_clause:
        clauses.append(host_clause)
    if excluded_clause:
        clauses.append(excluded_clause)

    display_filter = validate_display_filter(" and ".join(clauses)) if clauses else None
    return display_filter, max_packets


def parse_command(raw_text: str) -> ParsedAction:
    """Deterministically maps simple English input into a validated structured action."""
    if not isinstance(raw_text, str):
        raise ValueError("Command must be a string.")
    if len(raw_text) > MAX_INPUT_LEN:
        raise ValueError(f"Command exceeds {MAX_INPUT_LEN}-character safety limit.")
    if any(ch in raw_text for ch in ("\x00", "\n", "\r")):
        raise ValueError("Command contains forbidden control characters.")

    text = " ".join(raw_text.strip().split())
    if not text:
        raise ValueError("Empty command. Type 'help' to see supported phrases.")

    lowered = text.lower()

    # --- In-prompt sudo controls ---
    if lowered in ("sudo on", "enable sudo", "netpeek --sudo"):
        return ParsedAction("set_sudo", None, {"enabled": True}, False, "Enable --sudo capture mode.")
    if lowered in ("sudo off", "disable sudo"):
        return ParsedAction("set_sudo", None, {"enabled": False}, False, "Disable --sudo capture mode.")

    sudo_prefix = False
    if lowered.startswith("sudo "):
        sudo_prefix = True
        text = text[5:].strip()
        lowered = text.lower()
        if not text:
            raise ValueError("Specify a capture command after 'sudo', or run 'sudo on'.")

    def _reject_sudo_for_non_capture() -> None:
        if sudo_prefix:
            raise ValueError(
                "Least-privilege guard: 'sudo' is only allowed for live capture commands (tcpdump / live wireshark)."
            )

    # --- Built-in session / CLI controls ---
    if lowered in ("help", "?"):
        _reject_sudo_for_non_capture()
        return ParsedAction("help", None, {}, False, "Show supported simple English commands.")
    if lowered in ("protocols", "protocol list", "dict", "dictionary", "show protocols"):
        _reject_sudo_for_non_capture()
        return ParsedAction("show_protocols", None, {}, False, "Show supported protocol and service filter shortcuts.")
    if lowered in ("status", "session status"):
        _reject_sudo_for_non_capture()
        return ParsedAction("status", None, {}, False, "Show active capture state and recorded scans.")
    if lowered in ("clear session", "reset session", "clear", "reset"):
        _reject_sudo_for_non_capture()
        return ParsedAction(
            "clear_session",
            None,
            {},
            True,
            "Delete session capture, scans, and exports and reset state.",
        )
    if lowered in ("exit", "quit"):
        _reject_sudo_for_non_capture()
        return ParsedAction("exit", None, {}, False, "Exit netpeek-cli cleanly.")

    # --- 1. tcpdump: stop ---
    if lowered in ("stop tcpdump", "stop capture"):
        return ParsedAction(
            "stop_tcpdump",
            "tcpdump",
            {},
            False,
            "Stop active tcpdump capture cleanly.",
            use_sudo=sudo_prefix,
        )

    # --- 2. Live Wireshark-style capture (tcpdump -> unprivileged tshark stream) ---
    m_live_ws = re.match(
        r"^(?:(?:start|open)\s+(?:a\s+)?wireshark\s+(?:live\b|to\s+catch\b|catch\b|on\b|for\b)|(?:live\s+wireshark|wireshark\s+live|live\s+capture|show\s+live|watch|sniff|monitor|listen)\b)(.*)$",
        text,
        flags=re.IGNORECASE,
    )
    if m_live_ws:
        raw_rest = m_live_ws.group(0)
        raw_rest = re.sub(
            r"^(?:(?:start|open)\s+(?:a\s+)?wireshark\s+(?:live\s+)?|(?:live\s+wireshark|wireshark\s+live|live\s+capture|show\s+live|watch|sniff|monitor|listen)\s*)",
            "",
            raw_rest,
            flags=re.IGNORECASE,
        ).strip()
        iface, bpf_filter, packet_limit = _parse_capture_options(raw_rest, default_limit=50)
        return ParsedAction(
            intent="live_wireshark",
            tool="tshark",
            args={"iface": iface, "bpf_filter": bpf_filter, "packet_limit": packet_limit},
            requires_confirmation=False,
            summary=f"Live Wireshark-style capture on {iface}"
            + (f" with BPF '{bpf_filter}'" if bpf_filter else ""),
            use_sudo=sudo_prefix,
        )

    # --- 3. tcpdump: background capture ---
    m_start = re.match(r"^(?:start\s+(?:tcpdump|capture)|capture)(?:\s+(.*))?$", text, flags=re.IGNORECASE)
    if m_start:
        rest = (m_start.group(1) or "").strip()
        iface, bpf_filter, packet_limit = _parse_capture_options(rest, default_limit=5000)
        return ParsedAction(
            intent="start_tcpdump",
            tool="tcpdump",
            args={"iface": iface, "bpf_filter": bpf_filter, "packet_limit": packet_limit},
            requires_confirmation=False,
            summary=f"Start tcpdump on {iface}" + (f" with BPF '{bpf_filter}'" if bpf_filter else ""),
            use_sudo=sudo_prefix,
        )

    _reject_sudo_for_non_capture()

    # --- 4. Lightweight local read-only network diagnostics (hardcoded shell=False) ---
    if lowered in ("interfaces", "show interfaces", "list interfaces", "ip addr", "my ip"):
        return ParsedAction("local_netinfo", "ip", {"kind": "interfaces"}, False, "List local network interfaces and IPs.")
    if lowered in ("routes", "show routes", "routing table", "ip route", "gateway"):
        return ParsedAction("local_netinfo", "ip", {"kind": "routes"}, False, "Display local IP routing table.")
    if lowered in ("sockets", "show sockets", "listening", "listening ports", "open ports", "ss"):
        return ParsedAction("local_netinfo", "ss", {"kind": "sockets"}, False, "List local listening TCP/UDP sockets.")
    if lowered in ("neighbors", "show neighbors", "arp table", "show arp table", "ip neigh"):
        return ParsedAction("local_netinfo", "ip", {"kind": "neighbors"}, False, "Show local ARP / neighbor cache.")

    # --- 5. tshark: inspect single frame ---
    m_frame = re.match(
        r"^(?:inspect|show|open|details\s+(?:of|for))\s+(?:frame|packet)\s+(\S+)$",
        text,
        flags=re.IGNORECASE,
    )
    if m_frame:
        raw_num = m_frame.group(1)
        if not raw_num.isdigit() or int(raw_num) < 1:
            raise ValueError(f"Frame number must be a positive integer, got: {raw_num!r}")
        frame_num = int(raw_num)
        return ParsedAction(
            intent="inspect_frame",
            tool="tshark",
            args={"frame_number": frame_num},
            requires_confirmation=False,
            summary=f"Decode full protocol layers for frame {frame_num}.",
        )

    # --- 6. Export filtered text report / pcap slice / pcap handoff ---
    if lowered in ("handoff pcap", "open pcap", "open capture", "pcap path"):
        return ParsedAction(
            intent="handoff_pcap",
            tool="tshark",
            args={},
            requires_confirmation=False,
            summary="Display read-only capture.pcap path for Wireshark handoff.",
        )

    m_export_pcap = re.match(r"^export\s+pcap(?:\s+(.*))?$", text, flags=re.IGNORECASE)
    if m_export_pcap:
        rest = (m_export_pcap.group(1) or "").strip()
        if re.search(r"\bin\s+\S+", rest, flags=re.IGNORECASE):
            raise ValueError(
                "Binary .pcap slices cannot be opened in a text editor; use 'handoff pcap' for Wireshark or 'export <filter> in nano' for text."
            )
        display_filter, max_packets = _parse_tshark_filter_clause(rest, default_limit=5000, max_limit=100000)
        return ParsedAction(
            intent="export_pcap",
            tool="tshark",
            args={"display_filter": display_filter, "max_packets": max_packets},
            requires_confirmation=False,
            summary="Export filtered pcap slice" + (f" matching '{display_filter}'" if display_filter else ""),
        )

    m_export = re.match(r"^export(?:\s+(.*))?$", text, flags=re.IGNORECASE)
    if m_export:
        rest = (m_export.group(1) or "").strip()
        editor: str | None = None
        m_editor = re.search(r"\bin\s+(\S+)(?:\s+(.*))?$", rest, flags=re.IGNORECASE)
        if m_editor:
            editor = validate_editor(m_editor.group(1))
            trailing = (m_editor.group(2) or "").strip()
            rest = f"{rest[: m_editor.start()].strip()} {trailing}".strip()

        display_filter, max_packets = _parse_tshark_filter_clause(rest, default_limit=200, max_limit=5000)
        return ParsedAction(
            intent="export_text",
            tool="tshark",
            args={"display_filter": display_filter, "max_packets": max_packets, "editor": editor},
            requires_confirmation=False,
            summary="Export filtered tshark table to session text file"
            + (f" and open in {editor}" if editor else ""),
        )

    # --- 7. tshark / Wireshark-style offline filtering ---
    m_tshark = re.match(r"^(?:start\s+wireshark|show|filter)(?:\s+(.*))?$", text, flags=re.IGNORECASE)
    if m_tshark:
        rest = (m_tshark.group(1) or "").strip()
        display_filter, max_packets = _parse_tshark_filter_clause(rest, default_limit=200, max_limit=5000)
        return ParsedAction(
            intent="tshark_filter",
            tool="tshark",
            args={"display_filter": display_filter, "max_packets": max_packets},
            requires_confirmation=False,
            summary="Show captured packets" + (f" matching '{display_filter}'" if display_filter else ""),
        )

    # --- 8. nmap: host discovery ---
    m_discover = re.match(
        r"^(?:(?:discover|find)\s+(?:hosts|devices)(?:\s+on)?|ping\s+sweep)\s+(\S+)$",
        text,
        flags=re.IGNORECASE,
    )
    if m_discover:
        target = validate_nmap_target(m_discover.group(1))
        return ParsedAction(
            intent="nmap_discover",
            tool="nmap",
            args={"target": target, "mode": "discover"},
            requires_confirmation=True,
            summary=f"Discover live hosts on {target} with nmap.",
        )

    # --- 9. nmap: port & service scan ---
    m_scan_ports_first = re.match(r"^scan\s+ports?\s+(\S+)\s+on\s+(\S+)$", text, flags=re.IGNORECASE)
    if m_scan_ports_first:
        ports = validate_ports_spec(m_scan_ports_first.group(1))
        target = validate_nmap_target(m_scan_ports_first.group(2))
        return ParsedAction(
            intent="nmap_scan",
            tool="nmap",
            args={"target": target, "mode": "service", "ports": ports},
            requires_confirmation=True,
            summary=f"Scan ports {ports} on {target} with nmap.",
        )

    m_scan_target_first = re.match(r"^scan\s+(\S+)(?:\s+ports?\s+(\S+))?$", text, flags=re.IGNORECASE)
    if m_scan_target_first:
        raw_target = m_scan_target_first.group(1)
        if raw_target.lower() in ("port", "ports", "host", "hosts"):
            raise ValueError("Missing scan target. Use 'scan <ip-or-host>' or 'scan ports <list> on <ip-or-host>'.")
        target = validate_nmap_target(raw_target)
        ports = validate_ports_spec(m_scan_target_first.group(2)) if m_scan_target_first.group(2) else None
        return ParsedAction(
            intent="nmap_scan",
            tool="nmap",
            args={"target": target, "mode": "service", "ports": ports},
            requires_confirmation=True,
            summary=f"Scan {target}" + (f" on ports {ports}" if ports else " (top 100 ports)") + " with nmap.",
        )

    # --- 10. ncat: targeted port reachability check ---
    m_ncat_phrase = re.match(
        r"^(?:(?:check|test)(?:\s+if)?|is)\s+port\s+(\S+)(?:\s+(?:is\s+)?open)?\s+on\s+(\S+)(?:\s+timeout\s+(\S+))?$",
        text,
        flags=re.IGNORECASE,
    )
    m_ncat_short = re.match(r"^ncat\s+(\S+)\s+(\S+)(?:\s+timeout\s+(\S+))?$", text, flags=re.IGNORECASE)
    if m_ncat_phrase or m_ncat_short:
        if m_ncat_phrase:
            raw_port, raw_host, raw_timeout = m_ncat_phrase.groups()
        else:
            raw_host, raw_port, raw_timeout = m_ncat_short.groups()

        if not raw_port.isdigit():
            raise ValueError(f"Port must be an integer between 1 and 65535, got: {raw_port!r}")
        port = validate_port(int(raw_port))
        host = validate_host(raw_host)

        timeout_sec = 3
        if raw_timeout is not None:
            if not raw_timeout.isdigit() or not (1 <= int(raw_timeout) <= 10):
                raise ValueError("ncat timeout must be an integer between 1 and 10 seconds.")
            timeout_sec = int(raw_timeout)

        return ParsedAction(
            intent="ncat_check",
            tool="ncat",
            args={"host": host, "port": port, "timeout_sec": timeout_sec},
            requires_confirmation=True,
            summary=f"Check reachability of {host}:{port} with ncat (timeout {timeout_sec}s).",
        )

    raise ValueError("Unrecognized command. Type 'help' to see supported simple English phrases.")
