from __future__ import annotations

import os
import re
import sys

from netpeek.correlator import HostInfo

ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
CONTROL_OR_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)

ANSI_RESET = "\x1b[0m"
ANSI_STYLES: dict[str, str] = {
    "bold": "\x1b[1m",
    "dim": "\x1b[2m",
    "cyan": "\x1b[36m",
    "bold_cyan": "\x1b[1;36m",
    "green": "\x1b[32m",
    "yellow": "\x1b[33m",
    "bold_yellow": "\x1b[1;33m",
    "magenta": "\x1b[35m",
    "red": "\x1b[31m",
    "bold_red": "\x1b[1;31m",
    "blue": "\x1b[34m",
}

PROTOCOL_STYLES: dict[str, str] = {
    "DNS": "cyan",
    "MDNS": "cyan",
    "HTTP": "green",
    "TLS": "magenta",
    "TLSv1.2": "magenta",
    "TLSv1.3": "magenta",
    "SSH": "blue",
    "SSHv2": "blue",
    "ICMP": "yellow",
    "ICMPV6": "yellow",
    "ARP": "yellow",
}

HELP_TEXT = """NetPeek CLI — Supported Commands

  Live Capture (Wireshark-style terminal view):
    watch dns [limit <N>]                          (stream live DNS rows)
    sniff http on <iface> [limit <N>]              (stream live HTTP traffic)
    start a wireshark to catch a dns query         (natural live capture)
    listen on <iface> for <proto|bpf> [limit <N>]  (custom interface + filter)
    sudo on / sudo off                             (or prefix capture with 'sudo')

  Background Capture (tcpdump):
    start tcpdump [on <iface>] [for <proto|bpf>] [limit <N>]
    stop tcpdump

  Packet Analysis (saved capture.pcap via tshark):
    show [dns|http|https|ssh|tcp|udp|icmp|arp] [for <ip>] [excluding <proto>] [limit <N>]
    start wireshark                                (display saved capture table)
    inspect frame <number>                         (also: inspect packet <N>)

  Export & Handoff:
    export [<filter>] [for <ip>] [limit <N>] [in <nano|vim|vi|less>]
    export pcap [<filter>] [limit <N>]
    handoff pcap                                   (read-only Wireshark path)

  Active Discovery & Probes (confirmation required):
    discover hosts <ip-or-cidr>                    (also: ping sweep <cidr>)
    scan <ip-or-host> [ports <spec>]
    scan ports <spec> on <ip-or-host>
    check if port <port> is open on <host> [timeout <1-10>]

  Local Diagnostics & Dictionary (read-only):
    interfaces / routes / listening ports / arp table
    protocols                                      (list all 31 protocol shortcuts)

  Session:
    status
    clear session                                  (also: clear / reset)
    help
    exit / quit
"""


def supports_color() -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def style_text(text: str, style: str, color: bool = False) -> str:
    if not color or style not in ANSI_STYLES:
        return text
    return f"{ANSI_STYLES[style]}{text}{ANSI_RESET}"


def format_banner(color: bool = False) -> str:
    title = style_text("NetPeek CLI", "bold_cyan", color=color)
    sub = style_text("Interactive network capture & analysis", "dim", color=color)
    hint = style_text("Type 'help' for commands, 'sudo on' for live capture, 'exit' to quit.", "dim", color=color)
    return f"{title} — {sub}\n{hint}"


def format_prompt(use_sudo: bool = False, color: bool = False, readline_safe: bool = True) -> str:
    if not color:
        return "netpeek [sudo]> " if use_sudo else "netpeek> "
    s = "\x01" if readline_safe else ""
    e = "\x02" if readline_safe else ""
    base = f"{s}{ANSI_STYLES['bold_cyan']}{e}netpeek{s}{ANSI_RESET}{e}"
    if use_sudo:
        badge = f" {s}{ANSI_STYLES['bold_yellow']}{e}[sudo]{s}{ANSI_RESET}{e}"
        return f"{base}{badge}> "
    return f"{base}> "


def sanitize_terminal_text(text: str, single_line: bool = False) -> str:
    """Strips ANSI escapes, control bytes, and Unicode bidi spoofing overrides."""
    cleaned = ANSI_ESCAPE_RE.sub("", text)
    cleaned = CONTROL_OR_BIDI_RE.sub("", cleaned)
    if single_line:
        return " ".join(cleaned.replace("\r", " ").replace("\n", " ").replace("\t", " ").split())
    return cleaned


def format_table(headers: list[str], rows: list[list[str]], max_col_width: int = 52) -> str:
    """Formats sanitized text rows into a clean fixed-width ASCII table."""
    safe_headers = [sanitize_terminal_text(h, single_line=True) for h in headers]
    if not rows:
        return "(no rows)"

    safe_rows: list[list[str]] = []
    for row in rows:
        cleaned = []
        for idx in range(len(safe_headers)):
            cell = sanitize_terminal_text(row[idx] if idx < len(row) else "", single_line=True)
            if len(cell) > max_col_width:
                cell = cell[: max_col_width - 3] + "..."
            cleaned.append(cell)
        safe_rows.append(cleaned)

    widths = [len(h) for h in safe_headers]
    for row in safe_rows:
        for idx, cell in enumerate(row):
            if len(cell) > widths[idx]:
                widths[idx] = len(cell)

    header_line = " | ".join(h.ljust(widths[i]) for i, h in enumerate(safe_headers))
    sep_line = "-+-".join("-" * widths[i] for i in range(len(safe_headers)))
    body_lines = [
        " | ".join(cell.ljust(widths[i]) for i, cell in enumerate(row))
        for row in safe_rows
    ]
    return "\n".join([header_line, sep_line, *body_lines])


def format_hosts_summary(hosts: dict[str, HostInfo]) -> str:
    if not hosts:
        return "No scan results recorded in this session yet."
    rows: list[list[str]] = []
    for ip in sorted(hosts):
        info = hosts[ip]
        names = ", ".join(info.hostnames) if info.hostnames else "-"
        open_svcs = info.open_services()
        svcs = ", ".join(f"{s.port}/{s.protocol}({s.service})" for s in open_svcs) if open_svcs else "-"
        rows.append([info.ip, info.status, names, svcs])
    return format_table(["IP", "Status", "Hostnames", "Open Services"], rows, max_col_width=64)


PACKET_HEADER_LABELS: dict[str, str] = {
    "frame.number": "Frame",
    "frame.time_relative": "Time",
    "tcp.srcport": "TCP SrcPort",
    "tcp.dstport": "TCP DstPort",
    "udp.srcport": "UDP SrcPort",
    "udp.dstport": "UDP DstPort",
    "_ws.col.protocol": "Proto",
    "_ws.col.info": "Info",
    "scan_context": "Scan Context",
}


def format_packet_table(headers: list[str], rows: list[dict[str, str]], color: bool = False) -> str:
    """Formats tshark rows with readable headers, IPv4/IPv6 Src/Dst fallback, and optional TTY color."""
    display_headers: list[str] = []
    extractors: list[tuple[str, str]] = []
    seen_src = False
    seen_dst = False

    for col in headers:
        lower = col.lower()
        if lower in ("ip.src", "ipv6.src"):
            if not seen_src:
                display_headers.append("Src")
                extractors.append(("src", col))
                seen_src = True
            continue
        if lower in ("ip.dst", "ipv6.dst"):
            if not seen_dst:
                display_headers.append("Dst")
                extractors.append(("dst", col))
                seen_dst = True
            continue
        display_headers.append(PACKET_HEADER_LABELS.get(lower, col))
        extractors.append(("raw", col))

    table_rows: list[list[str]] = []
    protos: list[str] = []
    for row in rows:
        out_row: list[str] = []
        protos.append(row.get("_ws.col.protocol", "").strip().upper())
        for kind, col in extractors:
            if kind == "src":
                val = row.get("ip.src", "").strip() or row.get("ipv6.src", "").strip() or "-"
            elif kind == "dst":
                val = row.get("ip.dst", "").strip() or row.get("ipv6.dst", "").strip() or "-"
            else:
                val = row.get(col, "")
            out_row.append(val)
        table_rows.append(out_row)

    plain = format_table(display_headers, table_rows)
    if not color or plain == "(no rows)":
        return plain

    lines = plain.splitlines()
    styled = [
        style_text(lines[0], "bold_cyan", color=True),
        style_text(lines[1], "dim", color=True),
    ]
    for line, proto in zip(lines[2:], protos):
        p_style = PROTOCOL_STYLES.get(proto)
        styled.append(style_text(line, p_style, color=True) if p_style else line)
    return "\n".join(styled)


WIRESHARK_COLUMNS: tuple[tuple[str, int], ...] = (
    ("No.", 5),
    ("Time", 10),
    ("Source", 17),
    ("Destination", 17),
    ("Protocol", 9),
    ("Len", 5),
    ("Info", 64),
)


def _fit_col(value: str, width: int) -> str:
    clean = sanitize_terminal_text(value, single_line=True)
    if len(clean) > width:
        return clean[: width - 3] + "..."
    return clean.ljust(width)


def format_wireshark_header(color: bool = False) -> str:
    header = " | ".join(title.ljust(width) for title, width in WIRESHARK_COLUMNS)
    rule = "-+-".join("-" * width for _, width in WIRESHARK_COLUMNS)
    if not color:
        return f"{header}\n{rule}"
    return f"{style_text(header, 'bold_cyan', color=True)}\n{style_text(rule, 'dim', color=True)}"


def format_wireshark_row(row: dict[str, str], scan_note: str = "", color: bool = False) -> str:
    raw_time = row.get("frame.time_relative", "").strip()
    try:
        fmt_time = f"{float(raw_time):.6f}" if raw_time else "-"
    except ValueError:
        fmt_time = raw_time or "-"

    src = row.get("ip.src", "").strip() or row.get("ipv6.src", "").strip() or "-"
    dst = row.get("ip.dst", "").strip() or row.get("ipv6.dst", "").strip() or "-"
    proto = row.get("_ws.col.protocol", "").strip() or "-"
    length = row.get("frame.len", "").strip() or "-"
    info = row.get("_ws.col.info", "").strip() or "-"
    if scan_note:
        info = f"{info}  [{scan_note}]"

    values = (
        row.get("frame.number", "").strip() or "-",
        fmt_time,
        src,
        dst,
        proto,
        length,
        info,
    )
    line = " | ".join(_fit_col(val, width) for val, (_, width) in zip(values, WIRESHARK_COLUMNS))
    if not color:
        return line
    upper_info = info.upper()
    if "[RST" in upper_info or "REFUSED" in upper_info or "MALFORMED" in upper_info:
        return style_text(line, "red", color=True)
    p_style = PROTOCOL_STYLES.get(proto.upper())
    return style_text(line, p_style, color=True) if p_style else line
