from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from netpeek.session import SessionManager

MAX_XML_BYTES = 10 * 1024 * 1024  # 10 MB safety cap
ENTITY_RE = re.compile(rb"<!\s*entity\b", flags=re.IGNORECASE)
DOCTYPE_RE = re.compile(rb"<!\s*doctype\b([^>]*)>", flags=re.IGNORECASE)


@dataclass(frozen=True)
class ServiceInfo:
    protocol: str
    port: int
    state: str
    service: str
    product: str = ""
    version: str = ""

    def short_label(self) -> str:
        name = self.service or "unknown"
        return f"{self.port}/{self.protocol}({name})"


@dataclass(frozen=True)
class HostInfo:
    ip: str
    status: str
    hostnames: tuple[str, ...]
    services: tuple[ServiceInfo, ...]

    def open_services(self) -> list[ServiceInfo]:
        return [svc for svc in self.services if svc.state == "open"]

    def summary_tag(self, max_items: int = 3) -> str:
        open_svcs = self.open_services()
        if not open_svcs:
            return f"{self.ip}: {self.status}"
        shown = ", ".join(svc.short_label() for svc in open_svcs[:max_items])
        if len(open_svcs) > max_items:
            shown += f" +{len(open_svcs) - max_items}"
        return f"{self.ip}: {shown}"


def _validate_safe_xml_bytes(raw: bytes) -> None:
    if len(raw) > MAX_XML_BYTES:
        raise ValueError(f"XML file exceeds {MAX_XML_BYTES // (1024 * 1024)} MB safety limit.")
    if ENTITY_RE.search(raw):
        raise ValueError("Security error: XML entity declarations are forbidden.")
    for match in DOCTYPE_RE.finditer(raw):
        body = match.group(1).strip().lower()
        if body != b"nmaprun" or b"[" in body or b"system" in body or b"public" in body:
            raise ValueError("Security error: unexpected or external XML DOCTYPE rejected.")


def parse_nmap_xml(xml_path: Path) -> dict[str, HostInfo]:
    """Safely parses an nmap -oX XML file into a mapping of IP -> HostInfo."""
    if xml_path.is_symlink():
        raise ValueError(f"Security error: refusing to read symlinked XML file '{xml_path}'.")
    raw = xml_path.read_bytes()
    _validate_safe_xml_bytes(raw)

    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed nmap XML file '{xml_path}': {exc}") from exc

    hosts: dict[str, HostInfo] = {}
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        status = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"

        ip_addr: str | None = None
        for addr_el in host_el.findall("address"):
            if addr_el.attrib.get("addrtype") in ("ipv4", "ipv6"):
                ip_addr = addr_el.attrib.get("addr")
                break
        if not ip_addr:
            continue

        names = tuple(
            hn.attrib["name"]
            for hn in host_el.findall("./hostnames/hostname")
            if hn.attrib.get("name")
        )

        services: list[ServiceInfo] = []
        for port_el in host_el.findall("./ports/port"):
            proto = port_el.attrib.get("protocol", "tcp")
            port_str = port_el.attrib.get("portid", "")
            if not port_str.isdigit():
                continue
            state_el = port_el.find("state")
            state = state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"
            svc_el = port_el.find("service")
            svc_name = svc_el.attrib.get("name", "") if svc_el is not None else ""
            product = svc_el.attrib.get("product", "") if svc_el is not None else ""
            version = svc_el.attrib.get("version", "") if svc_el is not None else ""
            services.append(
                ServiceInfo(
                    protocol=proto,
                    port=int(port_str),
                    state=state,
                    service=svc_name,
                    product=product,
                    version=version,
                )
            )

        hosts[ip_addr] = HostInfo(
            ip=ip_addr,
            status=status,
            hostnames=names,
            services=tuple(services),
        )

    return hosts


def load_session_hosts(session: SessionManager) -> dict[str, HostInfo]:
    """Loads and merges all valid nmap XML scan files recorded in the active session."""
    merged: dict[str, HostInfo] = {}
    scans_root = session.scans_dir.resolve()
    for entry in session.read_state().get("scans", []):
        raw_path = entry.get("xml_path")
        if not raw_path:
            continue
        xml_path = Path(raw_path)
        if xml_path.is_symlink() or not xml_path.exists():
            continue
        if not xml_path.resolve().is_relative_to(scans_root):
            continue
        try:
            parsed = parse_nmap_xml(xml_path)
        except (ValueError, OSError):
            continue
        for ip, info in parsed.items():
            if ip not in merged:
                merged[ip] = info
                continue
            prev = merged[ip]
            status = "up" if (prev.status == "up" or info.status == "up") else info.status
            names = tuple(dict.fromkeys([*prev.hostnames, *info.hostnames]))
            svc_map = {(s.protocol, s.port): s for s in prev.services}
            for s in info.services:
                svc_map[(s.protocol, s.port)] = s
            merged[ip] = HostInfo(ip=ip, status=status, hostnames=names, services=tuple(svc_map.values()))
    return merged


def parse_tshark_tsv(tsv_output: str) -> tuple[list[str], list[dict[str, str]]]:
    """Parses tshark -T fields -E header=y -E separator=\\t output into headers and row dicts."""
    lines = [line for line in tsv_output.splitlines() if line.strip()]
    if not lines:
        return [], []
    headers = lines[0].split("\t")
    rows: list[dict[str, str]] = []
    for line in lines[1:]:
        values = line.split("\t", len(headers) - 1)
        padded = values + [""] * max(0, len(headers) - len(values))
        rows.append(dict(zip(headers, padded)))
    return headers, rows


def correlate_packets(rows: list[dict[str, str]], hosts: dict[str, HostInfo]) -> list[dict[str, str]]:
    """Annotates tshark packet rows with matching nmap scan context by IP address."""
    enriched: list[dict[str, str]] = []
    for row in rows:
        item = dict(row)
        matches: list[str] = []
        seen_ips: set[str] = set()
        for key in ("ip.src", "ip.dst", "ipv6.src", "ipv6.dst"):
            ip = item.get(key, "").strip()
            if ip and ip not in seen_ips and ip in hosts:
                seen_ips.add(ip)
                matches.append(hosts[ip].summary_tag())
        item["scan_context"] = " | ".join(matches) if matches else "-"
        enriched.append(item)
    return enriched
