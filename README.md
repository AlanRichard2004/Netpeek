# NetPeek CLI (`v1.0.0`)

[![CI & Security Audit](https://github.com/AlanRichard2004/Netpeek/actions/workflows/ci.yml/badge.svg)](https://github.com/AlanRichard2004/Netpeek/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A zero-dependency, local-first network analysis CLI that orchestrates `tcpdump`, `tshark`, `nmap`, and `ncat` inside an isolated session—translating plain English phrases into validated, transparent commands with a live Wireshark-style terminal view and automatic IP-to-scan correlation.

> **Release Status (`v1.0.0`):** Core architecture, security boundaries, and 59 automated tests are stable for daily lab, study, and triage workflows. This is an early v1.0 release with a deterministic rule-based parser (not an LLM) and known scope limits documented under [Known Limitations & Roadmap](#known-limitations--roadmap).
>
> **Authorized Use Only:** Active host discovery (`nmap`) and port reachability checks (`ncat`) require explicit interactive confirmation and must only be executed against networks and systems you own or have written authorization to test.

---

## Table of Contents

1. [Why NetPeek CLI?](#why-netpeek-cli)
2. [Architecture & Data Flow](#architecture--data-flow)
3. [Requirements](#requirements)
4. [Installation](#installation)
5. [End-to-End Usage Examples](#end-to-end-usage-examples)
6. [Complete Command Reference](#complete-command-reference)
7. [31-Protocol Filter Dictionary](#31-protocol-filter-dictionary)
8. [Security Model & CWE Mitigations](#security-model--cwe-mitigations)
9. [Known Limitations & Roadmap](#known-limitations--roadmap)
10. [Troubleshooting](#troubleshooting)
11. [Testing & Security Verification](#testing--security-verification)

---

## Why NetPeek CLI?

Packet triage and lab testing normally force you to juggle incompatible syntax across four separate tools (`tcpdump` BPF filters, `tshark` display filters, `nmap -oX` XML outputs, and `ncat -z` checks) while remembering privilege flags and file paths.

NetPeek CLI solves this without hiding the real tools:
* **Zero third-party Python dependencies:** 100% Python standard library—zero `pip` supply-chain surface, zero background servers, and zero outbound Python network calls.
* **Transparent command previews:** Prints the exact underlying command before execution so students and analysts learn native flags rather than treating the tool as a black box.
* **Least-privilege separation:** Only `tcpdump` ever runs with `sudo` (and immediately drops root via `-Z <user>`). `tshark`, XML parsing, exports, and local diagnostics always run unprivileged.
* **Live Wireshark-style terminal UI:** Streams live packets in aligned `No. | Time | Source | Destination | Protocol | Len | Info` columns with TTY-only protocol colors (respecting `NO_COLOR`) while saving `capture.pcap` atomically.
* **Automatic scan correlation:** Merges Nmap XML scans from your session and annotates both live and offline packet tables with discovered open services.

---

## Architecture & Data Flow

| Module | Responsibility | Security & Integrity Role |
| :--- | :--- | :--- |
| `bin/netpeek` | Portable repo-relative launcher | Runs offline with zero `pip` or hardcoded paths |
| `src/netpeek/agent.py` | Offline rule-based phrase parser | Maps natural English + 31 protocol shortcuts into typed actions; separates BPF from display-filter syntax |
| `src/netpeek/runners.py` | Subprocess wrappers & validators | Enforces `shell=False`, trusted executable resolution, input allowlists, privilege drop (`-Z`), and live `tcpdump` -> `tshark` streaming |
| `src/netpeek/session.py` | Isolated `~/.netpeek_session/` manager | Locks directory to `0700` and artifacts to `0600`; atomic JSON state; cross-POSIX `/proc` + `ps` PID verification |
| `src/netpeek/correlator.py` | Nmap XML parser & packet joiner | Blocks symlinks, files over 10 MB, `<!ENTITY`, and external `<!DOCTYPE`; merges multi-scan host profiles |
| `src/netpeek/ui.py` | Sanitizer & terminal formatter | Strips ANSI, control chars, and Unicode bidi overrides; formats IPv4/IPv6 tables and TTY-only colors |
| `src/netpeek/cli.py` | Interactive REPL & dispatcher | `readline` history, non-sticky `sudo` prefix vs. `sudo on`, command previews, and `y/N` confirmation gates |

**Live Capture Pipeline (Least Privilege):**
1. `tcpdump` captures raw frames (`-nn -U -w -`) and drops privileges (`-Z <user>`).
2. Python tees the byte stream simultaneously into an exclusive `0600` temp file (`.capture.<nonce>.tmp`) and into an **unprivileged** `tshark -l -n -r -` process.
3. On completion or `Ctrl+C`, `capture.pcap` is atomically replaced only if bytes were captured—preserving prior captures if a capture fails.

---

## Requirements

* **OS:** Linux, WSL 2 (Ubuntu recommended), or macOS *(Windows users: run inside WSL 2)*
* **Python:** 3.11 or newer
* **System Tools:** `tcpdump`, `tshark`, `nmap`, `ncat`
* **Optional Local Diagnostic Tools:** `ip` (or `ifconfig`), `ss` (or `netstat`), `arp`

Ubuntu / Debian / WSL 2 quick install:
```bash
sudo apt update && sudo apt install -y tcpdump tshark nmap ncat iproute2
```

---

## Installation

### Option A: Zero-`pip` Portable Launcher (Works Offline, Any Shell)
```bash
git clone https://github.com/AlanRichard2004/Netpeek.git
cd Netpeek
chmod +x bin/netpeek   # required if downloaded as ZIP or uploaded via GitHub web UI
./bin/netpeek -c status

# Optional: install globally into ~/.local/bin
mkdir -p ~/.local/bin
ln -sf "$(pwd)/bin/netpeek" ~/.local/bin/netpeek
```

### Option B: Global Install via `pipx`
```bash
pipx install .
```

### Option C: Local Virtual Environment (`venv`)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Launch interactive mode:
```bash
netpeek            # unprivileged mode (use 'sudo <capture>' or 'sudo on' anytime)
netpeek --sudo     # starts with persistent sudo capture mode enabled
netpeek -c status  # single-command non-interactive execution
```

---

## End-to-End Usage Examples

### Example 1: Live Wireshark-Style DNS Capture

Open **Terminal 1** and start a live DNS capture (one-off `sudo` elevates only this capture):
```text
$ netpeek
NetPeek CLI — Interactive network capture & analysis
Type 'help' for commands, 'sudo on' for live capture, 'exit' to quit.
netpeek> sudo start a wireshark to catch a dns query
Capture : /usr/bin/sudo -n /usr/bin/tcpdump -Z alice -nn -U -i any -c 50 -w - -- 'port 53'
Display : /usr/bin/tshark -l -n -r - -T fields -E separator=/t -e frame.number -e frame.time_relative -e ip.src -e ipv6.src -e ip.dst -e ipv6.dst -e _ws.col.Protocol -e frame.len -e _ws.col.Info
[sudo] password for alice:
Streaming live packets (press Ctrl+C to stop)...

No.   | Time       | Source            | Destination       | Protocol  | Len   | Info
------+------------+-------------------+-------------------+-----------+-------+-----------------------------------------------------------------
1     | 0.000000   | 10.255.255.254    | 10.255.255.254    | DNS       | 77    | Standard query 0x6b7e A example.com
2     | 0.025971   | 10.255.255.254    | 10.255.255.254    | DNS       | 109   | Standard query response 0x6b7e A example.com A 172.66.147.243...
^C
Live capture stopped (2 packet(s)). Saved to /home/alice/.netpeek_session/capture.pcap
```

In **Terminal 2** (while Terminal 1 is listening):
```bash
nslookup example.com
```

Shorthand equivalents that produce the exact same live stream:
```text
netpeek> sudo watch dns limit 20
netpeek> sudo sniff http traffic on lo
netpeek> sudo listen on eth0 for ssh
```

---

### Example 2: Background Capture + Nmap Service Scan + Automatic Correlation

```text
netpeek> sudo on
Sudo capture mode ENABLED for this session (analysis tools remain unprivileged).
netpeek [sudo]> scan ports 8080 on 127.0.0.1
Command: /usr/bin/nmap -n -Pn -sV --version-light -p 8080 -oX /home/alice/.netpeek_session/scans/nmap_127_0_0_1_20261212_120001_a1b2c3.xml -- 127.0.0.1
Run active probe? [y/N]: y

IP        | Status | Hostnames | Open Services
----------+--------+-----------+---------------
127.0.0.1 | up     | -         | 8080/tcp(http)

netpeek [sudo]> start tcpdump on lo for tcp limit 50
Started tcpdump (PID 14663) writing to /home/alice/.netpeek_session/capture.pcap
netpeek [sudo]> stop tcpdump
Stopped tcpdump cleanly. Capture saved at /home/alice/.netpeek_session/capture.pcap

netpeek [sudo]> show tcp for 127.0.0.1 limit 5
Frame | Time        | Src       | Dst       | Proto | Info                                    | Scan Context
------+-------------+-----------+-----------+-------+-----------------------------------------+--------------------------
1     | 0.000000000 | 127.0.0.1 | 127.0.0.1 | TCP   | 34078 -> 8080 [SYN] Seq=0 Win=65495 ... | 127.0.0.1: 8080/tcp(http)
4     | 0.000474000 | 127.0.0.1 | 127.0.0.1 | HTTP  | GET / HTTP/1.1                          | 127.0.0.1: 8080/tcp(http)
```

---

### Example 3: Frame Inspection, Read-Only Export & Wireshark GUI Handoff

```text
netpeek> inspect frame 4
Frame 4: 152 bytes on wire ...
Ethernet II, Src: 00:00:00:00:00:00, Dst: 00:00:00:00:00:00
Internet Protocol Version 4, Src: 127.0.0.1, Dst: 127.0.0.1
Transmission Control Protocol, Src Port: 34078, Dst Port: 8080
Hypertext Transfer Protocol: GET / HTTP/1.1

netpeek> export tcp for 127.0.0.1 limit 15 in nano
Exported text report (15 rows): /home/alice/.netpeek_session/exports/export_tcp_and_ip_addr_127_0_0_1_20261212_120133_917d06.txt
Opening in nano...

netpeek> export pcap dns limit 100
Exported pcap slice: /home/alice/.netpeek_session/exports/export_dns_20261212_120210_f4a1c2.pcap

netpeek> handoff pcap
Read-only Linux path  : /home/alice/.netpeek_session/capture.pcap (4062 bytes)
Windows Wireshark path: \\wsl.localhost\Ubuntu\home\alice\.netpeek_session\capture.pcap
```

---

### Example 4: Local Diagnostics, Port Reachability & Protocol Dictionary

```text
netpeek> interfaces
Command: /usr/bin/ip -brief addr
lo               UNKNOWN        127.0.0.1/8 ::1/128
eth0             UP             172.25.144.88/20 fe80::215:5dff:fe01:2345/64

netpeek> listening ports
Command: /usr/bin/ss -tuln
Netid   State    Recv-Q   Send-Q   Local Address:Port   Peer Address:Port
tcp     LISTEN   0        5        127.0.0.1:8080       0.0.0.0:*

netpeek> check if port 8080 is open on localhost timeout 3
Command: /usr/bin/ncat -z -v -w 3 -- localhost 8080
Run active probe? [y/N]: y
Ncat: Connected to 127.0.0.1:8080.

netpeek> protocols
Shortcut | BPF (tcpdump)             | Display (tshark) | Description
---------+---------------------------+------------------+------------------------------------------
dns      | port 53                   | dns              | Domain Name System (TCP/UDP 53)
http     | tcp port 80               | http             | Hypertext Transfer Protocol (TCP 80)
...
```

---

## Complete Command Reference

| Category | Supported Phrases & Aliases | Notes |
| :--- | :--- | :--- |
| **Live Wireshark Stream** | `watch <proto>`, `sniff <proto> [on <iface>] [limit <N>]`, `monitor <proto>`, `listen [on <iface>] [for <proto>]`, `start a wireshark to catch <proto>`, `live wireshark ...` | Default limit: 50 packets (max 100,000). Press `Ctrl+C` to stop early. Saves `capture.pcap` atomically. |
| **Background Capture** | `start tcpdump [on <iface>] [for <proto\|bpf>] [limit <N>]`, `start capture ...`, `capture ...`, `stop tcpdump`, `stop capture` | Default limit: 5,000 packets (max 100,000). Runs in isolated process group (`process_group=0`). |
| **`sudo` Controls** | `sudo <capture command>`, `sudo on`, `sudo off`, `netpeek --sudo` | Prefix `sudo` is non-sticky (single command only). Blocked on non-capture commands. |
| **Offline Analysis** | `start wireshark`, `show [<proto\|filter>] [for <ip>] [excluding <proto>] [limit <N>]`, `filter ...` | Reads `capture.pcap` unprivileged via `tshark`. Supports IPv4 and IPv6 fallback. Default limit: 200 (max 5,000). |
| **Frame Decode** | `inspect frame <N>`, `show packet <N>`, `open frame <N>`, `details of frame <N>` | Output capped at 256 KB and sanitized. |
| **Exports & Handoff** | `export [<filter>] [for <ip>] [limit <N>] [in <nano\|vim\|vi\|less>]`, `export pcap [<filter>] [limit <N>]`, `handoff pcap` | Plain-text reports never contain ANSI codes. Editors launch read-only. `.pcap` slices never overwrite `capture.pcap`. |
| **Local Diagnostics** | `interfaces` (`ip addr`, `my ip`), `routes` (`gateway`), `listening ports` (`sockets`, `ss`), `arp table` (`neighbors`) | Read-only hardcoded commands, 5s timeout, 64 KB cap, no `sudo`. |
| **Active Probes (`y/N`)** | `discover hosts <cidr>`, `ping sweep <cidr>`, `find devices on <cidr>`, `scan <target> [ports <spec>]`, `scan ports <spec> on <target>` | IPv4 capped at `/24`, IPv6 at `/120`. XML saved inside `~/.netpeek_session/scans/`. |
| **Port Check (`y/N`)** | `check port <port> on <host> [timeout <1-10>]`, `check if port <port> is open on <host>`, `is port <port> open on <host>`, `ncat <host> <port>` | Enforces `-z -v -w <1-10>`. Blocks `-l`, `-e`, `-c`, `--broker`, `--chat`. |
| **Session & Dictionary** | `protocols` (`dict`), `status`, `clear session` (`clear`, `reset`), `help`, `exit` (`quit`) | `clear session` requires confirmation and refuses while capture is running. |

---

## 31-Protocol Filter Dictionary

Run `protocols` inside `netpeek>` to view the full table at any time. Built-in shortcuts automatically map to the right syntax for both `tcpdump` (BPF) and `tshark` (display filters):

* **Web & Transport:** `http` (80), `http-alt` (8080), `https` / `tls` (443), `quic` (UDP 443), `tcp`, `udp`, `ipv4`, `ipv6`
* **Name & Infrastructure:** `dns` (53), `mdns` (5353), `dhcp` (67/68), `ntp` (123), `snmp` (161/162), `syslog` (514), `icmp` / `ping`, `icmpv6`, `arp`
* **Remote Access & Directory:** `ssh` (22), `ftp` (21), `telnet` (23), `smb` (445), `rdp` (3389), `ldap` (389)
* **Mail & Databases:** `smtp` (25), `imap` (143), `pop3` (110), `mysql` (3306), `postgres` (5432), `redis` (6379)

---

## Security Model & CWE Mitigations

| Risk / CWE | Mitigation Enforced in NetPeek CLI |
| :--- | :--- |
| **CWE-78** (OS Command Injection) | 100% `shell=False` subprocess execution with strict argument lists; AST audit verifies zero `eval`/`exec`/`os.system`/`shell=True`. |
| **CWE-88** (Argument Injection) | Leading `-` rejected on interfaces, hosts, and targets; `--` option terminators on `tcpdump`, `nmap`, `ncat`, and `kill`; shell metacharacters (`;`, `&`, `|`, backtick, `$`) blocked in BPF and display filters. |
| **CWE-426** (Untrusted Search Path) | `_resolve_binary()` checks trusted system paths first (`/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`, `/usr/local/bin`, `/opt/homebrew/bin`) and rejects relative or world-writable binaries. |
| **CWE-22 / CWE-59** (Path Traversal & Symlinks) | Session files constrained to `~/.netpeek_session/` (`0700`/`0600`); symlink checks and `O_NOFOLLOW` enforced on reads, writes, and deletions. |
| **CWE-377** (Insecure Temp File) | Live captures write to `.capture.<nonce>.tmp` (`secrets.token_hex(4)`, `O_EXCL`, `O_NOFOLLOW`, `0600`) and atomically swap into `capture.pcap`. |
| **CWE-250** (Least Privilege) | `sudo` is restricted to `tcpdump` capture only with `-Z <invoking_user>` privilege drop; `tshark`, XML parsing, editors, and diagnostics stay unprivileged. |
| **CWE-611 / CWE-776** (XXE / XML Bomb) | Nmap XML loader blocks symlinks, files over 10 MB, `<!ENTITY`, and external/custom `<!DOCTYPE` subsets before parsing. |
| **CWE-150** (Terminal Escape Injection) | Packet fields are stripped of ANSI escapes, control bytes, and Unicode bidirectional override characters before display or export. |

> **Native Binary CVE Note:** NetPeek CLI has zero third-party Python dependencies, so its main external CVE surface is the installed OS binaries (`tshark`/Wireshark dissectors, `tcpdump`, `nmap`, `ncat`) and system `libexpat`. Keep them patched regularly (`sudo apt update && sudo apt upgrade`).

See [docs/tool-rules.md](docs/tool-rules.md) for full per-tool enforcement rules.

---

## Known Limitations & Roadmap

Because this is **`v1.0.0`**, several real-world limitations are intentionally left out of scope for now:

* **Rule-based parser (not free-form AI):** Commands must match supported simple English patterns (`help`). Arbitrary conversational sentences will be rejected rather than guessed—this is a deliberate safety trade-off to prevent executing unintended network probes.
* **WSL 2 NAT visibility:** Under default WSL 2 NAT networking, `tcpdump` only sees traffic traversing WSL's virtual interfaces (`lo`, `eth0`), not unrelated traffic from Windows apps on your physical Wi-Fi adapter (unless WSL mirrored networking is enabled).
* **Single active capture per session:** Only one `capture.pcap` is active at a time in `~/.netpeek_session/` (use `export pcap <filter>` to archive slices before starting a new capture).
* **No interactive packet-pane scrolling:** Live view streams sequentially like `tshark`; for deep interactive stream following or TLS keylog decryption, use `handoff pcap` to open the capture in the Wireshark GUI.
* **Native Windows (PowerShell/CMD):** Not supported directly due to POSIX process groups, permissions, and `sudo`; run inside WSL 2.

**Planned for Future Releases (`v1.1+`):**
* Custom named sessions (`--session <name>`) to keep multiple lab investigations separated.
* Tab completion for commands, interfaces, and the 31 protocol shortcuts via `readline`.
* Optional JSON/CSV report export alongside plain-text tables.
* GitHub Actions CI matrix running unit tests and the static security audit on Linux and macOS.

---

## Troubleshooting

* **`No matching packets found` on WSL 2 DNS capture:** Windows browser DNS lookups often use DNS-over-HTTPS (TCP 443) or bypass WSL's virtual NIC. Generate port-53 lookups from a second WSL terminal (`nslookup example.com` or `dig example.com`) while `sudo watch dns` is running.
* **`netpeek: command not found`:** Ensure `~/.local/bin` is on your `$PATH` (`export PATH="$HOME/.local/bin:$PATH"`), or run `./bin/netpeek` directly from the repo directory.
* **`Permission denied` on `./bin/netpeek`:** GitHub's web uploader and ZIP downloads clear the executable bit. Run `chmod +x bin/netpeek` once after cloning/downloading.
* **`tcpdump: You don't have permission to capture`:** Prefix the command with `sudo ` (e.g., `sudo watch dns`) or run `sudo on` inside the `netpeek>` prompt.
* **Disable terminal colors:** Export `NO_COLOR=1` in your shell (`NO_COLOR=1 netpeek`).

---

## Testing & Security Verification

Run all 59 automated unit, bug-regression, and security tests:
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Byte-compile check across source, tests, and launcher:
```bash
python3 -m py_compile src/netpeek/*.py tests/*.py bin/netpeek
```

---

## License

Licensed under the [MIT License](LICENSE).
