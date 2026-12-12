# NetPeek CLI — Tool & Security Boundaries

NetPeek CLI is a local, offline orchestrator built exclusively on the Python standard library. Every subprocess call enforces `shell=False` with strict argument-list execution, allowlisted inputs, and least-privilege separation.

## 1. Per-Tool Enforcement

| Tool | Role | Enforced Boundaries |
| :--- | :--- | :--- |
| `tcpdump` | Passive capture (background & live stream) | Always passes `-nn`, `-U`, packet cap (`-c`, max 100,000), and `--` before BPF filters. Rejects Wireshark display-filter syntax and shell metacharacters. Under `sudo`, validates credentials upfront (`sudo -v`), launches with `sudo -n` and `process_group=0`, and drops privileges via `-Z <invoking_user>`. Live mode writes to an exclusive cryptographic temp file (`.capture.<nonce>.tmp` with `O_EXCL` and `O_NOFOLLOW`) and atomically replaces `capture.pcap` only when bytes are captured—preserving prior captures on failure. Teardown signals check `poll() is None` before signaling the process group. |
| `tshark` | Read-only dissector (offline & live stream) | Always runs unprivileged—even during live Wireshark-style captures (`tcpdump -w -` piped into `tshark -l -r -`). Allowlists `-e` output fields, uses `-E separator=/t`, blocks shell metacharacters (`;`, `&`, `|`, backtick, `$`) in display filters (requiring `and`/`or`), caps rows (`-c`), caps `inspect frame` output at 256 KB, and blocks overwriting source captures during `.pcap` slice exports. |
| `nmap` | Bounded active scan | Requires explicit interactive `y/N` confirmation and prints the exact command before execution. Limits CIDR targets to `/24` or smaller (IPv4) and `/120` or smaller (IPv6). Saves `-oX` XML inside `~/.netpeek_session/scans/` using cryptographic filename nonces. |
| `ncat` | Reachability check | Requires explicit `y/N` confirmation. Enforces zero-I/O mode (`-z -v`) and timeouts between 1 and 10 seconds (`-w`). Applies `-n` (`--nodns`) for literal IP targets while allowing hostname resolution for validated hostnames. Hard-blocks listener/execution flags (`-l`, `-e`, `-c`, `--broker`, `--chat`). |
| Local diagnostics | Read-only host network info | Maps `interfaces`, `routes`, `listening ports`, and `arp table` exclusively to hardcoded argument lists (`ip -brief addr`/`ifconfig`, `ip route`/`netstat -rn`, `ss -tuln`/`netstat -tuln`, `ip neigh`/`arp -an`). Rejects arbitrary arguments, never runs with `sudo`, enforces a 5-second timeout, and caps output at 64 KB. |
| Editors | Read-only review | Allowlists `nano`, `vim`, `vi`, and `less` only for files inside `~/.netpeek_session/exports/`. Launches read-only and hardened (`nano -v`, `vim -R -n --cmd "set nomodeline modelines=0"`, `vi -R`, `LESSSECURE=1 less`). |

## 2. Least-Privilege `sudo` Model

* **Capture-only elevation:** `sudo` is permitted solely for `tcpdump` capture operations (background or live Wireshark stream) and stopping a root-owned capture. Prefixing `sudo` on analysis (`show`), exports, local diagnostics, or active probes (`nmap`/`ncat`) is rejected by `agent.py`.
* **Non-sticky prefix vs. session toggle:** Prefixing a single command with `sudo ...` elevates only that invocation (`effective_sudo`) without changing session state. Persistent capture elevation requires an explicit `sudo on` (or `--sudo` CLI flag) and displays a `[sudo]` prompt indicator.

## 3. Protocol Dictionary Integrity

* `PROTOCOL_DICTIONARY` in `agent.py` defines 31 protocol/service shortcuts (e.g., `dns`, `http`, `https`, `quic`, `ssh`, `dhcp`, `ntp`, `smb`, `rdp`, `mysql`, `postgres`, `redis`, `icmpv6`, `arp`).
* Every dictionary entry is verified by automated tests against both `validate_bpf_filter()` and `validate_display_filter()` so shortcuts can never bypass validation rules.

## 4. Session, Process & Parsing Controls

* **Filesystem isolation:** Session folders are locked to `0700` and state, PID, capture, and export files to `0600`. Symlinks and directory traversal paths are rejected.
* **Cross-POSIX PID verification:** `stop tcpdump` inspects `/proc/<pid>/cmdline` on Linux/WSL 2—or falls back to `ps -p <pid> -o command=` on macOS/BSD—to confirm the PID belongs to `tcpdump` before sending `SIGINT`.
* **Safe XML parsing:** Rejects symlinks, files over 10 MB, `<!ENTITY` declarations, and external or custom `<!DOCTYPE` subsets before parsing Nmap XML.
* **Terminal sanitization & color safety:** Strips ANSI escape sequences, control bytes, and Unicode bidirectional override characters (`U+202A–U+202E`, `U+2066–U+2069`) before printing or exporting packet data. Protocol colorization runs only on interactive TTYs (respecting `NO_COLOR`), wraps prompt escapes in `\x01...\x02` for `readline`, and leaves exported text files strictly plain text.
