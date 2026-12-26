# SentinelPy IDS

[![Tests](https://github.com/hannielcyber1/Custom-IDS--SentinelPyIDS-/actions/workflows/tests.yml/badge.svg)](https://github.com/hannielcyber1/Custom-IDS--SentinelPyIDS-/actions/workflows/tests.yml)

> **Author**: Built by **hannielcyber1**

**SentinelPy IDS** is a modular Network Intrusion Detection System (NIDS) prototype built in Python and Scapy, designed for cybersecurity portfolio demonstration, home SOC labs, and defensive security engineering.

It combines the **signature-based pattern matching of Snort** with the **protocol-aware behavioral flow monitoring of Suricata**, providing structured alert feeds in SQLite and JSON Lines (EVE-compatible) format.

---

## 🏛️ High-Level Architecture

```
                       +----------------------------------+
                       |   Packet Capture / PCAP Replay   |
                       +-----------------+----------------+
                                         |
                                         v
                       +----------------------------------+
                       |    Packet Normalization Layer    |
                       |      & TCP Stream Reassembly     |
                       +--------+----------------+--------+
                                |                |
                                v                v
            +-----------------------+        +-----------------------+
            |   Signature Engine    |        |   Behavior Engine     |
            | (Snort-style indexing)|        | (Rolling Time Windows)|
            +-----------+-----------+        +-----------+-----------+
                        |                                |
                        +----------------+---------------+
                                         |
                                         v
                       +----------------------------------+
                       |    Alert Correlation & Dedup     |
                       |       (Severity & Cooldown)      |
                       +-----------------+----------------+
                                         |
         +-------------------------------+-------------------------------+
         |                               |                               |
         v                               v                               v
+-----------------+             +-----------------+             +-----------------+
| Colored Console |             | SQLite Database |             |   EVE JSONL &   |
|   Terminal UI   |             | (sentinelpy.db) |             |   Email Alert   |
+-----------------+             +-----------------+             +-----------------+
```

---

## 📸 In Action (Terminal Previews)

| Live Real-Time Detection & Prevention |
|:---:|
| ![Live Intrusion Detection](docs/screenshots/live_detection_alerts.png) |

| Rule Validation (55 Signatures + 4 Behavioral) | Available Interface Discovery |
|:---:|:---:|
| ![Rule Validation](docs/screenshots/validate_rules.png) | ![Network Interfaces](docs/screenshots/network_interfaces.png) |

---

## 🚀 Key Capabilities

1. **Dual Detection Engines**:
   - **Signature Detection & Deep Packet Inspection (DPI)**: Evaluates packet headers, TCP flags, ports, payload regex (PCRE), binary magic byte signatures (e.g. `4D5A` Windows executables), and unencrypted TLS ClientHello Server Name Indication (SNI) on encrypted traffic.
   - **Behavioral Anomaly Detection**: Tracks rolling time-window counters for TCP port scans, ICMP ping sweeps, ARP floods, and SSH connection bursts.
   - **TCP Stream Reassembly**: Signatures are matched against reassembled data, so attacks split across packets, reordered or retransmitted are still detected.
2. **Deterministic PCAP Replay**:
   - Test and validate rules offline without requiring live network privileges.
3. **Structured Storage & SIEM Export**:
   - Saves queryable events in **SQLite (`sentinelpy.db`)**.
   - Streams events in **JSON Lines (`alerts.jsonl`)** suitable for Wazuh, Splunk, or Elastic Stack ingestion.
4. **Active Email Notification**:
   - Sends real-time email alerts via SMTP/TLS with intelligent cooldown suppression.
5. **Operational Health & Latency Metrics**:
   - Tracks packet throughput, processing latency (ms/pkt), active flows, and invalid packet drops.
6. **Active IPS Defense (Automated Firewall Drops)**:
   - Evaluates incoming alerts and drops malicious attacker traffic in real time via the native OS firewall (`netsh advfirewall` on Windows / `iptables` on Linux) with automatic time-based block expiration.
7. **Network File Extraction Engine**:
   - Extracts files (PDF, PE/EXE, ZIP, Office OLE, images, ELF binaries) from HTTP/1.x transfers and raw TCP streams, with their SHA-256 hash, for malware sandboxing and forensics. Handles chunked and gzip-encoded responses.
   - Not covered: HTTPS and HTTP/2 traffic, and files inside multipart form uploads.
8. **Stateful Flowbits Chaining**:
   - Links multi-stage cyber attacks across disparate packets in the same flow, enabling detection of phased exploit chains while suppressing false positives on isolated commands.
9. **Encrypted Traffic Analysis & Threat Intelligence**:
   - JA3 TLS client fingerprinting, HTTP protocol dissection, and O(1) IP reputation lookup against active abuse.ch Feodo Tracker feeds.
10. **Alert Correlation & Attack Classification Engine**:
   - Aggregates isolated security events into correlated multi-stage attack incidents (`INC-XXXXXXXX`), grouped by attacker. Evidence found in a victim's reply counts towards the attacker who caused it.
   - Tracks threat progression across the Cyber Kill-Chain (`RECONNAISSANCE` $\rightarrow$ `INITIAL_ACCESS` $\rightarrow$ `EXECUTION` $\rightarrow$ `COMMAND_AND_CONTROL` $\rightarrow$ `EXFILTRATION`), auto-escalating campaign severity upon multi-vector detection.
11. **False Positive Tuning & Suppression Engine**:
   - Granular alert tuning via `config/ids.yaml` supporting exact IP whitelisting, CIDR subnets (`10.0.0.0/8`, `192.168.1.0/24`), rule-specific suppressions, and port filtering to eliminate SOC alert fatigue.
   - Silence a false alarm with one click on the web dashboard, for one address or the whole rule. It applies to the running monitor within seconds and can be undone at any time.
12. **MITRE ATT&CK Framework Mapping**:
   - Automatic Tactic (`TAxxxx`) and Technique (`Txxxx`) attribution for every signature, behavioral, and threat intel detection, providing immediate MITRE context in terminal alerts, SQLite, and SIEM JSONL feeds.
13. **Web Dashboard**:
   - Local view of the alert timeline, top rules and sources, multi-stage incidents, and full alert evidence, with filters and live refresh.
14. **Automatic IP Reputation Enrichment**:
   - Real-time threat intelligence lookup, risk scoring (0–100), malware family attribution, and RFC 1918 private IP safety gating. The blocklist updates itself daily.

---

## 📦 Installation & Setup

### 1. Requirements
- Python 3.10+
- [Npcap](https://npcap.com/) (on Windows, for live packet capture)

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Your Own Settings (Optional)
Create `config/local_ids.yaml` with only the settings you want to change. It overrides `config/ids.yaml` and is ignored by Git, so your addresses stay private:
```yaml
email_alerts:
  enabled: true
  sender_email: "your_email@gmail.com"
  admin_email: "admin@example.com"
```
Put the email password (for Gmail, an [app password](https://support.google.com/accounts/answer/185833)) in an environment variable rather than a file:
```powershell
setx SENTINELPY_SMTP_PASSWORD "your_app_password"
```
Open a new terminal afterwards. If email is enabled but incomplete, or sending fails, SentinelPy prints a warning. Some networks block the usual mail port 587: set `smtp_port: 465` if the warning says the connection was closed or timed out.

---

## 💻 Command Line Interface (CLI)

SentinelPy provides an intuitive CLI for all operational tasks:

### 1. Validate Rules and Configuration
Validates syntax, schemas, and verifies there are no duplicate rule IDs:
```bash
python main.py validate
```

![Rule Validation](docs/screenshots/validate_rules.png)

### 2. List Network Interfaces
Shows available network interfaces for live capture:
```bash
python main.py interfaces
```

![Available Network Interfaces](docs/screenshots/network_interfaces.png)

### 3. Replay Offline PCAP Captures
Replay a packet capture to test detection rules deterministically:
```bash
python main.py replay --pcap tests/pcaps/tcp_port_scan.pcap
```

### 4. Monitor Live Network Traffic
Start real-time monitoring (run with Administrative / Root privileges):
```bash
python main.py run
```
*(Or specify an interface: `python main.py run --interface eth0`)*

![Live Intrusion Detection Alerts](docs/screenshots/live_detection_alerts.png)

### 5. View Recent Historical Alerts
Query alerts stored in the SQLite database:
```bash
python main.py alerts --limit 20
```

### 6. Import Snort Community Rules
Convert native Snort `.rules` files into SentinelPy YAML:
```bash
python main.py import-snort --rules path/to/community.rules
```
Rules with conditions SentinelPy cannot check (such as `byte_test`) are imported but disabled, and the reason is written to their description.

### 7. Threat Intel Blocklist Update
With `ip_reputation.enabled: true`, `run` downloads the list of malicious C2 / botnet IPs and updates it once a day (`update_interval_hours`). If a download fails, the current list stays in use. A list you wrote yourself is never replaced automatically.

To download it by hand, which replaces the file at `blocklist_path`:
```bash
python main.py update-blocklist
```

### 8. Active IPS Management (Firewall Drops)
Monitor and manage automatic firewall blocking of threat actors:
```bash
# List all active firewall blocks
python main.py ips-list

# Manually unblock an IP
python main.py ips-unblock --ip 198.51.100.22

# Flush all active firewall rules
python main.py ips-clear
```
This PC, its default gateway, `tuning.ip_whitelist` and `ips.never_block` are never blocked. Try `dry_run: true` first and review `ips-list` before blocking for real. Real blocking needs Administrator rights (root on Linux): without them, `run` says so at the start and only records alerts.

### 9. Autostart on Windows Boot / Login
Configure SentinelPy to automatically launch with elevated Administrator privileges on boot (using Windows Task Scheduler without interactive UAC prompts):
```bash
# Enable background autostart (runs silently in background)
python main.py autostart --enable

# Enable visible terminal window on boot (shows live colored alert feed)
python main.py autostart --enable --terminal

# Check current autostart task status
python main.py autostart --status

# Disable / remove autostart task
python main.py autostart --disable
```
*(Or double-click `setup_autostart.bat` in File Explorer for a one-click setup menu)*

### 10. View Engine Health & Status
```bash
python main.py status
```

### 11. View Correlated Multi-Stage Attack Incidents
Query correlated multi-stage campaigns, attack phase progression, and attacker timelines:
```bash
python main.py incidents --limit 20
```

### 12. Web Dashboard
Browse alerts, incidents, ATT&CK tactics and firewall blocks in your browser:
```bash
python main.py dashboard
```
It opens `http://127.0.0.1:8050/` (change it with `--port`) and refreshes itself while `python main.py run` works in another terminal. It can only be reached from the same computer. The tabs show the overview, incidents, alerts, silenced alerts and blocked addresses, and the totals on the overview open the matching list.

**Silencing false alarms:** open an alert, choose under *False alarm?* whether to silence its rule for that source, that destination or all addresses, and click **Silence**. Matching alerts are no longer recorded, sent by email or webhook, or used for automatic blocking. Alerts already recorded stay, and so does a firewall block that is already in place (lift it with `ips-unblock`). Everything you silenced is listed on the **Silenced** tab with an **Undo** button. Silences also apply to `replay`, which prints how many alerts were silenced.

![Web dashboard with demo data](docs/screenshots/dashboard.jpg)

---

## 📜 Rule Formats

Rules are stored in human-readable YAML format.

### Signature Rule (`rules/signatures/network.yaml`)
```yaml
# Deep Packet Inspection: SQL Injection Regex
- id: SPY-1007
  name: SQL Injection Attack Pattern
  severity: critical
  match:
    protocol: tcp
    ports: [80, 443, 8080]
    url_decode: true   # test the URL-decoded payload
    regex: "(?i)(union\\s+select|or\\s+1=1)"  # shortened, see the rule file

# Deep Packet Inspection: Malware Executable Download (Binary Magic Bytes)
- id: SPY-1006
  name: Executable (PE) File Download Detected
  severity: high
  match:
    protocol: tcp
    ports: [80, 8080]
    magic_bytes: "4D5A" # 'MZ' header for DOS/Windows PE executables

# Deep Packet Inspection: Encrypted Traffic TLS SNI Extraction
- id: SPY-1008
  name: Suspicious C2 Domain in TLS Handshake (SNI)
  severity: high
  match:
    protocol: tcp
    destination_port: 443
    tls_sni:
      - "evil-c2-server.com"
      - "tor2web"
```

### Ordered Byte Patterns, Rate Limits and Block Target
```yaml
- id: SPY-9001
  name: Example Backdoor Banner
  severity: high
  attacker: destination      # attacking side, for incidents and the IPS: source (default), destination or none
  detection_filter: {track: by_src, count: 5, seconds: 60}  # alert after more than 5 matches
  match:
    protocol: tcp
    contents:                # all must match; hex goes between pipes
      - {pattern: "BN|10 00|", depth: 6}
      - {pattern: "ready", nocase: true, distance: 0}
```
`contents` supports Snort's `offset`, `depth`, `distance`, `within` and `negated`. The simpler
`content: {any_of: [...]}` matches when *any* of its strings occurs.

### Behavioral Anomaly Rule (`rules/behavioral/port_scan.yaml`)
```yaml
- id: SPY-B1001
  name: Potential TCP Port Scan
  enabled: true
  category: reconnaissance
  severity: medium
  detector: unique_destination_ports
  scope:
    source: source_ip
    destination: destination_ip
    protocol: tcp
  window_seconds: 10
  threshold:
    minimum_unique_ports: 15
  description: >
    A source contacted many distinct TCP destination ports within a short time window.
  tags:
    - reconnaissance
    - port_scan
```

---

## 🧪 Automated Testing

Run the automated test suite with `pytest`:

```bash
# Run all unit and integration tests (test PCAPs are generated automatically)
pytest -v
```

---

## 🛡️ Target SOC Architecture

In an enterprise SOC lab, SentinelPy IDS acts as the edge sensor:
1. **Network Tap / Mirror Port** $\rightarrow$ SentinelPy IDS
2. **Alert Outputs**:
   - `alerts.jsonl` $\rightarrow$ Ingested into **Wazuh Agent / Splunk Forwarder**
   - `sentinelpy.db` $\rightarrow$ Queryable via SOC incident investigation dashboards
   - **SMTP Dispatch** $\rightarrow$ High-priority on-call notification
