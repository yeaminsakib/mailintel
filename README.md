# 🛡️ MailIntel — Email DFIR & Threat Intelligence Platform

[![CI](https://github.com/yeaminsakib/mailintel/actions/workflows/ci.yml/badge.svg)](https://github.com/yeaminsakib/mailintel/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)

**MailIntel** builds an **IOC database from e-mail** and helps you analyse it. Point it at a spam or junk folder of `.eml` files: it extracts every indicator (IPs, domains, URLs, e-mail addresses, attachment hashes) with where it was found, saves the scan as CSV files, and lets you investigate the indicators: which mails share them, where the sending servers are, what threat-intelligence services say about them, and what every mail header shows. It is a triage and investigation tool, not a phishing classifier.

**No database server.** Every scan is saved as two plain CSV files in a central folder, with the same date-time stamp:

```
scan_data/
├── mail/mails_2026-11-28_19-45-03.csv   # one row per mail: header fields, full header data, full body
├── ioc/iocs_2026-11-28_19-45-03.csv     # one row per indicator: type, value, where found, which mail
└── lookups/ip_lookups.csv                # one row per IP and service: earlier online lookups, used again
```

The Graph page draws from the mail + IOC file you pick. Delete old files whenever you like; nothing else depends on them. Cells that start like a spreadsheet formula (`=`, `+`, `-`, `@`) get a leading `'`, so opening a file in Excel never runs mail content as a formula.

---

## ✨ Key Features

- **Forensic MIME & Header Analysis**:
  - Full MIME multipart walking and character set decoding.
  - Received hop chain analysis extracting the true originating sender IP.
  - SPF, DKIM, and DMARC alignment and authentication evaluation.
  - Attachment extraction with MD5, SHA-1, and SHA-256 hashing.
- **Explainable Risk Scoring (0–100)**:
  - Transparent point-attribution model with full mathematical breakdowns.
  - **Custom rules**: every finding has its own points and on/off switch, and you decide which scores mean Low, Medium and High risk (Config > Risk scoring).
  - **Custom detection**: over 100 rules you can switch and adjust, your own rules, and a whitelist and blacklist (Config > Detection rules).
  - Factors in VirusTotal detections, AbuseIPDB confidence, domain age, authentication failures, homoglyph lookalikes (Levenshtein + brand dictionaries), Reply-To mismatches, and macro/executable attachments.
- **MITRE ATT&CK Matrix Alignment**:
  - Direct mapping of observed email behaviours (e.g. `T1566.001`, `T1566.002`, `T1036`, `T1586.002`, `T1027.006`) using `data/mitre_map.yaml`.
- **Campaign Clustering & Graph Visualization**:
  - Unsupervised clustering of related email attacks using shared IOCs, infrastructure, and TF-IDF subject cosine similarity.
  - **Mail-flow graph** (default Graph view): from a sending IP or sending domain of the scan to the recipient addresses it mailed, with the number of mails per recipient; pick the sender from the list (busiest first); click a node for the full recipient and mail list.
  - Campaign map rendered with PyVis in PyQt6 WebEngine: each campaign on the left, only the indicators its mails share (sending IP, sender, link domain, attachment) in the middle, and its mails on the right, plus plain-language findings in the side panel. A campaign is at least as risky as its riskiest mail, and the riskiest campaigns are listed first. Relays of the receiving mailbox never link mails.

---

## 🚀 Installation & Quick Start

### 1. Prerequisites
- Python 3.12 (recommended; 3.11 to 3.14 are supported)
- Git

### 2. Local Setup
```bash
# Clone the repository
git clone https://github.com/yeaminsakib/mailintel.git
cd mailintel

# Create and activate a virtual environment
python -m venv .venv

# Windows:
.\.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

# Install dependencies in editable mode
pip install -e ".[dev]"
```

---

## 💻 CLI Usage

MailIntel features a headless **Typer CLI** for automated SOC workflows, pipelines, and terminal analysis.

```bash
# View available commands
mailintel --help

# 1. Scan a folder of .eml files (sub-folders included; --no-recursive and --max-size-mb
#    are available) and display top indicators. Files that are empty, too large or
#    unreadable are skipped and listed with the reason
mailintel scan ./tests/fixtures

#    The scan is saved as scan_data/mail/mails_<date-time>.csv + scan_data/ioc/iocs_<date-time>.csv
#    (--no-save: do not save; --data-dir PATH: another central folder)

# 2. Scan and run threat intelligence lookups on the indicators (IPs already in
#    scan_data/lookups/ip_lookups.csv are not asked online again)
mailintel scan ./tests/fixtures --enrich

# 3. Measure IOC extraction accuracy on the hand-written benchmark (see "Evaluation")
mailintel evaluate --output ./evaluation/output
```

---

## 📊 Evaluation: IOC extraction accuracy

```bash
mailintel evaluate --output ./evaluation/output
```

The benchmark in `evaluation/` is **14 hand-written mails** (8 phishing lures and 6 ordinary mails) in which
every indicator the extractor must find is listed. It measures how complete and how clean the IOC list is:

| Indicator | Precision | Recall | F1 |
| :--- | :---: | :---: | :---: |
| IPv4 | 100.0 % | 64.3 % | 0.783 |
| Domain | 84.6 % | 100.0 % | 0.917 |
| URL | 100.0 % | 100.0 % | 1.000 |
| E-mail address | 100.0 % | 100.0 % | 1.000 |
| **Overall** | **94.1 %** | **92.8 %** | **0.934** |

The five missed IPv4 addresses are sending servers of the ordinary mails that use documentation ranges
(192.0.2.x, 198.51.100.x, 203.0.113.x, RFC 5737); the extractor drops all non-public addresses on purpose.
The four extra domains are the Reply-To domains of phishing mails (e.g. `badguy-drop.org`), which the benchmark
lists only as e-mail addresses. Results are written to `evaluation/output/`
(`ioc_metrics.csv`, `results_summary.json`, `ioc_extraction_performance.png`).

The mail risk score (0-100) is a **triage aid** that shows which mails and indicators to look at first and
explains every point. It is not tuned or evaluated as a phishing classifier.

---

## 🖥️ Graphical User Interface (GUI)

Launch the interactive PyQt6 dark-themed analyst dashboard:

```bash
python main.py
```

### Dashboard Capabilities:
- **Dash View**: KPI cards for the current scan, the IOC table with IOC risk and mail risk (HIGH / MEDIUM / LOW), and the full mail an indicator came from. **Clean All** clears the screen (the saved CSV files stay).
- **Graph View**: pick a saved **Mail file** and **IOC file** (each list shows every saved file, newest first, and ends with **Browse...** to open a file from anywhere; the IOC file with the same time stamp as the mail file is chosen for you). Then Sending IP / domain → recipients with mail counts, or **Campaigns → what they share**: which mails belong together and why, with a short written summary in the side panel.
- **Intel View (IP Intelligence)**: every IP of the current scan or of any saved IOC file, with where it was found (sending server / relay / body) and in how many mails. **Real?** tells public internet addresses from private, reserved and documentation ranges, and after a lookup flags Tor exits, VPNs / proxies and cloud hosting. **Analyse** looks the real IPs up at the ticked services: location and network (ipwho.is without a key, IPinfo with a token), open ports / tags / CVEs (Shodan InternetDB, no key), and with API keys AbuseIPDB, VirusTotal and AlienVault OTX. Every answer is saved in `scan_data/lookups/ip_lookups.csv`: an IP that was looked up before is shown from this file at once, also after a restart, and costs no API quota. The details show the date of the lookup; **Ask online again** renews it. Private and reserved IPs are never sent anywhere. Right-click a looked-up IP (or use the button in its details) and choose **Show location on map**: a map drawn from OpenStreetMap tiles opens with a pin, zoom buttons and links to OpenStreetMap and Google Maps; only the map position is sent, never the IP. The other tabs show the services' status and the observed MITRE ATT&CK techniques.
- **Config View**: four tabs.
  - *API keys*: one card per service (VirusTotal, AbuseIPDB, AlienVault OTX, abuse.ch, IPinfo) with what it gives, the free plan, step-by-step how to get the key and links to the sign-up and key pages; Save, Test and Remove per key. Keys are kept in the OS keyring only. The keyless services (ipwho.is, Shodan InternetDB, RDAP) can be tested too.
  - *Settings*: dark or light mode (applied at once), read subfolders, size limit for mail files, save scans as CSV, folder for saved scans, and how long to wait for an online service. Saved in `~/.mailintel/settings.json`.
  - *Risk scoring*: one row per finding with a switch, your points and the default; the Low / Medium / High ranges; Save Changes and Reset to Default. The rules are used by every page and by the command line, and are kept per user account in `~/.mailintel/scoring_rules.json`. Findings that were detected but never scored before (header checks, OTX, abuse.ch, Shodan, Tor / VPN, ...) are listed too and are off until you tick them.
  - *Detection rules*: which rules run, with what options, plus your own rules and lists (see below).
- **Detection results**: the mail view lists every rule that matched, what it found, and whether it gives points. Right-click an indicator (Dash or Intel) to find it in the whitelist or to open the blacklist form with its value.

---

## 🧩 Detection Rules, Whitelist & Blacklist

```
mail -> rules that are on -> findings -> whitelist / blacklist -> points (Risk scoring) -> Low / Medium / High
```

- **Rules** and **Advanced rules**: 104 rules in 11 categories: sender, subject, links, QR codes, files, online lookups, headers, mail content, web attack code in links (SQL injection, XSS, SSRF, ...), commands and scripts (PowerShell, LOLBins, persistence, ...) and hiding tricks (base64, HTML smuggling, ...). Each has an on/off switch, a severity and its own options; most lists end with **Other** for your own entry. Switching a rule off means it is not looked for at all.
- **A finding is not a score.** New rules only report. Tick them in *Risk scoring* if they should give points.
- **Custom rules**: one or more conditions (link, domain, IP, subject, text, any header, attachment, file hash, QR code, number of links, ...) joined with AND / OR; contains, does not contain, exact, starts / ends with, `*` `?` pattern, regular expression, at least / at most. Rules are data, never program code, and regular expressions run in linear time, so a bad pattern cannot freeze a scan.
- **Whitelist** = a list with tick boxes. It holds the entries you add and the indicators of the open scan. Adding an entry trusts nothing: only entries you **tick and save** are whitelisted; untick and save to end the trust.
- **Blacklist** = manual entry only. Type an indicator and press **Add to Blacklist**; it is active at once. Nothing found in a scan is ever added by itself.
- Both lists take domains, links, IPs or networks, file hashes, e-mail addresses, QR content and file names. One indicator can be on one list only. If several active entries fit, the most exact one decides (link > domain > parent domain; single IP > network). A whitelisted indicator stays visible but gives no points. Other findings of the mail, reports of lookup services, and attack signs inside a link of a trusted site (dangerous file, forwarding, disguised address, attack code) still count.
- **What it cannot see**: MailIntel reads mail files. Techniques that need network logs, a sandbox or an endpoint agent (DNS tunnelling, beaconing, running malware, ...) are listed as *Not available* with what they would need.

Everything is kept per user account beside the settings file (`~/.mailintel/`): `detection_rules.json`, `indicator_lists.json`, `audit_log.jsonl` (history of changes) and your own version of the rule files. QR codes are read on your computer; no mail content is sent anywhere.

---

## 🐳 Docker Deployment

Run MailIntel headlessly inside an isolated container:

```bash
# Build the Docker image
docker build -t mailintel:latest .

# Run CLI analysis on a mounted directory of .eml samples
docker run --rm -v $(pwd)/tests/fixtures:/workspace/samples \
    mailintel:latest scan /workspace/samples
```

---

## 🧪 Testing & Code Quality

MailIntel maintains comprehensive test coverage across all forensic, parsing, scoring and correlation engines.

```bash
# Run the complete test suite
pytest -v

# Run the Ruff linter
ruff check .

# Run the Mypy static type checker
mypy core cli
```

---

## 📄 License
This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
