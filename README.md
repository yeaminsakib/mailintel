# 🛡️ MailIntel — Email DFIR & Threat Intelligence Platform

[![CI](https://github.com/yeaminsakib/mailintel/actions/workflows/ci.yml/badge.svg)](https://github.com/yeaminsakib/mailintel/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)

**MailIntel** is an enterprise-grade Digital Forensics and Incident Response (DFIR) platform engineered for rapid triage, automated IOC extraction, multi-feed enrichment, explainable risk scoring and attack campaign clustering.

**No database.** Every scan is saved as two plain CSV files in a central folder, with the same date-time stamp:

```
scan_data/
├── mail/mails_2026-11-28_19-45-03.csv   # one row per mail: header fields, full header data, full body
└── ioc/iocs_2026-11-28_19-45-03.csv     # one row per indicator: type, value, where found, which mail
```

The Graph page draws from the mail + IOC file you pick. Delete old files whenever you like; nothing else depends on them. Cells that start like a spreadsheet formula (`=`, `+`, `-`, `@`) get a leading `'`, so opening a file in Excel never runs mail content as a formula.

---

## 🏛️ System Architecture

```mermaid
flowchart TD
    subgraph INGESTION ["1. Ingestion & Forensic Parsing"]
        EML[".eml RFC 5322 Corpus"] --> PARSER["MIME & Header Parser (core/parser)"]
        PARSER --> MIME["Body & MIME Decode"]
        PARSER --> ATTACH["Attachment Hasher (MD5, SHA-1, SHA-256)"]
        PARSER --> AUTH["Auth Results (SPF, DKIM, DMARC)"]
        PARSER --> HOPS["Received Hop Analyzer (Origin IP)"]
    end

    subgraph IOC_EXTRACTION ["2. IOC Extraction & Whitelist Policy"]
        MIME & ATTACH & HOPS --> EXTRACT["Regex & AST Extractors (core/ioc)"]
        EXTRACT --> DEFANG["Automated Defanging & Normalization"]
        DEFANG --> WL{"Contextual Whitelist (data/whitelist.yaml)"}
    end

    subgraph ENRICHMENT ["3. Multi-Feed Threat Enrichment"]
        WL -->|Valid IOCs| MGR["Enrichment Manager"]
        MGR --> VT["VirusTotal v3 API"]
        MGR --> ABIP["AbuseIPDB API"]
        MGR --> ABCH["abuse.ch (URLhaus, MalwareBazaar)"]
        MGR --> OTX["AlienVault OTX"]
        MGR --> RDAP["RDAP / WHOIS (Domain Age)"]
    end

    subgraph SCORING_CORRELATION ["4. Explainable Scoring & Clustering"]
        MGR --> SCORER["Explainable Risk Scorer (0-100) (core/scoring)"]
        AUTH --> SCORER
        SCORER --> MITRE["MITRE ATT&CK Mapper (data/mitre_map.yaml)"]
        SCORER --> CLUSTER["Campaign Clusterer (TF-IDF & IOC Jaccard)"]
        CLUSTER --> GRAPH["NetworkX Attack Infrastructure Graph"]
    end

    subgraph SESSION ["5. Scan Session & CSV files"]
        SCORER & CLUSTER --> MEM["ScanSession in memory (core/scan.py)"]
        MEM --> DEDUP["Duplicate files in a folder skipped (SHA-256)"]
        MEM --> CSV[("scan_data/mail + scan_data/ioc CSV per scan (core/scan_csv.py)")]
    end

    subgraph PRESENTATION ["6. Interfaces"]
        MEM --> GUI["PyQt6 Cyberpunk Dark Dashboard (app/)"]
        CSV --> GUI
        MEM --> CLI["Headless Typer CLI (cli/main.py)"]
    end
```

---

## ✨ Key Features

- **Forensic MIME & Header Analysis**:
  - Full MIME multipart walking and character set decoding.
  - Received hop chain analysis extracting the true originating sender IP.
  - SPF, DKIM, and DMARC alignment and authentication evaluation.
  - Attachment extraction with MD5, SHA-1, and SHA-256 hashing.
- **Explainable Risk Scoring (0–100)**:
  - Transparent point-attribution model with full mathematical breakdowns.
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

# 2. Scan and run live threat intelligence lookups on the indicators
mailintel scan ./tests/fixtures --enrich

# 3. Run empirical evaluation harness (benchmark corpus, ROC/PR curves, ML baseline)
mailintel evaluate --size 100 --output ./evaluation/output
```

---

## 📊 Empirical Evaluation & Benchmarking

MailIntel includes a scientific evaluation harness located in `evaluation/` to empirically validate IOC extraction accuracy, score discriminability, false positive rates, and forensic efficacy against realistic corpora (phishing honeypot samples as positives vs. SpamAssassin ham as negatives).

### Benchmark Highlights

- **IOC Extraction Accuracy**:
  - Evaluated against a rigorous 14-sample ground-truth benchmark covering corporate lures (PayPal, Microsoft 365, DHL, Apple, Chase) and legitimate enterprise traffic (AWS, GitLab MRs, internal IT).
  - **IPv4 Extraction**: **100% Precision / 100% Recall (F1 = 1.000)**
  - **Domain Extraction**: **92.3% Precision / 100% Recall (F1 = 0.960)**
  - **URL Extraction**: **100% Precision / 100% Recall (F1 = 1.000)**
  - **Overall Extraction**: **95.6% Precision / 100% Recall (F1 = 0.977)**

- **Score Discriminability & ROC/PR Curves**:
  - **Phishing Score Distribution**: Mean = 71.18, Median = 72.00, IQR = [60.00, 80.00]
  - **Ham Score Distribution**: Mean = 5.24, Median = 0.00, IQR = [0.00, 10.00]
  - **Separation Effect Size (Cohen's d)**: **5.589** (Extremely large class separation)
  - **AUROC**: **0.9996** | **AUPRC**: **0.9997**
  - **Optimal Operating Threshold**: **27.00** (Youden's J = 0.980, achieving 98.0% TPR at 0.0% FPR)

- **Rule-Based vs. ML Baseline Comparison**:
  - Evaluates rule-based heuristic scoring against a **5-Fold Stratified Cross-Validation TF-IDF + 12 Forensic Header Features** Logistic Regression baseline and an **Ensemble Model**:
  
  | Model | Accuracy | Precision | Recall | F1 Score | AUROC | AUPRC |
  | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
  | **Rule-Based (MailIntel)** | **99.00%** | **100.00%** | **98.00%** | **0.9899** | **0.9996** | **0.9997** |
  | **ML Baseline (TF-IDF + Headers)** | **100.00%** | **100.00%** | **100.00%** | **1.0000** | **1.0000** | **1.0000** |
  | **Hybrid Ensemble** | **99.00%** | **100.00%** | **98.00%** | **0.9899** | **0.9996** | **0.9997** |

- **Generated Research Figures & Reports**:
  - Run `mailintel evaluate --plots` to generate 300 DPI publication-ready figures in `evaluation/output/`:
    - `score_distribution.png`: Box plots and violin/KDE distributions of phishing vs. ham scores.
    - `roc_curves.png`: Receiver Operating Characteristic curve comparing Rule-Based, ML, and Ensemble.
    - `pr_curves.png`: Precision-Recall curves illustrating resilience under class imbalance.
    - `ioc_extraction_performance.png`: Grouped Precision/Recall/F1 metrics per indicator type.
    - `ml_feature_coefficients.png`: Top positive (phishing) and negative (ham) logistic regression weights.
    - `evaluation_report.md`: Complete academic thesis chapter detailing the evaluation methodology.

---

## 🖥️ Graphical User Interface (GUI)

Launch the interactive PyQt6 dark-themed analyst dashboard:

```bash
python main.py
```

### Dashboard Capabilities:
- **Dash View**: KPI cards for the current scan, the IOC table with IOC risk and mail risk (HIGH / LOW), and the full mail an indicator came from. **Clean All** clears the screen (the saved CSV files stay).
- **Graph View**: pick a saved **Mail file** and **IOC file** (each list shows every saved file, newest first, and ends with **Browse...** to open a file from anywhere; the IOC file with the same time stamp as the mail file is chosen for you). Then Sending IP / domain → recipients with mail counts, or **Campaigns → what they share**: which mails belong together and why, with a short written summary in the side panel.
- **Intel View (IP Intelligence)**: every IP of the current scan or of any saved IOC file, with where it was found (sending server / relay / body) and in how many mails. **Real?** tells public internet addresses from private, reserved and documentation ranges, and after a lookup flags Tor exits, VPNs / proxies and cloud hosting. **Analyse** looks the real IPs up at the ticked services: location and network (ipwho.is without a key, IPinfo with a token), open ports / tags / CVEs (Shodan InternetDB, no key), and with API keys AbuseIPDB, VirusTotal and AlienVault OTX. Private and reserved IPs are never sent anywhere. The other tabs show the services' status and the observed MITRE ATT&CK techniques.
- **Config View**: Secure API key management (`keyring`), whitelist configuration, and score factor tuning.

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

## 📁 Repository Structure

```
mailintel/
├── app/                      # PyQt6 desktop UI
│   ├── dashboard.py          # Main window: Dash, Graph, Intel and Config pages
│   ├── graph_view.py         # Locked-down web page that shows the attack graph
│   ├── workers.py            # Background QThread scan / enrichment workers
│   └── theme.py              # Dark theme (QSS)
├── cli/                      # Typer CLI: `mailintel scan | evaluate`
├── core/
│   ├── correlation/          # Campaign clustering & NetworkX graph engine
│   ├── enrichment/           # VirusTotal, AbuseIPDB, abuse.ch, OTX, RDAP + rate limiting
│   ├── ioc/                  # Extractors, normalisation, defanging, whitelist, per-mail flags
│   ├── mapping/              # MITRE ATT&CK technique mapper
│   ├── parser/               # EML parser, MIME decoding, headers, attachment hashing
│   ├── scoring/              # Explainable 0-100 risk scoring (per indicator and per mail)
│   ├── scan.py               # Folder scan into an in-memory ScanSession
│   └── scan_csv.py           # Save / load a scan as mail + IOC CSV files
├── evaluation/               # Evaluation and benchmarking harness (extraction, scoring, ML baseline)
├── data/                     # Editable configuration; datasets stay local (see data/DATASETS.md)
│   ├── scoring_weights.yaml  # Risk-score weights, changeable without code changes
│   ├── mitre_map.yaml        # MITRE ATT&CK technique mappings
│   ├── whitelist.yaml        # Domain and infrastructure whitelist rules
│   ├── brands.txt            # Brand names for homoglyph / typosquat detection
│   └── DATASETS.md           # What the local dataset folders are
├── docs/                     # Scoring model
├── tests/                    # Unit and integration tests; sample mails in tests/fixtures
├── main.py                   # GUI entry point (`python main.py`)
├── cli.py                    # `python cli.py ...` shim for the CLI
├── Dockerfile                # Headless CLI container
├── pyproject.toml            # Packaging and dependency specification
└── .github/workflows/ci.yml  # GitHub Actions CI (pytest + ruff + mypy)
```

---

## 📄 License
This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
