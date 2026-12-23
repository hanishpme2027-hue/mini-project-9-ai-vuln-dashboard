# Mini Project 9 — AI-Assisted Vulnerability Prioritisation Dashboard

**Prepared by:** Hanish P.  
**Purpose:** Academic / controlled virtual lab cybersecurity capstone integrating **Mini Project 7** (Vulnerability Assessment of a Controlled Network) and **Mini Project 8** (Windows / Linux Security Assessment) into an interactive, explainable AI-assisted risk prioritisation dashboard.

---

## Quick Start (100% Offline — No Install Required)

1. Unzip the archive to any folder.
2. Double-click **`index.html`** to open the dashboard directly in Chrome, Edge, Firefox, or Brave.
3. No build step, web server, Node.js, or internet CDN connection is required.

### Optional Python CLI Scorer
Run the same explainable prioritisation formula from the terminal (Python 3 standard library only):

```bash
python scripts/prioritise.py
python scripts/prioritise.py --export-csv ranked-findings.csv
```

---

## Evidence Integrity Policy

- **Mini Project 7 (Verified from 6-page PDF):**
  - Scanned target: `10.10.10.20` (Kali Linux VM, Nmap 7.94, `2026-12-17 13:03 -0500`) — Windows 7 Home Basic 7601 SP1, MAC `00:0C:29:CD:F8:1C` (VMware).
  - Open TCP ports: `135` (`msrpc`), `139` (`netbios-ssn`), `445` (`microsoft-ds`). Closed TCP port: `3389` (`ms-wbt-server`).
  - Findings `F-01` through `F-04` faithfully preserved (`F-01`: SMBv1 MS17-010 / `CVE-2017-0143`, NVD CVSS v3.1 **8.8 HIGH**; `F-02`: Windows 7 SP1 EOL; `F-03`: exposed legacy network services; `F-04`: TCP 3389 closed informational).
  - **Preserved Discrepancy:** Separate Windows `ipconfig` screenshot shows `192.168.5.131/24` (gateway `192.168.5.2`, profile `C:\Users\vboxuser`). Kept distinct rather than silently merged.
  - **Missing NSE Output:** `smb-security-mode` was requested in the Nmap command but no output is visible in the screenshot; SMB signing and guest authentication are not asserted.
  - **Historical Context Segregated:** The 5 carried-over Metasploitable 2 findings (1 Critical, 4 High) from Mini Projects 5 & 6 are excluded from active KPI totals and shown only in the separated Historical Context card.

- **Mini Project 8 (Awaiting Report Attachment — Zero Fabricated Findings):**
  - Because the Mini Project 8 PDF was not attached when this package was generated, all 8 required domains start as `Not Assessed` (with partial cross-references to Mini Project 7 noted on `Running services` and `Security updates`):
    1. User account security (`P8-01`)
    2. Password policies (`P8-02`)
    3. Firewall configurations (`P8-03`)
    4. Running services (`P8-04`)
    5. File permissions (`P8-05`)
    6. Security updates (`P8-06`)
    7. Audit logs (`P8-07`)
    8. Antivirus and endpoint protection (`P8-08`)
  - Use the **Project 8 Checklist** tab to record actual Windows/Linux findings inline, import a filled `data/project8-import-template.json` or `.csv`, or click **Preview Illustrative Demo** (clearly watermarked `DEMO` and never enabled by default).

---

## Explainable AI Prioritisation Formula

Each finding receives a **0–100 AI Priority Score** computed from six normalized weighted factors (customizable live in the **AI Priority Queue** tab):

| Factor | Default Weight | Purpose |
|---|---:|---|
| Base Severity (CVSS) | 30% | Official NVD CVSS v3.1 score (`CVE-2017-0143`: 8.8) or aligned heuristic |
| Exploitability / RCE | 25% | Remote code execution, wormability, or attack-enabler impact |
| Network Exposure | 15% | Reachable open ports / active attack surface |
| Platform EOL Risk | 15% | Amplification from unsupported OS lifecycle (Windows 7 SP1) |
| Evidence Confidence | 10% | Verified scan output vs unverified/demo data |
| Remediation Leverage | 5% | Quick-win bonus for fast, high-reduction fixes |

**Priority Tiers:** `85–100` Critical (P0) • `65–84` High (P1) • `40–64` Medium (P2) • `20–39` Low (P3) • `<20` / Informational baseline.

**Portfolio Risk Posture Score:** `0.6 × peak_active_score + 0.4 × mean_active_score`.

---

## Package Structure

```text
ai-vuln-prioritisation-dashboard/
├── index.html                        # Offline multi-view dashboard entry point
├── styles.css                        # Light/dark theme & print-ready stylesheet
├── data/
│   ├── assessment-data.js            # Verified MP7 dataset + MP8 8-domain checklist
│   ├── assessment-snapshot.json      # JSON snapshot consumed by Python CLI
│   ├── project8-import-template.json # Guided JSON import template for MP8
│   └── project8-import-template.csv  # Guided CSV import template for MP8
├── js/
│   ├── ai-engine.js                  # Weighted prioritisation engine, simulator & local Q&A
│   ├── charts.js                     # Offline pure-SVG gauge, donut, radar, matrix & bars
│   └── app.js                        # Interactive UI controller, import/export & persistence
├── scripts/
│   └── prioritise.py                 # Zero-dependency Python CLI scorer
└── README.md                         # Documentation & usage guide
```

---

## Dashboard Features

- **Executive Overview:** KPI strip, AI Triage Brief, Risk Posture Gauge, Priority Tier Donut, 8-Domain Control Radar, AI vs Base CVSS comparison bars, and clickable 5×5 Risk Matrix.
- **AI Priority Queue:** Interactive policy weight sliders (`Balanced`, `Exploit-First`, `Quick Wins`), search & filters, and explainable factor-contribution modal.
- **Project 7 Evidence:** Side-by-side host cards (`10.10.10.20` vs `192.168.5.131`), TCP port table, NSE script verification cards, command log, limitations, and segregated historical context.
- **Project 8 Checklist:** All 8 Windows/Linux domains with OS-specific audit checks, MP7 cross-references, inline editor modal, JSON/CSV importer, and optional clearly-badged demo mode.
- **What-If Simulator:** Toggle the 5 MP7 recommended remediations to preview live residual risk reduction.
- **AI Risk Assistant:** Local grounded Q&A panel (zero hallucinations, zero API keys required).
- **Exports:** One-click export to **JSON**, **CSV**, **Markdown Brief**, and **Print / Save as PDF**.
