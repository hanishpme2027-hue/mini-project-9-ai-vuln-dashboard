# Mini Project 9 Report — AI-Assisted Vulnerability Prioritisation Dashboard

**Prepared by:** Hanish P.  
**Report Date:** December 23, 2026  
**Source Archive:** `AI-Vulnerability-Prioritisation-Dashboard.zip`  
**SHA-256 Checksum:** `3b41a5f89a218f4448bd549345d2e41b201b3ef402bac4e2297dbe0083ef6773`  
**Intended GitHub Account:** `hanishpme2027-hue` (upload pending authentication)  
**Usage Context:** Academic / controlled virtual lab cybersecurity capstone

> **Evidence Integrity Statement:** Every technical metric, finding, port status, checksum, and risk-reduction calculation in this report is derived strictly from `AI-Vulnerability-Prioritisation-Dashboard.zip`, the verified 6-page Mini Project 7 PDF report, and the official NVD CVSS v3.1 score for `CVE-2017-0143`. Because the Mini Project 8 PDF was not attached, zero Project 8 findings have been fabricated.

---

## 1. Executive Summary

Mini Project 9 delivers an **offline-first, explainable AI-Assisted Vulnerability Prioritisation Dashboard** that consolidates network vulnerability findings from **Mini Project 7** and stages the eight host-hardening domains required for **Mini Project 8** (Windows/Linux Security Assessment).

- **Baseline Portfolio Risk Score:** **87 / 100 (Grade F — Critical Exposure)** across 3 active non-informational findings plus 1 informational baseline observation (`F-04`).
- **Highest-Priority Vulnerability:** `F-01` — SMBv1 MS17-010 Remote Code Execution (`CVE-2017-0143`, NVD CVSS v3.1 `8.8 HIGH`) ranked **#1** with an AI Priority Score of **92 / 100 (Critical P0)**.
- **Fastest Risk Reduction:** Applying the two immediate controls (`REM-01` patch/isolate + `REM-02` disable SMBv1) drops `F-01` from `92` to `25` and lowers total portfolio risk from **87 → 65**. Applying all five recommended remediations reduces portfolio risk to **16 / 100 (Grade A)**.
- **Packaging Quality:** The deliverable archive compresses **171,023 bytes** across **11 self-contained files** into **50,736 bytes** (29.7% of raw size), requires zero external CDNs or Node.js dependencies, and passes CRC integrity testing.

---

## 2. Archive Inventory & Integrity Verification

| File Path (Inside ZIP) | Raw Size | Compressed | CRC-32 | Role |
|---|---:|---:|---|---|
| `ai-vuln-prioritisation-dashboard/index.html` | 7,803 B | 2,323 B | `53404ca4` | Multi-view offline dashboard entry point |
| `ai-vuln-prioritisation-dashboard/styles.css` | 25,197 B | 5,700 B | `3942887e` | Light/dark responsive UI & print stylesheet |
| `ai-vuln-prioritisation-dashboard/data/assessment-data.js` | 30,919 B | 9,342 B | `3e37a2d3` | Verified MP7 dataset & MP8 8-domain checklist |
| `ai-vuln-prioritisation-dashboard/data/assessment-snapshot.json` | 3,233 B | 978 B | `576a3202` | Structured JSON consumed by Python CLI |
| `ai-vuln-prioritisation-dashboard/data/project8-import-template.json` | 2,407 B | 523 B | `63939895` | Guided JSON import template for MP8 |
| `ai-vuln-prioritisation-dashboard/data/project8-import-template.csv` | 607 B | 221 B | `b2ad1e09` | Guided CSV import template for MP8 (9 rows incl. header) |
| `ai-vuln-prioritisation-dashboard/js/ai-engine.js` | 14,481 B | 5,327 B | `fb86a9be` | Weighted prioritisation engine, simulator & local Q&A |
| `ai-vuln-prioritisation-dashboard/js/charts.js` | 13,220 B | 3,941 B | `a578924c` | Pure-SVG gauge, donut, radar, matrix & comparison bars |
| `ai-vuln-prioritisation-dashboard/js/app.js` | 62,079 B | 15,393 B | `2ee7fced` | State manager, import/export, modals & persistence |
| `ai-vuln-prioritisation-dashboard/scripts/prioritise.py` | 4,921 B | 1,985 B | `6ffadbf5` | Zero-dependency Python 3 CLI scorer |
| `ai-vuln-prioritisation-dashboard/README.md` | 6,156 B | 3,009 B | `155a11cb` | Setup, methodology, schema & integrity guide |
| **Total (11 files)** | **171,023 B** | **50,736 B** | — | **100% offline, zero external CDN dependencies** |

---

## 3. Verified Mini Project 7 Findings & Rankings

| Rank | ID | Project | Finding | CVSS | AI Score | Tier | Target SLA |
|---:|---|---|---|---:|---:|---|---|
| #1 | `F-01` | MP7 | SMBv1 MS17-010 RCE (`CVE-2017-0143`) | 8.8 (NVD) | **92** | Critical (P0) | Immediate (0–24 h) |
| #2 | `F-02` | MP7 | Legacy EOL OS (Windows 7 SP1) | 7.5 (est.) | **78** | High (P1) | High (7–30 d / isolate) |
| #3 | `F-03` | MP7 | Exposed RPC/NetBIOS/SMB Services | 5.8 (est.) | **68** | High (P1) | Within 1 week |
| #4 | `F-04` | MP7 | Remote Desktop Port Closed (`3389/tcp`) | 0.0 | **15** | Informational | Ongoing monitoring |

- **Preserved Discrepancy:** Nmap scan targets `10.10.10.20` (MAC `00:0C:29:CD:F8:1C`, VMware OUI); separate Windows `ipconfig` screenshot shows `192.168.5.131/24` (GW `192.168.5.2`, `C:\Users\vboxuser`).
- **Missing NSE Output:** `smb-security-mode` output is not visible in the screenshot.
- **Excluded Historical Context:** 5 carried-over Metasploitable 2 findings (1 Critical, 4 High) from Projects 5 & 6 are excluded from active KPI totals.

---

## 4. What-If Remediation Risk Reduction Analysis

| Scenario Applied | `F-01` | `F-02` | `F-03` | Portfolio Risk | Grade | Δ vs Baseline |
|---|---:|---:|---:|---:|---|---:|
| **Baseline (no fixes)** | 92 | 78 | 68 | **87** | F | — |
| `REM-01` only (Patch / Isolate MS17-010) | 39 | 78 | 68 | **71** | D | −16 |
| `REM-01 + REM-02` (Add Disable SMBv1) | 25 | 78 | 37 | **65** | D | −22 |
| `REM-01 + REM-02 + REM-04` (Add Firewall / Service Hardening) | 25 | 78 | 19 | **63** | C | −24 |
| **All 5 Remediations (`REM-01`..`REM-05`, incl. OS Upgrade)** | **16** | **10** | **17** | **16** | **A** | **−71** |

---

## 5. Mini Project 8 Control Coverage (Awaiting PDF)

All 8 required domains (`P8-01` User account security, `P8-02` Password policies, `P8-03` Firewall configurations, `P8-04` Running services, `P8-05` File permissions, `P8-06` Security updates, `P8-07` Audit logs, `P8-08` Antivirus and endpoint protection) are staged inside the dashboard for inline editing or JSON/CSV import (`P8-04` and `P8-06` carry partial MP7 cross-references).

---

## 6. Verification & GitHub Upload Next Steps

- Python CLI scorer (`python scripts/prioritise.py`), JSON/CSV templates, HTML asset references, JS delimiter balance, and `zipfile.testzip()` CRC integrity all passed.
- Direct upload to GitHub user **`hanishpme2027-hue`** requires authenticated access (`git`/`gh` are not currently installed and no GitHub plugin account is connected). Install and sign in to the official GitHub plugin in Antigravity, then confirm your target repository name (e.g., `mini-project-9-ai-vuln-dashboard`) to push directly.
