/**
 * Mini Project 9 — AI-Assisted Vulnerability Prioritisation Dashboard
 * Grounded Dataset: Mini Project 7 (verified PDF) + Mini Project 8 (awaiting report upload)
 * Prepared for: Hanish P.
 *
 * IMPORTANT DATA INTEGRITY POLICY:
 * - Every Mini Project 7 record maps directly to the attached 6-page PDF report.
 * - Unverified discrepancies (10.10.10.20 vs 192.168.5.131, missing smb-security-mode output)
 *   are preserved explicitly rather than silently merged or assumed.
 * - Historical Metasploitable 2 findings (Projects 5 & 6) are isolated outside active totals.
 * - Mini Project 8 PDF was not attached; its 8 domains start as "Not Assessed" checkpoints.
 *   No Project 8 vulnerabilities are fabricated.
 */

window.ASSESSMENT_DATA = {
  meta: {
    dashboardTitle: "Mini Project 9 — AI-Assisted Vulnerability Prioritisation Dashboard",
    shortTitle: "AI Vulnerability Prioritisation",
    subtitle: "Evidence-Grounded Risk Triage for Controlled Network & Host Security Assessments",
    preparedBy: "Hanish P.",
    academicNote:
      "Prepared for academic / training use. Testing documented here is limited to supplied lab evidence and authorized, controlled virtual environments.",
    generatedDate: "2026-12-23",
    sources: [
      {
        id: "MP7",
        name: "Mini Project 7 — Vulnerability Assessment of a Controlled Network",
        status: "verified",
        statusLabel: "Verified from PDF (6 pages)",
        environment: "Kali Linux VM (Nmap 7.94) • Windows 7 Home Basic 7601 SP1",
        scanTimestamp: "2026-12-17 13:03 -0500",
        notes: "Includes Nmap scan output screenshot and separate Windows ipconfig screenshot."
      },
      {
        id: "MP8",
        name: "Mini Project 8 — Windows/Linux Security Assessment",
        status: "pending",
        statusLabel: "Report PDF Not Attached — Awaiting Evidence",
        environment: "Windows & Linux host hardening controls (8 required domains)",
        scanTimestamp: "Pending upload / entry",
        notes:
          "All 8 required examination points are pre-staged for interactive entry, JSON/CSV import, or optional clearly-badged demo preview."
      }
    ]
  },

  evidenceDiscrepancy: {
    id: "DISC-01",
    severity: "Warning",
    title: "Target IPv4 Mapping Discrepancy (Unverified)",
    summary:
      "The Kali Linux ping/Nmap screenshot scans 10.10.10.20, while the separate Windows ipconfig screenshot displays 192.168.5.131/24 (gateway 192.168.5.2). Both observations are preserved independently.",
    details: [
      "Scanned Target (Figure 2, p. 4): 10.10.10.20 • MAC 00:0C:29:CD:F8:1C (VMware OUI) • Hostname WINDOWS7 • Workgroup WORKGROUP.",
      "Windows ipconfig Screenshot (Figure 1, p. 3): 192.168.5.131 / 255.255.255.0 • Default Gateway 192.168.5.2 • Adapter: Local Area Connection 2 • Prompt user: C:\\Users\\vboxuser.",
      "Note: Different subnets (10.10.10.0/24 vs 192.168.5.0/24) and distinct virtualization indicators (VMware MAC OUI vs vboxuser profile) require confirmation before treating both captures as the same host."
    ],
    action: "Confirm virtual lab adapter mapping, NAT/routing configuration, or VM identity before final sign-off."
  },

  hosts: [
    {
      id: "HOST-WIN7-SCAN",
      label: "Scanned Target (Nmap)",
      ip: "10.10.10.20",
      subnet: "Not shown in scan output",
      gateway: "Not shown in scan output",
      os: "Windows 7 Home Basic 7601 Service Pack 1 (6.1)",
      cpe: "cpe:/o:microsoft:windows_7::sp1",
      computerName: "windows7",
      netbiosName: "WINDOWS7",
      workgroup: "WORKGROUP",
      mac: "00:0C:29:CD:F8:1C (VMware)",
      source: "MP7 — Figure 2 (p. 4)",
      pingStats: "4 transmitted, 4 received, 0% packet loss • time 3006ms • ttl=128 • rtt min/avg/max/mdev = 2.155/103.890/297.478/127.166 ms",
      nmapLatency: "0.00097s latency • scanned in 9.74s",
      mappingStatus: "Unverified against ipconfig host",
      role: "Primary scanned target"
    },
    {
      id: "HOST-WIN7-IPCFG",
      label: "Windows Config Screenshot (ipconfig)",
      ip: "192.168.5.131",
      subnet: "255.255.255.0 (/24)",
      gateway: "192.168.5.2",
      ipv6LinkLocal: "fe80::ade9:fb22:3d61:75c3%13",
      os: "Microsoft Windows [Version 6.1.7601]",
      adapter: "Ethernet adapter Local Area Connection 2",
      dnsSuffix: "localdomain",
      tunnelAdapter: "isatap.localdomain (Media disconnected)",
      observedUser: "C:\\Users\\vboxuser",
      source: "MP7 — Figure 1 (p. 3)",
      mappingStatus: "Unverified against scanned IP (10.10.10.20)",
      role: "Separate screenshot evidence"
    }
  ],

  commands: [
    {
      step: 1,
      host: "Kali Linux VM",
      command: "ping 10.10.10.20",
      purpose: "Verify ICMP reachability to target",
      result: "4 packets transmitted, 4 received, 0% packet loss (ttl=128, avg 103.890 ms)",
      sourcePage: "p. 3–4"
    },
    {
      step: 2,
      host: "Kali Linux VM (Nmap 7.94)",
      command: "nmap -Pn -sV -p 135,139,445,3389 --script smb-vuln-ms17-010,smb-security-mode,smb-os-discovery 10.10.10.20",
      purpose: "Version detection, MS17-010 safe vulnerability check, SMB security mode, OS discovery",
      result: "3 open ports (135, 139, 445), 1 closed (3389); MS17-010 VULNERABLE (CVE-2017-0143); OS Windows 7 Home Basic 7601 SP1; smb-security-mode output not visible",
      sourcePage: "p. 3–4"
    },
    {
      step: 3,
      host: "Windows VM (vboxuser)",
      command: "ipconfig",
      purpose: "Inspect local IPv4 address, subnet mask, and default gateway",
      result: "192.168.5.131 / 255.255.255.0 • Default Gateway 192.168.5.2 • Local Area Connection 2",
      sourcePage: "p. 3"
    }
  ],

  ports: [
    {
      port: "135/tcp",
      state: "Open",
      service: "msrpc",
      identification: "Microsoft Windows RPC",
      exposureRisk: "Medium",
      note: "Endpoint mapper reachable on scanned host; restrict to trusted lab hosts if unnecessary.",
      host: "10.10.10.20",
      sourcePage: "p. 4–5"
    },
    {
      port: "139/tcp",
      state: "Open",
      service: "netbios-ssn",
      identification: "Microsoft Windows netbios-ssn",
      exposureRisk: "Medium",
      note: "Legacy NetBIOS Session Service exposed; supports SMB over NetBIOS.",
      host: "10.10.10.20",
      sourcePage: "p. 4–5"
    },
    {
      port: "445/tcp",
      state: "Open",
      service: "microsoft-ds",
      identification: "Windows 7 Home Basic 7601 SP1 microsoft-ds (workgroup: WORKGROUP)",
      exposureRisk: "High",
      note: "Direct SMB exposure associated with MS17-010 (CVE-2017-0143) detection.",
      host: "10.10.10.20",
      sourcePage: "p. 4–5"
    },
    {
      port: "3389/tcp",
      state: "Closed",
      service: "ms-wbt-server",
      identification: "Remote Desktop service not reachable on this port",
      exposureRisk: "Informational",
      note: "Closed at scan time; reduces immediate RDP brute-force/BlueKeep exposure on TCP 3389.",
      host: "10.10.10.20",
      sourcePage: "p. 4–5"
    }
  ],

  nseScripts: [
    {
      script: "smb-vuln-ms17-010",
      status: "VULNERABLE",
      badge: "high",
      summary: "Remote Code Execution vulnerability in Microsoft SMBv1 servers (MS17-010) — CVE-2017-0143 (Risk factor: HIGH; Disclosure: 2017-03-14).",
      caveat: "Safe vulnerability check only; no exploitation was performed.",
      references: [
        "https://blogs.technet.microsoft.com/msrc/2017/03/14/customer-guidance-for-wannacrypt-attacks/",
        "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2017-0143",
        "https://technet.microsoft.com/en-us/library/security/ms17-010.aspx"
      ],
      sourcePage: "p. 4–5"
    },
    {
      script: "smb-os-discovery",
      status: "COLLECTED",
      badge: "info",
      summary: "OS: Windows 7 Home Basic 7601 Service Pack 1 (6.1) • CPE: cpe:/o:microsoft:windows_7::sp1 • Computer name: windows7 • NetBIOS: WINDOWS7 • Workgroup: WORKGROUP.",
      caveat: "Identifies an obsolete OS platform past routine security support.",
      references: [],
      sourcePage: "p. 4–5"
    },
    {
      script: "smb-security-mode",
      status: "NOT VISIBLE",
      badge: "pending",
      summary: "Requested in the Nmap command line, but no corresponding output appears in the supplied terminal screenshot.",
      caveat: "No conclusion about SMB signing or guest authentication is made.",
      references: [],
      sourcePage: "p. 5–6"
    }
  ],

  /**
   * Verified Project 7 Findings (active assessment totals).
   * Factor scores (0-100) feed the transparent AI-Assisted Prioritisation Engine.
   * CVSS note: Only CVE-2017-0143 carries an official NVD CVSS v3.1 score (8.8 HIGH).
   * Other items use clearly labeled heuristic severity estimates aligned with report priority.
   */
  findings: [
    {
      id: "F-01",
      project: "MP7",
      category: "Security Updates / Network Vulnerability",
      p8DomainId: "P8-06",
      title: "SMBv1 MS17-010 Remote Code Execution Vulnerability",
      asset: "10.10.10.20 (windows7)",
      osScope: "Windows",
      reportSeverity: "High",
      cve: "CVE-2017-0143",
      cvssScore: 8.8,
      cvssSource: "NVD CVSS v3.1 (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)",
      cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
      status: "Open",
      evidenceBasis: "Verified — MP7 PDF (p. 2, 4, 5)",
      evidenceSummary:
        "Nmap smb-vuln-ms17-010 script reports VULNERABLE for CVE-2017-0143 on TCP 445 (disclosure 2017-03-14). Exploitation was NOT performed; impact is assessed as potential.",
      likelihood: 5, // 1-5 scale for Risk Matrix
      impact: 5,     // 1-5 scale for Risk Matrix
      factors: {
        cvss: 88,        // Based on NVD 8.8
        exploit: 98,     // Weaponizable RCE wormable vector (EternalBlue / WannaCry family)
        exposure: 92,    // Port 445/tcp directly reachable on lab network
        eol: 90,         // Windows 7 Home Basic SP1 EOL amplifies unpatched exposure
        confidence: 95,  // Directly verified by Nmap NSE output screenshot
        quickWin: 88     // Disabling SMBv1 / isolating host / applying MS17-010 patch is fast & high impact
      },
      remediationIds: ["REM-01", "REM-02", "REM-05"],
      remediationSummary:
        "Apply Microsoft MS17-010 patch and verify status; disable SMBv1; restrict inbound TCP 139/445 or isolate the VM.",
      slaTarget: "Immediate (0–24 hours)",
      sourceUrl: "https://nvd.nist.gov/vuln/detail/CVE-2017-0143"
    },
    {
      id: "F-02",
      project: "MP7",
      category: "Operating System Lifecycle / Security Updates",
      p8DomainId: "P8-06",
      title: "Legacy End-of-Life Operating System (Windows 7 SP1)",
      asset: "10.10.10.20 (windows7)",
      osScope: "Windows",
      reportSeverity: "High",
      cve: "N/A (Platform EOL)",
      cvssScore: 7.5,
      cvssSource: "Heuristic estimate aligned with MP7 High rating (no CVE assigned)",
      cvssVector: "Heuristic — Platform End-of-Life",
      status: "Open",
      evidenceBasis: "Verified — MP7 PDF (p. 2, 4, 5)",
      evidenceSummary:
        "smb-os-discovery identifies Windows 7 Home Basic SP1 (build 7601, cpe:/o:microsoft:windows_7::sp1), an obsolete OS that no longer receives routine security updates.",
      likelihood: 4,
      impact: 4,
      factors: {
        cvss: 75,
        exploit: 72,     // Accumulating unpatched post-EOL flaws
        exposure: 76,    // Exposed via active RPC/NetBIOS/SMB services
        eol: 100,        // Direct EOL finding
        confidence: 95,  // Verified by both smb-os-discovery and Windows version banner
        quickWin: 38     // Full OS upgrade/migration takes more effort than disabling SMBv1
      },
      remediationIds: ["REM-03", "REM-05"],
      remediationSummary:
        "Upgrade or replace Windows 7 with a currently supported OS; never expose the legacy VM directly to the internet.",
      slaTarget: "High (7–30 days / isolate now)",
      sourceUrl: ""
    },
    {
      id: "F-03",
      project: "MP7",
      category: "Running Services / Network Attack Surface",
      p8DomainId: "P8-04",
      title: "Exposed Legacy Windows Network Services (RPC, NetBIOS, SMB)",
      asset: "10.10.10.20 (windows7)",
      osScope: "Windows",
      reportSeverity: "Medium",
      cve: "N/A (Exposure)",
      cvssScore: 5.8,
      cvssSource: "Heuristic estimate aligned with MP7 Medium rating (no CVE assigned)",
      cvssVector: "Heuristic — Service Exposure",
      status: "Open",
      evidenceBasis: "Verified — MP7 PDF (p. 2, 4, 5)",
      evidenceSummary:
        "TCP ports 135 (msrpc), 139 (netbios-ssn), and 445 (microsoft-ds) are open on the scanned host, expanding the reachable network attack surface.",
      likelihood: 3,
      impact: 3,
      factors: {
        cvss: 58,
        exploit: 55,     // Attack surface enabler (lateral movement, enum, SMB attacks)
        exposure: 85,    // Three core Windows networking ports open
        eol: 75,         // Legacy NetBIOS/SMB on Windows 7
        confidence: 95,  // Verified directly by Nmap port table
        quickWin: 76     // Firewall rules / disabling unnecessary services is straightforward
      },
      remediationIds: ["REM-02", "REM-04", "REM-05"],
      remediationSummary:
        "Review service necessity; disable unused RPC/NetBIOS/file-sharing services and enforce host/network firewall allow-lists.",
      slaTarget: "Within 1 week",
      sourceUrl: ""
    },
    {
      id: "F-04",
      project: "MP7",
      category: "Running Services / Baseline Posture",
      p8DomainId: "P8-04",
      title: "Remote Desktop Port Closed (TCP 3389)",
      asset: "10.10.10.20 (windows7)",
      osScope: "Windows",
      reportSeverity: "Informational",
      cve: "N/A (Informational)",
      cvssScore: 0.0,
      cvssSource: "Informational observation — MP7 PDF (no vulnerability asserted)",
      cvssVector: "Informational / Positive Observation",
      status: "Accepted",
      evidenceBasis: "Verified — MP7 PDF (p. 2, 4, 5)",
      evidenceSummary:
        "TCP 3389 (ms-wbt-server) is reported closed at scan time, indicating Remote Desktop was not reachable on that port.",
      likelihood: 1,
      impact: 1,
      factors: {
        cvss: 0,
        exploit: 5,
        exposure: 8,
        eol: 20,
        confidence: 90,
        quickWin: 10
      },
      remediationIds: ["REM-05"],
      remediationSummary:
        "No immediate action required. Continue verifying RDP remains disabled or restricted during periodic scans.",
      slaTarget: "Ongoing monitoring",
      sourceUrl: ""
    }
  ],

  /**
   * Mini Project 8 — All 8 Required Key Points to Examine (Windows / Linux Security Assessment)
   * Default status is "Not Assessed" because the Project 8 PDF was not attached.
   */
  project8Controls: [
    {
      id: "P8-01",
      domain: "User account security",
      shortLabel: "User Accounts",
      osTarget: "Windows & Linux",
      status: "Not Assessed",
      severity: "Pending",
      p7CrossRef:
        "Partial indirect clue: ipconfig prompt shows local account C:\\Users\\vboxuser (separate screenshot 192.168.5.131). smb-security-mode output is missing, so SMB guest authentication is unverified.",
      windowsChecks: [
        "Enumerate local users and Administrators group (net user / net localgroup Administrators)",
        "Verify built-in Guest & default Administrator account status",
        "Check for orphaned, shared, or unnecessary privilege accounts"
      ],
      linuxChecks: [
        "Review /etc/passwd, /etc/group, and sudoers privileges",
        "Confirm no unexpected UID 0 accounts beyond root",
        "Check SSH authorized_keys and disabled login shells for service accounts"
      ],
      evidenceNotes: "",
      owner: "Hanish P.",
      verifiedFromReport: false
    },
    {
      id: "P8-02",
      domain: "Password policies",
      shortLabel: "Password Policies",
      osTarget: "Windows & Linux",
      status: "Not Assessed",
      severity: "Pending",
      p7CrossRef: "Not assessed in Mini Project 7 (no local policy capture or authentication audit supplied).",
      windowsChecks: [
        "Check minimum password length, complexity, and history (net accounts / secpol.msc)",
        "Verify maximum/minimum password age and account lockout threshold",
        "Confirm blank passwords are prohibited and reversible encryption is disabled"
      ],
      linuxChecks: [
        "Inspect /etc/login.defs (PASS_MAX_DAYS, PASS_MIN_DAYS, PASS_MIN_LEN)",
        "Check PAM configuration (/etc/pam.d/common-password, pwquality, faillock)",
        "Identify accounts with empty or locked password hashes in /etc/shadow"
      ],
      evidenceNotes: "",
      owner: "Hanish P.",
      verifiedFromReport: false
    },
    {
      id: "P8-03",
      domain: "Firewall configurations",
      shortLabel: "Firewall Config",
      osTarget: "Windows & Linux",
      status: "Not Assessed",
      severity: "Pending",
      p7CrossRef:
        "MP7 Limitation (p. 6): Host firewall state is explicitly NOT established by the supplied screenshots. However, ports 135/139/445 were reachable while 3389 was closed.",
      windowsChecks: [
        "Verify Windows Firewall status across Domain, Private, and Public profiles (netsh advfirewall show allprofiles)",
        "Audit inbound allow rules — especially TCP 135, 139, 445, and 3389",
        "Confirm default inbound policy is Block with logging enabled"
      ],
      linuxChecks: [
        "Check ufw status verbose / nftables / iptables rulesets",
        "Verify default-deny incoming policy and restricted management ports (e.g., SSH 22)",
        "Confirm firewall persistence across reboots"
      ],
      evidenceNotes: "",
      owner: "Hanish P.",
      verifiedFromReport: false
    },
    {
      id: "P8-04",
      domain: "Running services",
      shortLabel: "Running Services",
      osTarget: "Windows & Linux",
      status: "Partial (MP7)",
      severity: "Medium",
      p7CrossRef:
        "Partially observed in MP7 (p. 4–5): TCP 135 (msrpc), 139 (netbios-ssn), and 445 (microsoft-ds) open; TCP 3389 (ms-wbt-server) closed. Local full service inventory not supplied.",
      windowsChecks: [
        "List running services and listening ports (Get-Service, netstat -ano, sc query)",
        "Verify SMBv1 feature state and disable unnecessary sharing/discovery services",
        "Review startup programs and scheduled tasks for unauthorized persistence"
      ],
      linuxChecks: [
        "Inspect systemd units (systemctl list-units --type=service --state=running)",
        "Check listening sockets (ss -tulpn) for unexpected exposed daemons",
        "Disable legacy/insecure services (telnet, ftp, rsh, unconfigured Samba)"
      ],
      evidenceNotes: "Cross-referenced from MP7 Nmap scan (4 ports checked only).",
      owner: "Hanish P.",
      verifiedFromReport: false
    },
    {
      id: "P8-05",
      domain: "File permissions",
      shortLabel: "File Permissions",
      osTarget: "Windows & Linux",
      status: "Not Assessed",
      severity: "Pending",
      p7CrossRef: "Not assessed in Mini Project 7 (no NTFS ACL, share permission, or Linux POSIX audit supplied).",
      windowsChecks: [
        "Review NTFS ACLs on sensitive directories, system paths, and shared folders (icacls)",
        "Check SMB share permissions for Everyone / Anonymous Full Control",
        "Verify unquoted service paths and writable binary directories"
      ],
      linuxChecks: [
        "Audit permissions on /etc/passwd, /etc/shadow, /etc/ssh/sshd_config, cron directories",
        "Search for world-writable files/directories and unexpected SUID/SGID binaries",
        "Verify restrictive umask and user home directory permissions"
      ],
      evidenceNotes: "",
      owner: "Hanish P.",
      verifiedFromReport: false
    },
    {
      id: "P8-06",
      domain: "Security updates",
      shortLabel: "Security Updates",
      osTarget: "Windows & Linux",
      status: "Partial (MP7)",
      severity: "High",
      p7CrossRef:
        "Critical gap indicated by MP7 (p. 4–5): Windows 7 SP1 build 7601 is End-of-Life and MS17-010 (CVE-2017-0143) safe check returned VULNERABLE. Full patch list / Linux updates not supplied.",
      windowsChecks: [
        "Inventory installed hotfixes (wmic qfe list / Get-HotFix) and confirm MS17-010 patch status",
        "Review Windows Update configuration and EOL remediation plan",
        "Audit third-party software versions for known CVEs"
      ],
      linuxChecks: [
        "Check pending security updates (apt list --upgradable / dnf check-update --security)",
        "Verify kernel version against active CVE advisories",
        "Evaluate unattended-upgrades / automatic security patch scheduling"
      ],
      evidenceNotes: "Cross-referenced from MP7 F-01 (MS17-010) and F-02 (Windows 7 SP1 EOL).",
      owner: "Hanish P.",
      verifiedFromReport: false
    },
    {
      id: "P8-07",
      domain: "Audit logs",
      shortLabel: "Audit Logs",
      osTarget: "Windows & Linux",
      status: "Not Assessed",
      severity: "Pending",
      p7CrossRef: "Not assessed in Mini Project 7 (no Windows Event Viewer or Linux journald/auditd logs supplied).",
      windowsChecks: [
        "Check audit policy categories (auditpol /get /category:*) for logon, privilege use, policy change",
        "Inspect Security, System, and Application logs in Event Viewer",
        "Confirm log retention size, integrity, and NTP time sync"
      ],
      linuxChecks: [
        "Verify rsyslog / journald and auditd services are active and persisting logs",
        "Review /var/log/auth.log (or /var/log/secure) for failed logins and sudo events",
        "Check logrotate rules and file permissions on /var/log"
      ],
      evidenceNotes: "",
      owner: "Hanish P.",
      verifiedFromReport: false
    },
    {
      id: "P8-08",
      domain: "Antivirus and endpoint protection",
      shortLabel: "AV & Endpoint",
      osTarget: "Windows & Linux",
      status: "Not Assessed",
      severity: "Pending",
      p7CrossRef: "Not assessed in Mini Project 7 (no AV/EDR status, real-time protection, or signature check supplied).",
      windowsChecks: [
        "Verify antivirus / Windows Defender or EDR service health and real-time protection",
        "Confirm signature definition currency and last full scan timestamp",
        "Check tamper protection, SmartScreen, and UAC enforcement"
      ],
      linuxChecks: [
        "Verify endpoint/malware scanner status (e.g., ClamAV freshclam/clamd) if deployed",
        "Check mandatory access control status (AppArmor / SELinux enforcing mode)",
        "Review host intrusion detection / integrity tooling (e.g., fail2ban, AIDE)"
      ],
      evidenceNotes: "",
      owner: "Hanish P.",
      verifiedFromReport: false
    }
  ],

  /**
   * Optional clearly watermarked DEMO payload for Project 8 (ONLY loaded when user clicks "Preview Illustrative Demo").
   * Never active by default so verified data integrity is strictly preserved.
   */
  project8DemoFindings: [
    {
      domainId: "P8-01",
      status: "Warn",
      severity: "Medium",
      osScope: "Windows & Linux",
      title: "DEMO: Excessive Local Admin / Unreviewed Sudo Access",
      asset: "Lab Host (DEMO)",
      evidenceSummary:
        "ILLUSTRATIVE DEMO DATA (NOT FROM REPORT): Example showing how a Project 8 user account audit finding ranks once uploaded.",
      cvssScore: 6.1,
      likelihood: 3,
      impact: 3,
      factors: { cvss: 61, exploit: 58, exposure: 45, eol: 40, confidence: 50, quickWin: 80 }
    },
    {
      domainId: "P8-02",
      status: "Fail",
      severity: "Medium",
      osScope: "Windows & Linux",
      title: "DEMO: Weak Minimum Password Length & Missing Lockout",
      asset: "Lab Host (DEMO)",
      evidenceSummary:
        "ILLUSTRATIVE DEMO DATA (NOT FROM REPORT): Example password policy gap with no account lockout configured.",
      cvssScore: 5.9,
      likelihood: 3,
      impact: 3,
      factors: { cvss: 59, exploit: 62, exposure: 50, eol: 35, confidence: 50, quickWin: 92 }
    },
    {
      domainId: "P8-03",
      status: "Fail",
      severity: "High",
      osScope: "Windows & Linux",
      title: "DEMO: Host Firewall Disabled on Active Lab Profile",
      asset: "Lab Host (DEMO)",
      evidenceSummary:
        "ILLUSTRATIVE DEMO DATA (NOT FROM REPORT): Example demonstrating firewall misconfiguration magnifying F-01/F-03 exposure.",
      cvssScore: 7.4,
      likelihood: 4,
      impact: 4,
      factors: { cvss: 74, exploit: 70, exposure: 90, eol: 55, confidence: 50, quickWin: 90 }
    },
    {
      domainId: "P8-05",
      status: "Warn",
      severity: "Medium",
      osScope: "Linux",
      title: "DEMO: World-Writable Directory & Permissive Share ACL",
      asset: "Lab Host (DEMO)",
      evidenceSummary:
        "ILLUSTRATIVE DEMO DATA (NOT FROM REPORT): Example file permission issue permitting unauthorized modification.",
      cvssScore: 5.5,
      likelihood: 3,
      impact: 3,
      factors: { cvss: 55, exploit: 52, exposure: 48, eol: 30, confidence: 50, quickWin: 84 }
    },
    {
      domainId: "P8-07",
      status: "Warn",
      severity: "Low",
      osScope: "Windows & Linux",
      title: "DEMO: Incomplete Logon Failure Auditing",
      asset: "Lab Host (DEMO)",
      evidenceSummary:
        "ILLUSTRATIVE DEMO DATA (NOT FROM REPORT): Example audit logging blind spot slowing incident detection.",
      cvssScore: 3.7,
      likelihood: 2,
      impact: 3,
      factors: { cvss: 37, exploit: 30, exposure: 25, eol: 20, confidence: 50, quickWin: 86 }
    },
    {
      domainId: "P8-08",
      status: "Fail",
      severity: "High",
      osScope: "Windows",
      title: "DEMO: Antivirus Real-Time Protection Outdated / Disabled",
      asset: "Lab Host (DEMO)",
      evidenceSummary:
        "ILLUSTRATIVE DEMO DATA (NOT FROM REPORT): Example endpoint protection gap increasing malware/ransomware risk.",
      cvssScore: 7.2,
      likelihood: 4,
      impact: 4,
      factors: { cvss: 72, exploit: 68, exposure: 65, eol: 70, confidence: 50, quickWin: 78 }
    }
  ],

  /**
   * Project 7 Recommended Remediation Actions (exact alignment with Section 6, p. 5)
   * Used by both the Remediation Roadmap and the What-If Risk Reduction Simulator.
   */
  remediations: [
    {
      id: "REM-01",
      priority: "Immediate",
      effort: "Low–Medium",
      timeframe: "0–24 hours",
      title: "Patch MS17-010 or Isolate Windows 7 VM",
      description:
        "Apply the applicable Microsoft security update for MS17-010, then verify patch status. If patching is not possible, isolate the Windows 7 VM from untrusted and shared networks.",
      affects: ["F-01"],
      riskReduction: { "F-01": 0.58 },
      source: "MP7 Section 6 (p. 5)"
    },
    {
      id: "REM-02",
      priority: "Immediate",
      effort: "Low",
      timeframe: "0–24 hours",
      title: "Disable SMBv1 & Restrict Inbound TCP 139/445",
      description:
        "Disable SMBv1 where operationally possible. Restrict inbound SMB traffic (TCP 139/445) to explicitly authorized lab hosts.",
      affects: ["F-01", "F-03"],
      riskReduction: { "F-01": 0.36, "F-03": 0.45 },
      source: "MP7 Section 6 (p. 5)"
    },
    {
      id: "REM-03",
      priority: "High",
      effort: "High",
      timeframe: "7–30 days",
      title: "Upgrade or Replace Legacy Windows 7 OS",
      description:
        "Upgrade or replace Windows 7 with a currently supported operating system. Do not expose the legacy VM directly to the internet.",
      affects: ["F-02", "F-01"],
      riskReduction: { "F-02": 0.85, "F-01": 0.25 },
      source: "MP7 Section 6 (p. 5)"
    },
    {
      id: "REM-04",
      priority: "Within 1 week",
      effort: "Low–Medium",
      timeframe: "1–7 days",
      title: "Harden RPC/NetBIOS/File-Sharing & Host Firewall",
      description:
        "Review whether RPC (135), NetBIOS (139), and file-sharing services are required. Disable unnecessary services or limit access using host and network firewall rules.",
      affects: ["F-03"],
      riskReduction: { "F-03": 0.48 },
      source: "MP7 Section 6 (p. 5)"
    },
    {
      id: "REM-05",
      priority: "Ongoing",
      effort: "Low",
      timeframe: "Continuous",
      title: "Enforce Isolated Host-Only Lab Hygiene",
      description:
        "Keep vulnerable test machines on an isolated host-only network, take VM snapshots before testing, and shut down lab VMs when not in use.",
      affects: ["F-01", "F-02", "F-03", "F-04"],
      riskReduction: { "F-01": 0.15, "F-02": 0.15, "F-03": 0.15, "F-04": 0.0 },
      source: "MP7 Section 6 (p. 5)"
    }
  ],

  /**
   * Project 7 Limitations (Section 7, p. 6) + Project 8 Upload Notice
   */
  limitations: [
    "The supplied Nmap screenshot scans 10.10.10.20, whereas the Windows ipconfig screenshot shows 192.168.5.131. Their relationship is unverified.",
    "The scan covers only four TCP ports (135, 139, 445, 3389) and three named NSE scripts; it is not a full vulnerability assessment of all services or host configuration.",
    "The supplied screenshot shows the MS17-010 safe-check result, not successful exploitation. Impact is therefore assessed as potential, not demonstrated.",
    "The smb-security-mode script was included in the command, but its output is not visible in the screenshot; SMB signing and guest authentication are not assessed.",
    "Firewall state, Windows authenticity status, and other local security settings are not established by the supplied screenshots.",
    "Mini Project 8 (Windows/Linux Security Assessment) PDF report was not attached to this session; all 8 required control domains are preserved as Not Assessed until real evidence is entered or imported."
  ],

  /**
   * Historical Context ONLY — strictly excluded from active assessed-host KPI totals (Section 8, p. 6)
   */
  historicalContext: {
    includedInActiveTotals: false,
    title: "Metasploitable 2 — Carried-Over Historical Reference (Mini Projects 5 & 6)",
    source: "MP7 Section 8 (p. 6)",
    totalCarriedOver: 5,
    breakdown: [
      { severity: "Critical", count: 1 },
      { severity: "High", count: 4 }
    ],
    reasonExcluded:
      "Explicitly described in the reference PDF as carried-over results from earlier Mini Projects 5 and 6 rather than a fresh scan. Excluded from active assessed-host totals because those earlier scan outputs are not part of the current evidence set."
  },

  defaultWeights: {
    cvss: 30,
    exploit: 25,
    exposure: 15,
    eol: 15,
    confidence: 10,
    quickWin: 5
  }
};
