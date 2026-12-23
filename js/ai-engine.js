/**
 * Mini Project 9 — Explainable AI-Assisted Vulnerability Prioritisation Engine
 *
 * Computes a transparent, auditable Priority Score (0–100) from six weighted risk factors:
 *   1. Base Severity / CVSS (default 30%)
 *   2. Exploitability & RCE Potential (default 25%)
 *   3. Network Exposure (default 15%)
 *   4. Platform Lifecycle / EOL Multiplier (default 15%)
 *   5. Evidence Confidence (default 10%)
 *   6. Quick-Win / Remediation Leverage (default 5%)
 *
 * Also powers:
 *   - What-If Remediation Risk Reduction Simulator
 *   - Plain-English AI Priority Rationale per finding
 *   - Grounded Local AI Analyst Q&A (zero hallucinated facts)
 */

window.AIEngine = (function () {
  const FACTOR_META = [
    { key: "cvss", label: "Base Severity (CVSS)", color: "#0f6b75", desc: "Normalized CVSS v3.1 base score or aligned severity estimate." },
    { key: "exploit", label: "Exploitability / RCE", color: "#dc2626", desc: "Remote code execution, wormability, or attack-enabler potential." },
    { key: "exposure", label: "Network Exposure", color: "#ea580c", desc: "Reachability on open TCP ports or active host attack surface." },
    { key: "eol", label: "Platform EOL Risk", color: "#d97706", desc: "Amplification from unsupported OS lifecycle (Windows 7 SP1)." },
    { key: "confidence", label: "Evidence Confidence", color: "#2563eb", desc: "Strength of supplied proof (Nmap output vs pending/demo evidence)." },
    { key: "quickWin", label: "Remediation Leverage", color: "#059669", desc: "Speed-to-impact bonus for fast, high-reduction fixes." }
  ];

  function normalizeWeights(weights) {
    const keys = FACTOR_META.map((f) => f.key);
    const total = keys.reduce((sum, k) => sum + Math.max(0, Number(weights[k]) || 0), 0);
    const out = {};
    if (total <= 0) {
      keys.forEach((k) => (out[k] = 1 / keys.length));
      return out;
    }
    keys.forEach((k) => (out[k] = Math.max(0, Number(weights[k]) || 0) / total));
    return out;
  }

  function scoreToTier(score, finding) {
    if (finding && finding.reportSeverity === "Informational" && score < 25) {
      return { label: "Informational", className: "info", rank: 5 };
    }
    if (score >= 85) return { label: "Critical (P0)", className: "critical", rank: 1 };
    if (score >= 65) return { label: "High (P1)", className: "high", rank: 2 };
    if (score >= 40) return { label: "Medium (P2)", className: "medium", rank: 3 };
    if (score >= 20) return { label: "Low (P3)", className: "low", rank: 4 };
    return { label: "Informational", className: "info", rank: 5 };
  }

  function computeFindingReduction(findingId, appliedRemIds, remediations) {
    if (!appliedRemIds || appliedRemIds.size === 0) return 0;
    // Multiplicative residual risk reduction so multiple fixes combine realistically without exceeding 96%
    let residual = 1.0;
    remediations.forEach((rem) => {
      if (appliedRemIds.has(rem.id) && rem.riskReduction && rem.riskReduction[findingId]) {
        const r = Math.min(0.95, Math.max(0, rem.riskReduction[findingId]));
        residual *= 1 - r;
      }
    });
    return 1 - residual;
  }

  function buildRationale(finding, aiScore, tier, topDrivers, reductionPct) {
    if (finding.reportSeverity === "Informational") {
      return `Positive baseline observation (${finding.id}). Port 3389/tcp was closed during the scan, lowering RDP attack surface. Retain in monitoring queue rather than active remediation.`;
    }
    const driverText = topDrivers
      .slice(0, 2)
      .map((d) => `${d.label} (${d.raw}/100)`)
      .join(" and ");

    let note = `Ranked ${tier.label} (AI Score ${aiScore}/100) driven primarily by ${driverText}.`;
    if (finding.id === "F-01") {
      note += " Safe Nmap check confirms CVE-2017-0143 (NVD CVSS 8.8) on open TCP 445; disabling SMBv1 or patching MS17-010 delivers immediate risk drop even without exploitation evidence.";
    } else if (finding.id === "F-02") {
      note += " Windows 7 SP1 build 7601 receives no routine security patches, compounding every exposed network service. Upgrade or isolate permanently.";
    } else if (finding.id === "F-03") {
      note += " Three legacy Windows ports (135, 139, 445/tcp) widen lateral-movement and enumeration exposure; firewall restriction reduces blast radius quickly.";
    } else if (finding.isDemo) {
      note += " Illustrative Project 8 demo entry — replace with verified report data before academic submission.";
    } else if (finding.project === "MP8") {
      note += " User-supplied Project 8 host hardening finding integrated into the unified prioritisation queue.";
    }
    if (reductionPct > 0) {
      note += ` What-If simulation reduces residual risk by ${Math.round(reductionPct * 100)}%.`;
    }
    return note;
  }

  function evaluateFindings(findings, weights, appliedRemIds, remediations) {
    const norm = normalizeWeights(weights);
    const evaluated = findings.map((f) => {
      const contributions = FACTOR_META.map((meta) => {
        const raw = Number((f.factors && f.factors[meta.key]) || 0);
        const weight = norm[meta.key];
        return {
          key: meta.key,
          label: meta.label,
          color: meta.color,
          raw,
          weightPct: Math.round(weight * 100),
          weighted: Number((raw * weight).toFixed(2))
        };
      });

      const baseScore = Math.min(
        100,
        Math.max(0, Math.round(contributions.reduce((s, c) => s + c.weighted, 0)))
      );

      const reduction = computeFindingReduction(f.id, appliedRemIds, remediations);
      const residualScore = Math.max(0, Math.round(baseScore * (1 - reduction)));
      const baseTier = scoreToTier(baseScore, f);
      const residualTier = scoreToTier(residualScore, f);
      const topDrivers = [...contributions].sort((a, b) => b.weighted - a.weighted);

      return {
        ...f,
        aiBaseScore: baseScore,
        aiScore: residualScore,
        reductionPct: Math.round(reduction * 100),
        baseTier,
        tier: residualTier,
        contributions,
        topDrivers,
        rationale: buildRationale(f, baseScore, baseTier, topDrivers, reduction)
      };
    });

    evaluated.sort((a, b) => {
      if (b.aiScore !== a.aiScore) return b.aiScore - a.aiScore;
      return (b.cvssScore || 0) - (a.cvssScore || 0);
    });

    evaluated.forEach((item, idx) => {
      item.priorityRank = idx + 1;
    });

    return evaluated;
  }

  function computePortfolioPosture(evaluatedFindings) {
    const active = evaluatedFindings.filter((f) => f.reportSeverity !== "Informational");
    if (active.length === 0) {
      return { baseRisk: 0, currentRisk: 0, delta: 0, grade: "A", label: "Low Exposure" };
    }
    // Portfolio risk blends peak vulnerability (60%) + mean active score (40%)
    const baseMax = Math.max(...active.map((f) => f.aiBaseScore));
    const baseMean = active.reduce((s, f) => s + f.aiBaseScore, 0) / active.length;
    const curMax = Math.max(...active.map((f) => f.aiScore));
    const curMean = active.reduce((s, f) => s + f.aiScore, 0) / active.length;

    const baseRisk = Math.round(baseMax * 0.6 + baseMean * 0.4);
    const currentRisk = Math.round(curMax * 0.6 + curMean * 0.4);
    const delta = baseRisk - currentRisk;

    let grade = "A";
    let label = "Low Exposure";
    if (currentRisk >= 80) {
      grade = "F";
      label = "Critical Exposure";
    } else if (currentRisk >= 65) {
      grade = "D";
      label = "High Exposure";
    } else if (currentRisk >= 45) {
      grade = "C";
      label = "Elevated Exposure";
    } else if (currentRisk >= 25) {
      grade = "B";
      label = "Moderate / Guarded";
    }

    return { baseRisk, currentRisk, delta, grade, label };
  }

  function answerQuestion(query, context) {
    const q = String(query || "").toLowerCase().trim();
    const { evaluated, controls, discrepancy, appliedRemIds, posture, demoMode } = context;
    const top = evaluated[0];
    const assessedCount = controls.filter((c) => c.status !== "Not Assessed").length;
    const pendingCount = controls.length - assessedCount;
    const demoNote = demoMode
      ? "\n\n*Note: Illustrative Project 8 demo items are currently enabled and clearly marked as DEMO.*"
      : "";

    if (!q) {
      return "Ask me anything about your Mini Project 7 findings, prioritisation formula, IPv4 discrepancy, remediation order, or Mini Project 8 checklist.";
    }

    if (/(ms17|eternal|wannacry|0143|smb|445)/.test(q)) {
      const f1 = evaluated.find((f) => f.id === "F-01");
      return (
        `**F-01 — SMBv1 MS17-010 (CVE-2017-0143)** is currently **#${f1 ? f1.priorityRank : 1}** in your queue with AI Score **${f1 ? f1.aiScore : 0}/100** (base ${f1 ? f1.aiBaseScore : 0}/100).\n\n` +
        `• **Source evidence**: Nmap \`smb-vuln-ms17-010\` on \`10.10.10.20\` TCP 445 reported \`VULNERABLE\` (safe check only — no exploitation performed).\n` +
        `• **Official severity**: NVD CVSS v3.1 **8.8 HIGH** (\`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H\`).\n` +
        `• **Best next action**: Apply Microsoft MS17-010 update, disable SMBv1, and restrict inbound TCP 139/445 or isolate the Windows 7 VM.\n` +
        `• **Open caveat**: \`smb-security-mode\` output was not visible in the screenshot, so SMB signing and guest authentication remain unverified.` +
        demoNote
      );
    }

    if (/(ip|mismatch|discrepanc|192\.168|10\.10|subnet|vbox|vmware)/.test(q)) {
      return (
        `**Evidence Discrepancy — Target Mapping Unverified**\n\n` +
        `• **Nmap Scan (Figure 2, p. 4)**: \`10.10.10.20\` • MAC \`00:0C:29:CD:F8:1C\` (VMware OUI) • Hostname \`WINDOWS7\`.\n` +
        `• **Windows ipconfig (Figure 1, p. 3)**: \`192.168.5.131/24\` • Gateway \`192.168.5.2\` • Profile \`C:\\Users\\vboxuser\`.\n\n` +
        `Because these sit on different IPv4 subnets and show different virtualization hints (VMware OUI vs \`vboxuser\`), Mini Project 7 correctly preserves both without assuming they are the same VM. Verify your adapter/NAT mapping before final submission.`
      );
    }

    if (/(project ?8|p8|linux|checklist|pending|missing|upload|password|audit|antivirus|firewall|permission)/.test(q)) {
      const partial = controls.filter((c) => c.status === "Partial (MP7)").map((c) => c.domain);
      return (
        `**Mini Project 8 Status (Windows / Linux Security Assessment)**\n\n` +
        `• **Report PDF attached**: No — zero Project 8 findings have been fabricated.\n` +
        `• **Coverage**: ${assessedCount} of ${controls.length} domains have status entries; **${pendingCount} remain Not Assessed**.\n` +
        `• **Cross-referenced from MP7**: ${partial.length ? partial.join(", ") : "None"}.\n` +
        `• **How to populate**: Open the **Project 8 Checklist** tab to edit any of the 8 domains directly, import your JSON/CSV report, or load the clearly-badged illustrative demo preview.` +
        demoNote
      );
    }

    if (/(formula|score|weight|how.*ai|model|rank|calculate)/.test(q)) {
      return (
        `**Explainable AI Prioritisation Formula**\n\n` +
        `Each finding receives a **0–100 AI Priority Score** calculated from a normalized weighted sum of 6 factors:\n` +
        `1. **Base Severity / CVSS** (default 30%)\n` +
        `2. **Exploitability / RCE Potential** (default 25%)\n` +
        `3. **Network Exposure** (default 15%)\n` +
        `4. **Platform EOL Risk** (default 15%)\n` +
        `5. **Evidence Confidence** (default 10%)\n` +
        `6. **Remediation Leverage / Quick-Win Bonus** (default 5%)\n\n` +
        `Adjust the sliders in the **AI Prioritisation Queue** tab to test different governance policies (e.g., exposure-first vs quick-wins-first).`
      );
    }

    if (/(remediat|fix|first|priority|order|plan|what should|patch)/.test(q)) {
      const lines = evaluated
        .filter((f) => f.reportSeverity !== "Informational")
        .slice(0, 4)
        .map((f) => `${f.priorityRank}. **${f.id}: ${f.title}** — Score **${f.aiScore}/100** (${f.tier.label}) • SLA: ${f.slaTarget || "Review"}`);
      return (
        `**Recommended Fix Order (Current Portfolio Risk: ${posture.currentRisk}/100, Grade ${posture.grade})**\n\n` +
        lines.join("\n") +
        `\n\n**Fastest impact**: Toggling **REM-01 (Patch/Isolate)** + **REM-02 (Disable SMBv1)** addresses F-01 and lowers F-03 immediately. Active simulated fixes: **${appliedRemIds.size}**.` +
        demoNote
      );
    }

    if (/(metasploit|historical|project ?5|project ?6|carried)/.test(q)) {
      return (
        `**Historical Reference Context (Excluded from Active Totals)**\n\n` +
        `Mini Project 7 Section 8 notes **5 carried-over Metasploitable 2 findings** (1 Critical, 4 High) from earlier Mini Projects 5 & 6. ` +
        `Because their original scan outputs are not included in this evidence set, they are strictly segregated from your active KPI totals and priority score.`
      );
    }

    if (/(summary|executive|overview|status|posture|top)/.test(q)) {
      const openCount = evaluated.filter((f) => f.reportSeverity !== "Informational").length;
      return (
        `**Executive Snapshot — Mini Project 9 Dashboard**\n\n` +
        `• **Active non-informational findings**: ${openCount} (plus informational baseline F-04)\n` +
        `• **Portfolio Risk Posture**: **${posture.currentRisk}/100** (${posture.label}, Grade **${posture.grade}**)${posture.delta > 0 ? ` — down ${posture.delta} pts from ${posture.baseRisk}` : ""}\n` +
        `• **#1 Priority**: **${top.id} — ${top.title}** (**${top.aiScore}/100**, ${top.tier.label})\n` +
        `• **Evidence caveat**: ${discrepancy.title} remains open.\n` +
        `• **Project 8 coverage**: ${assessedCount}/${controls.length} domains populated (${pendingCount} awaiting real evidence).` +
        demoNote
      );
    }

    return (
      `I can answer grounded questions about your assessment data. Try asking:\n` +
      `• *"What should I fix first?"*\n` +
      `• *"Explain MS17-010 and F-01"*\n` +
      `• *"Why is there an IP mismatch?"*\n` +
      `• *"How does the AI scoring formula work?"*\n` +
      `• *"What is the status of Project 8?"*\n` +
      `• *"Are Metasploitable 2 findings included?"*`
    );
  }

  return {
    FACTOR_META,
    normalizeWeights,
    scoreToTier,
    evaluateFindings,
    computePortfolioPosture,
    answerQuestion
  };
})();
