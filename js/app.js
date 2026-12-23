/**
 * Mini Project 9 — AI-Assisted Vulnerability Prioritisation Dashboard Controller
 * Pure client-side JavaScript — works 100% offline directly from index.html.
 */

(function () {
  const STORAGE_KEY = "mp9_ai_vuln_dashboard_v1";
  const BASE = window.ASSESSMENT_DATA;
  const AI = window.AIEngine;
  const CHARTS = window.DashboardCharts;

  const VIEW_META = {
    overview: {
      title: "Executive Overview",
      subtitle: "Mini Project 9 — AI-Assisted Risk Posture across Mini Projects 7 & 8"
    },
    queue: {
      title: "AI Priority Queue",
      subtitle: "Explainable weighted scoring, factor breakdown & interactive risk policy tuning"
    },
    mp7: {
      title: "Project 7 Evidence",
      subtitle: "Verified Kali Linux Nmap scan (10.10.10.20) & separate Windows ipconfig capture (192.168.5.131)"
    },
    mp8: {
      title: "Project 8 Checklist (Windows / Linux)",
      subtitle: "8 required security assessment domains — enter findings, import JSON/CSV, or preview demo"
    },
    remediation: {
      title: "Remediation & What-If Simulator",
      subtitle: "Toggle recommended controls to simulate live risk reduction across your findings"
    },
    assistant: {
      title: "AI Risk Assistant",
      subtitle: "Grounded local Q&A over verified Project 7 evidence, prioritisation logic & Project 8 controls"
    }
  };

  function deepClone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function defaultState() {
    return {
      view: "overview",
      theme: "light",
      weights: deepClone(BASE.defaultWeights),
      appliedRemIds: [],
      controls: deepClone(BASE.project8Controls),
      customFindings: [], // User-entered Project 8 findings (non-demo)
      demoMode: false,
      showHistorical: false,
      filters: { search: "", project: "ALL", tier: "ALL" },
      p8OsFilter: "ALL",
      chatHistory: [
        {
          role: "bot",
          text:
            "Hello Hanish! I'm your **grounded AI Risk Assistant** for **Mini Project 9**.\n\n" +
            "I answer strictly from your loaded **Mini Project 7** evidence (verified 6-page PDF), the transparent prioritisation formula, and your **Mini Project 8** 8-domain checklist. Ask me what to fix first, about MS17-010, the IP mismatch, or Project 8 status."
        }
      ]
    };
  }

  function loadState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return defaultState();
      const parsed = JSON.parse(raw);
      return Object.assign(defaultState(), parsed);
    } catch {
      return defaultState();
    }
  }

  let state = loadState();

  function saveState() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // Ignore storage quota errors in restricted browsers
    }
  }

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatRichText(text) {
    return esc(text)
      .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
      .replace(/\*(.+?)\*/g, "<em>$1</em>")
      .replace(/`([^`]+)`/g, "<code>$1</code>");
  }

  function showToast(message) {
    const el = document.getElementById("toast");
    el.textContent = message;
    el.classList.remove("hidden");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => el.classList.add("hidden"), 2800);
  }

  function getActiveFindings() {
    const combined = [...deepClone(BASE.findings), ...deepClone(state.customFindings || [])];
    if (state.demoMode) {
      BASE.project8DemoFindings.forEach((d, idx) => {
        combined.push({
          id: `DEMO-${idx + 1}`,
          project: "MP8",
          isDemo: true,
          category: d.domainId,
          p8DomainId: d.domainId,
          title: d.title,
          asset: d.asset,
          osScope: d.osScope,
          reportSeverity: d.severity,
          cve: "N/A (Demo)",
          cvssScore: d.cvssScore,
          cvssSource: "Illustrative demo estimate (NOT from report)",
          cvssVector: "DEMO ONLY",
          status: "Open",
          evidenceBasis: "DEMO DATA — Not from supplied report",
          evidenceSummary: d.evidenceSummary,
          likelihood: d.likelihood,
          impact: d.impact,
          factors: d.factors,
          remediationIds: [],
          remediationSummary: "Replace with verified Mini Project 8 assessment finding and control action.",
          slaTarget: d.severity === "High" ? "7 days (Demo)" : "30 days (Demo)"
        });
      });
    }
    return combined;
  }

  function getEffectiveControls() {
    const controls = deepClone(state.controls);
    if (state.demoMode) {
      BASE.project8DemoFindings.forEach((d) => {
        const c = controls.find((x) => x.id === d.domainId);
        if (c && c.status === "Not Assessed") {
          c.status = d.status;
          c.severity = d.severity;
          c.evidenceNotes = "ILLUSTRATIVE DEMO — NOT FROM REPORT";
          c._isDemo = true;
        }
      });
    }
    return controls;
  }

  function badgeClass(val) {
    const s = String(val || "").toLowerCase();
    if (s.includes("crit")) return "badge-critical";
    if (s.includes("high") || s === "fail" || s.includes("vulnerable")) return "badge-high";
    if (s.includes("med") || s === "warn" || s.includes("partial")) return "badge-medium";
    if (s.includes("low")) return "badge-low";
    if (s === "pass" || s.includes("verified") || s.includes("mitigated")) return "badge-ok";
    if (s.includes("info") || s === "collected") return "badge-info";
    return "badge-pending";
  }

  function colorForScore(score) {
    if (score >= 85) return "#dc2626";
    if (score >= 65) return "#ea580c";
    if (score >= 40) return "#d97706";
    if (score >= 20) return "#0d9488";
    return "#2563eb";
  }

  function renderNotices() {
    const strip = document.getElementById("globalNoticeStrip");
    const controls = getEffectiveControls();
    const pendingCount = controls.filter((c) => c.status === "Not Assessed").length;

    let html = `
      <div class="alert-bar">
        <div>
          <strong>${esc(BASE.evidenceDiscrepancy.title)}</strong>
          <p>${esc(BASE.evidenceDiscrepancy.summary)}</p>
        </div>
        <button class="btn btn-sm" id="btnJumpDiscrepancy">Inspect Evidence</button>
      </div>
    `;

    if (state.demoMode) {
      html += `
        <div class="alert-bar">
          <div>
            <strong>Illustrative Project 8 Demo Mode Active</strong>
            <p>Sample Windows/Linux findings are temporarily mixed into the queue so you can preview full scoring. Clear Demo Mode before academic submission.</p>
          </div>
          <button class="btn btn-sm btn-danger-outline" id="btnExitDemoGlobal">Turn Off Demo</button>
        </div>`;
    } else if (pendingCount > 0 && state.customFindings.length === 0) {
      html += `
        <div class="alert-bar alert-info">
          <div>
            <strong>Mini Project 8 PDF Not Attached — Zero Findings Fabricated</strong>
            <p>${pendingCount} of 8 Windows/Linux domains remain <em>Not Assessed</em>. Add your actual results, import JSON/CSV, or preview an illustrative demo in the Project 8 tab.</p>
          </div>
          <button class="btn btn-sm btn-secondary" id="btnJumpP8">Open P8 Checklist</button>
        </div>`;
    }

    strip.innerHTML = html;

    const btnDisc = document.getElementById("btnJumpDiscrepancy");
    if (btnDisc) btnDisc.onclick = () => switchView("mp7");
    const btnP8 = document.getElementById("btnJumpP8");
    if (btnP8) btnP8.onclick = () => switchView("mp8");
    const btnExit = document.getElementById("btnExitDemoGlobal");
    if (btnExit) {
      btnExit.onclick = () => {
        state.demoMode = false;
        saveState();
        renderAll();
        showToast("Demo data removed — back to verified evidence only.");
      };
    }
  }

  function renderTopMeta(evaluated, controls) {
    const meta = VIEW_META[state.view];
    document.getElementById("pageTitle").textContent = meta.title;
    document.getElementById("pageSubtitle").textContent = meta.subtitle;
    document.getElementById("navQueueCount").textContent = String(evaluated.length);
    const covered = controls.filter((c) => c.status !== "Not Assessed").length;
    document.getElementById("navP8Coverage").textContent = `${covered}/${controls.length}`;

    const demoPill = document.getElementById("demoBannerPill");
    demoPill.classList.toggle("hidden", !state.demoMode);

    const p8Chip = document.getElementById("sidebarP8Chip");
    if (state.demoMode) {
      p8Chip.className = "source-chip pending";
      p8Chip.innerHTML = `<span class="dot"></span> MP8 Demo Preview`;
    } else if (covered > 2 || state.customFindings.length > 0) {
      p8Chip.className = "source-chip verified";
      p8Chip.innerHTML = `<span class="dot"></span> MP8 Updated (${covered}/8)`;
    } else {
      p8Chip.className = "source-chip pending";
      p8Chip.innerHTML = `<span class="dot"></span> MP8 Awaiting PDF`;
    }

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === state.view);
    });
  }

  /* ------------------------------------------------------------------------ */
  /* VIEW 1: EXECUTIVE OVERVIEW                                               */
  /* ------------------------------------------------------------------------ */
  function renderOverview(evaluated, posture, controls) {
    const el = document.getElementById("view-overview");
    const activeNonInfo = evaluated.filter((f) => f.reportSeverity !== "Informational");
    const critHigh = activeNonInfo.filter(
      (f) => f.tier.label.startsWith("Critical") || f.tier.label.startsWith("High")
    ).length;
    const assessedControls = controls.filter((c) => c.status !== "Not Assessed").length;
    const top = evaluated[0];
    const openPortsCount = BASE.ports.filter((p) => p.state === "Open").length;

    el.innerHTML = `
      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">Portfolio Risk Score</div>
          <div class="kpi-value" style="color:${colorForScore(posture.currentRisk)}">${posture.currentRisk}<span style="font-size:15px;font-weight:600;color:var(--text-muted)">/100</span></div>
          <div class="kpi-sub">Grade <strong>${posture.grade}</strong> • ${esc(posture.label)}${posture.delta > 0 ? ` (↓ ${posture.delta} simulated)` : ""}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Critical / High Priority</div>
          <div class="kpi-value">${critHigh}</div>
          <div class="kpi-sub">of ${activeNonInfo.length} active findings (+1 informational)</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Exposed TCP Ports (MP7)</div>
          <div class="kpi-value">${openPortsCount}<span style="font-size:15px;font-weight:600;color:var(--text-muted)">/4 checked</span></div>
          <div class="kpi-sub">Open: 135, 139, 445 • Closed: 3389</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Project 8 Control Coverage</div>
          <div class="kpi-value">${assessedControls}<span style="font-size:15px;font-weight:600;color:var(--text-muted)">/8 domains</span></div>
          <div class="kpi-sub">${state.demoMode ? "Includes illustrative demo data" : "2 partial from MP7 • 6 awaiting P8"}</div>
        </div>
      </div>

      <div class="brief-box" style="margin-bottom:16px">
        <h3>AI-Assisted Executive Triage Brief</h3>
        <ul>
          <li><strong>Top Immediate Priority:</strong> <code>${esc(top.id)}</code> — ${esc(top.title)} (AI Score <strong>${top.aiScore}/100</strong>, ${esc(top.tier.label)}). Driven by ${esc(top.topDrivers.slice(0, 2).map((d) => d.label).join(" and "))}.</li>
          <li><strong>Fastest Risk Reduction:</strong> Applying <code>REM-01</code> (Patch/Isolate MS17-010) and <code>REM-02</code> (Disable SMBv1) immediately mitigates the highest-risk exposure on <code>10.10.10.20</code> TCP 445.</li>
          <li><strong>Evidence Integrity:</strong> Target IPv4 mismatch (<code>10.10.10.20</code> vs <code>192.168.5.131</code>) and missing <code>smb-security-mode</code> output remain flagged; historical Metasploitable 2 items (5 carried-over) are excluded from KPI totals.</li>
        </ul>
      </div>

      <div class="grid-3">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Risk Posture Gauge</h2>
              <p class="card-sub">Blended peak (60%) + mean active score (40%)</p>
            </div>
          </div>
          <div id="chartGauge"></div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">AI Priority Tier Mix</h2>
              <p class="card-sub">Distribution after current weights &amp; simulation</p>
            </div>
          </div>
          <div id="chartDonut"></div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Project 8 Domain Radar</h2>
              <p class="card-sub">8 Windows / Linux assessment controls</p>
            </div>
          </div>
          <div id="chartRadar"></div>
        </div>
      </div>

      <div class="grid-asymmetric">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">AI Priority Score vs Base CVSS</h2>
              <p class="card-sub">Click any bar to inspect factor breakdown &amp; rationale</p>
            </div>
            <button class="btn btn-sm" id="btnOverviewToQueue">Full Queue →</button>
          </div>
          <div id="chartComparison"></div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Likelihood × Impact Risk Matrix</h2>
              <p class="card-sub">Active findings mapped on a 5×5 risk grid</p>
            </div>
          </div>
          <div id="chartMatrix"></div>
        </div>
      </div>
    `;

    CHARTS.renderRiskGauge(document.getElementById("chartGauge"), posture);
    CHARTS.renderSeverityDonut(document.getElementById("chartDonut"), evaluated);
    CHARTS.renderControlRadar(document.getElementById("chartRadar"), controls);
    CHARTS.renderComparisonBars(document.getElementById("chartComparison"), evaluated, (fid) =>
      openFindingModal(fid, evaluated)
    );
    CHARTS.renderRiskMatrix(document.getElementById("chartMatrix"), evaluated, (fid) =>
      openFindingModal(fid, evaluated)
    );
    document.getElementById("btnOverviewToQueue").onclick = () => switchView("queue");
  }

  /* ------------------------------------------------------------------------ */
  /* VIEW 2: AI PRIORITY QUEUE                                                */
  /* ------------------------------------------------------------------------ */
  function renderQueue(evaluated) {
    const el = document.getElementById("view-queue");
    const norm = AI.normalizeWeights(state.weights);

    const filtered = evaluated.filter((f) => {
      if (state.filters.project !== "ALL" && f.project !== state.filters.project) return false;
      if (state.filters.tier !== "ALL" && !f.tier.label.toLowerCase().includes(state.filters.tier.toLowerCase())) return false;
      if (state.filters.search) {
        const hay = `${f.id} ${f.title} ${f.cve} ${f.asset} ${f.category} ${f.evidenceSummary}`.toLowerCase();
        if (!hay.includes(state.filters.search.toLowerCase())) return false;
      }
      return true;
    });

    const sliderHtml = AI.FACTOR_META.map(
      (meta) => `
      <div class="slider-box">
        <div class="slider-head">
          <span>${esc(meta.label)}</span>
          <span class="mono" style="color:var(--accent)">${Math.round(norm[meta.key] * 100)}%</span>
        </div>
        <input type="range" min="0" max="50" step="1" value="${state.weights[meta.key]}" data-wkey="${meta.key}" />
        <div class="slider-desc">${esc(meta.desc)}</div>
      </div>`
    ).join("");

    const rowsHtml = filtered.length
      ? filtered
          .map(
            (f) => `
        <tr class="clickable" data-fid="${esc(f.id)}">
          <td><strong>#${f.priorityRank}</strong></td>
          <td>
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              <strong class="mono" style="color:var(--accent)">${esc(f.id)}</strong>
              <span class="badge ${badgeClass(f.project === "MP7" ? "verified" : f.isDemo ? "demo" : "info")}">${esc(f.isDemo ? "MP8 DEMO" : f.project)}</span>
            </div>
            <div style="font-weight:600;color:var(--navy);margin-top:2px">${esc(f.title)}</div>
            <div style="font-size:11.5px;color:var(--text-muted)">${esc(f.asset)} • ${esc(f.cve)}</div>
          </td>
          <td><span class="badge ${badgeClass(f.tier.label)}">${esc(f.tier.label)}</span></td>
          <td>
            <div class="score-pill">
              <span style="color:${colorForScore(f.aiScore)}">${f.aiScore}</span>
              <span class="score-bar-mini"><span style="width:${f.aiScore}%;background:${colorForScore(f.aiScore)}"></span></span>
            </div>
            ${f.reductionPct > 0 ? `<div style="font-size:11px;color:var(--ok)">↓ ${f.reductionPct}% from ${f.aiBaseScore}</div>` : `<div style="font-size:11px;color:var(--text-muted)">Base ${f.aiBaseScore}/100</div>`}
          </td>
          <td class="mono">${(Number(f.cvssScore) || 0).toFixed(1)}</td>
          <td style="font-size:12px;color:var(--text-muted);max-width:280px">${esc(f.topDrivers.slice(0, 2).map((d) => `${d.label} (${d.raw})`).join(" • "))}</td>
          <td style="font-size:12px">${esc(f.slaTarget || "Review")}</td>
        </tr>`
          )
          .join("")
      : `<tr><td colspan="7" class="empty-state">No findings match the current filter criteria.</td></tr>`;

    el.innerHTML = `
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Interactive AI Scoring Policy Weights</h2>
            <p class="card-sub">Adjust weights to match your organisation's risk appetite — scores automatically normalize to 100%</p>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap">
            <button class="btn btn-sm" data-preset="balanced">Balanced</button>
            <button class="btn btn-sm" data-preset="exploit">Exploit-First</button>
            <button class="btn btn-sm" data-preset="quickwins">Quick Wins</button>
          </div>
        </div>
        <div class="weights-grid">${sliderHtml}</div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Ranked Vulnerability Queue (${filtered.length} of ${evaluated.length})</h2>
            <p class="card-sub">Click any row for full explainable AI breakdown, evidence citation, and remediation links</p>
          </div>
        </div>

        <div class="toolbar">
          <input type="text" class="input search-input" id="queueSearch" placeholder="Search ID, title, CVE, asset, or evidence..." value="${esc(state.filters.search)}" />
          <select id="queueProject">
            <option value="ALL" ${state.filters.project === "ALL" ? "selected" : ""}>All Projects</option>
            <option value="MP7" ${state.filters.project === "MP7" ? "selected" : ""}>Mini Project 7</option>
            <option value="MP8" ${state.filters.project === "MP8" ? "selected" : ""}>Mini Project 8</option>
          </select>
          <select id="queueTier">
            <option value="ALL" ${state.filters.tier === "ALL" ? "selected" : ""}>All Tiers</option>
            <option value="critical" ${state.filters.tier === "critical" ? "selected" : ""}>Critical</option>
            <option value="high" ${state.filters.tier === "high" ? "selected" : ""}>High</option>
            <option value="medium" ${state.filters.tier === "medium" ? "selected" : ""}>Medium</option>
            <option value="low" ${state.filters.tier === "low" ? "selected" : ""}>Low</option>
            <option value="info" ${state.filters.tier === "info" ? "selected" : ""}>Informational</option>
          </select>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Rank</th>
                <th>Finding</th>
                <th>AI Tier</th>
                <th>AI Score</th>
                <th>CVSS</th>
                <th>Top Risk Drivers</th>
                <th>Target SLA</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      </div>
    `;

    el.querySelectorAll('input[type="range"]').forEach((slider) => {
      slider.addEventListener("input", () => {
        state.weights[slider.dataset.wkey] = Number(slider.value);
        saveState();
        renderAll();
      });
    });

    el.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const p = btn.dataset.preset;
        if (p === "balanced") state.weights = deepClone(BASE.defaultWeights);
        else if (p === "exploit") state.weights = { cvss: 25, exploit: 40, exposure: 20, eol: 10, confidence: 5, quickWin: 0 };
        else if (p === "quickwins") state.weights = { cvss: 15, exploit: 15, exposure: 15, eol: 10, confidence: 10, quickWin: 35 };
        saveState();
        renderAll();
        showToast(`Applied "${btn.textContent}" prioritisation policy.`);
      });
    });

    const sInput = document.getElementById("queueSearch");
    sInput.addEventListener("input", () => {
      const pos = sInput.selectionStart;
      state.filters.search = sInput.value;
      renderQueue(evaluated);
      const next = document.getElementById("queueSearch");
      if (next) {
        next.focus();
        try { next.setSelectionRange(pos, pos); } catch {}
      }
    });
    document.getElementById("queueProject").addEventListener("change", (e) => {
      state.filters.project = e.target.value;
      renderQueue(evaluated);
    });
    document.getElementById("queueTier").addEventListener("change", (e) => {
      state.filters.tier = e.target.value;
      renderQueue(evaluated);
    });

    el.querySelectorAll("tbody tr[data-fid]").forEach((tr) => {
      tr.addEventListener("click", () => openFindingModal(tr.dataset.fid, evaluated));
    });
  }

  /* ------------------------------------------------------------------------ */
  /* VIEW 3: PROJECT 7 EVIDENCE                                               */
  /* ------------------------------------------------------------------------ */
  function renderMP7() {
    const el = document.getElementById("view-mp7");
    const [scanHost, ipcfgHost] = BASE.hosts;

    el.innerHTML = `
      <div class="grid-2">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${esc(scanHost.label)}</h2>
              <p class="card-sub">${esc(scanHost.source)}</p>
            </div>
            <span class="badge badge-high">Vulnerable (MS17-010)</span>
          </div>
          <div class="host-card">
            <div class="kv-list">
              <div class="kv-key">IPv4 Address</div><div class="kv-val mono"><strong>${esc(scanHost.ip)}</strong></div>
              <div class="kv-key">OS Identified</div><div class="kv-val">${esc(scanHost.os)}</div>
              <div class="kv-key">CPE</div><div class="kv-val mono">${esc(scanHost.cpe)}</div>
              <div class="kv-key">Host / Workgroup</div><div class="kv-val mono">${esc(scanHost.computerName)} / ${esc(scanHost.workgroup)}</div>
              <div class="kv-key">MAC Address</div><div class="kv-val mono">${esc(scanHost.mac)}</div>
              <div class="kv-key">Scan Timing</div><div class="kv-val">${esc(scanHost.nmapLatency)}</div>
              <div class="kv-key">Ping Stats</div><div class="kv-val">${esc(scanHost.pingStats)}</div>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${esc(ipcfgHost.label)}</h2>
              <p class="card-sub">${esc(ipcfgHost.source)}</p>
            </div>
            <span class="badge badge-medium">IP Mismatch Retained</span>
          </div>
          <div class="host-card warn">
            <div class="kv-list">
              <div class="kv-key">IPv4 Address</div><div class="kv-val mono"><strong>${esc(ipcfgHost.ip)}</strong></div>
              <div class="kv-key">Subnet / Gateway</div><div class="kv-val mono">${esc(ipcfgHost.subnet)} • GW ${esc(ipcfgHost.gateway)}</div>
              <div class="kv-key">IPv6 Link-Local</div><div class="kv-val mono">${esc(ipcfgHost.ipv6LinkLocal)}</div>
              <div class="kv-key">Adapter</div><div class="kv-val">${esc(ipcfgHost.adapter)}</div>
              <div class="kv-key">OS Banner</div><div class="kv-val mono">${esc(ipcfgHost.os)}</div>
              <div class="kv-key">User Profile</div><div class="kv-val mono">${esc(ipcfgHost.observedUser)}</div>
              <div class="kv-key">Tunnel Adapter</div><div class="kv-val">${esc(ipcfgHost.tunnelAdapter)}</div>
            </div>
          </div>
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">TCP Port Scan Table (10.10.10.20)</h2>
              <p class="card-sub">4 TCP ports checked by Nmap 7.94 at ${esc(BASE.meta.sources[0].scanTimestamp)}</p>
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Port</th><th>State</th><th>Service</th><th>Risk</th><th>Notes</th></tr></thead>
              <tbody>
                ${BASE.ports
                  .map(
                    (p) => `
                  <tr>
                    <td class="mono"><strong>${esc(p.port)}</strong></td>
                    <td><span class="badge ${p.state === "Open" ? "badge-medium" : "badge-ok"}">${esc(p.state)}</span></td>
                    <td class="mono">${esc(p.service)}</td>
                    <td><span class="badge ${badgeClass(p.exposureRisk)}">${esc(p.exposureRisk)}</span></td>
                    <td style="font-size:12px;color:var(--text-muted)">${esc(p.note)}</td>
                  </tr>`
                  )
                  .join("")}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">NSE Script Verification Results</h2>
              <p class="card-sub">Explicitly distinguishes visible outputs vs missing screenshots</p>
            </div>
          </div>
          <div style="display:flex;flex-direction:column;gap:10px">
            ${BASE.nseScripts
              .map(
                (s) => `
              <div class="host-card">
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:5px">
                  <strong class="mono">${esc(s.script)}</strong>
                  <span class="badge ${badgeClass(s.status)}">${esc(s.status)}</span>
                </div>
                <div style="font-size:12.5px">${esc(s.summary)}</div>
                <div style="font-size:11.5px;color:var(--text-muted);margin-top:4px"><em>Caveat:</em> ${esc(s.caveat)}</div>
              </div>`
              )
              .join("")}
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Observed Command Log (MP7 Methodology, p. 3–4)</h2>
            <p class="card-sub">Safe vulnerability check sequence — no exploitation performed</p>
          </div>
        </div>
        ${BASE.commands
          .map(
            (c) => `
          <div style="margin-bottom:12px">
            <div style="font-size:12px;color:var(--text-muted)"><strong>Step ${c.step}</strong> • ${esc(c.host)} (${esc(c.sourcePage)}) — ${esc(c.purpose)}</div>
            <pre class="code-block">$ ${esc(c.command)}\n# Output: ${esc(c.result)}</pre>
          </div>`
          )
          .join("")}
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-header">
            <div><h2 class="card-title">Evidence Limitations &amp; Notes</h2></div>
          </div>
          <ul class="bullet-list">
            ${BASE.limitations.map((l) => `<li>${esc(l)}</li>`).join("")}
          </ul>
        </div>

        <div class="card historical-card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Historical Context (Excluded from Totals)</h2>
              <p class="card-sub">${esc(BASE.historicalContext.source)}</p>
            </div>
            <button class="btn btn-sm" id="btnToggleHistorical">${state.showHistorical ? "Hide Details" : "Show Details"}</button>
          </div>
          <p style="font-size:12.5px;color:var(--text-muted);margin:0">${esc(BASE.historicalContext.reasonExcluded)}</p>
          ${
            state.showHistorical
              ? `
            <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">
              <strong style="font-size:12.5px">Metasploitable 2:</strong>
              <span class="badge badge-critical">1 Critical</span>
              <span class="badge badge-high">4 High</span>
              <span class="badge badge-pending">5 Total — Projects 5 &amp; 6 Carried Over</span>
            </div>`
              : ""
          }
        </div>
      </div>
    `;

    document.getElementById("btnToggleHistorical").onclick = () => {
      state.showHistorical = !state.showHistorical;
      saveState();
      renderMP7();
    };
  }

  /* ------------------------------------------------------------------------ */
  /* VIEW 4: PROJECT 8 CHECKLIST                                              */
  /* ------------------------------------------------------------------------ */
  function renderMP8(controls) {
    const el = document.getElementById("view-mp8");
    const assessed = controls.filter((c) => c.status !== "Not Assessed").length;

    const cardsHtml = controls
      .map((c) => {
        const showWin = state.p8OsFilter === "ALL" || state.p8OsFilter === "WINDOWS";
        const showLin = state.p8OsFilter === "ALL" || state.p8OsFilter === "LINUX";
        return `
        <div class="p8-card">
          <div class="p8-card-head">
            <div>
              <div class="p8-id">${esc(c.id)} • ${esc(c.osTarget)}</div>
              <h3 class="p8-title">${esc(c.domain)}</h3>
            </div>
            <div style="display:flex;gap:5px;flex-wrap:wrap;justify-content:flex-end">
              ${c._isDemo ? `<span class="badge badge-demo">DEMO</span>` : ""}
              <span class="badge ${badgeClass(c.status)}">${esc(c.status)}</span>
            </div>
          </div>

          <div class="p8-crossref"><strong>MP7 Cross-Reference:</strong> ${esc(c.p7CrossRef)}</div>

          ${
            c.evidenceNotes
              ? `<div style="font-size:12px"><strong>Recorded Note:</strong> ${esc(c.evidenceNotes)}</div>`
              : ""
          }

          <div class="p8-checklist-cols" style="grid-template-columns:${showWin && showLin ? "1fr 1fr" : "1fr"}">
            ${showWin ? `<div><strong>Windows Checks</strong><ul>${c.windowsChecks.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>` : ""}
            ${showLin ? `<div><strong>Linux Checks</strong><ul>${c.linuxChecks.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>` : ""}
          </div>

          <div class="p8-actions">
            <span class="badge ${badgeClass(c.severity)}">Severity: ${esc(c.severity)}</span>
            <button class="btn btn-sm btn-secondary" data-edit-p8="${esc(c.id)}">Record / Edit Finding</button>
          </div>
        </div>`;
      })
      .join("");

    el.innerHTML = `
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Mini Project 8 — 8 Required Examination Domains (${assessed}/8 Updated)</h2>
            <p class="card-sub">Edit any control directly, import your filled Project 8 JSON/CSV file, or preview clearly-badged demo data.</p>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <select id="p8OsFilter" aria-label="Filter OS checks">
              <option value="ALL" ${state.p8OsFilter === "ALL" ? "selected" : ""}>Show Windows &amp; Linux</option>
              <option value="WINDOWS" ${state.p8OsFilter === "WINDOWS" ? "selected" : ""}>Windows Checks Only</option>
              <option value="LINUX" ${state.p8OsFilter === "LINUX" ? "selected" : ""}>Linux Checks Only</option>
            </select>
            <button class="btn btn-sm" id="btnDownloadP8Template">Template JSON</button>
            <button class="btn btn-sm btn-primary" id="btnImportP8">Import JSON / CSV</button>
            <button class="btn btn-sm ${state.demoMode ? "btn-danger-outline" : "btn-secondary"}" id="btnToggleDemo">
              ${state.demoMode ? "Clear Demo Data" : "Preview Illustrative Demo"}
            </button>
          </div>
        </div>
      </div>

      <div class="p8-grid">${cardsHtml}</div>
    `;

    document.getElementById("p8OsFilter").addEventListener("change", (e) => {
      state.p8OsFilter = e.target.value;
      renderMP8(controls);
    });

    document.getElementById("btnDownloadP8Template").onclick = () => {
      const template = {
        project: "MP8",
        preparedBy: "Hanish P.",
        assessmentDate: new Date().toISOString().slice(0, 10),
        controls: BASE.project8Controls.map((c) => ({
          id: c.id,
          domain: c.domain,
          status: "Not Assessed",
          severity: "Pending",
          osScope: "Windows & Linux",
          evidenceNotes: "",
          findingTitle: "",
          cvssScore: 0
        }))
      };
      downloadText("project8-import-template.json", JSON.stringify(template, null, 2), "application/json");
      showToast("Downloaded Project 8 JSON template.");
    };

    document.getElementById("btnImportP8").onclick = () => document.getElementById("p8FileInput").click();

    document.getElementById("btnToggleDemo").onclick = () => {
      state.demoMode = !state.demoMode;
      saveState();
      renderAll();
      showToast(state.demoMode ? "Loaded illustrative demo findings (badged DEMO)." : "Cleared demo data.");
    };

    el.querySelectorAll("[data-edit-p8]").forEach((btn) => {
      btn.addEventListener("click", () => openP8EditorModal(btn.dataset.editP8));
    });
  }

  /* ------------------------------------------------------------------------ */
  /* VIEW 5: REMEDIATION & WHAT-IF SIMULATOR                                  */
  /* ------------------------------------------------------------------------ */
  function renderRemediation(evaluated, posture) {
    const el = document.getElementById("view-remediation");
    const appliedSet = new Set(state.appliedRemIds);

    const simHtml = BASE.remediations
      .map((rem) => {
        const checked = appliedSet.has(rem.id);
        const impacts = Object.entries(rem.riskReduction || {})
          .filter(([, pct]) => pct > 0)
          .map(([fid, pct]) => `${fid} −${Math.round(pct * 100)}%`)
          .join(" • ");
        return `
        <label class="sim-item ${checked ? "active" : ""}">
          <input type="checkbox" data-rem="${esc(rem.id)}" ${checked ? "checked" : ""} />
          <div style="flex:1">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
              <strong>${esc(rem.id)}: ${esc(rem.title)}</strong>
              <span class="badge ${badgeClass(rem.priority === "Immediate" ? "Critical" : rem.priority === "High" ? "High" : rem.priority === "Within 1 week" ? "Medium" : "Info")}">${esc(rem.priority)}</span>
            </div>
            <div style="font-size:12.5px;color:var(--text-muted);margin-top:3px">${esc(rem.description)}</div>
            <div class="sim-meta">
              <span class="badge badge-pending">Timeframe: ${esc(rem.timeframe)}</span>
              <span class="badge badge-pending">Effort: ${esc(rem.effort)}</span>
              ${impacts ? `<span class="badge badge-ok">Est. reduction: ${esc(impacts)}</span>` : ""}
              <span class="badge badge-info">${esc(rem.source)}</span>
            </div>
          </div>
        </label>`;
      })
      .join("");

    const impactRows = evaluated
      .filter((f) => f.project === "MP7")
      .map(
        (f) => `
      <tr>
        <td class="mono"><strong>${esc(f.id)}</strong></td>
        <td>${esc(f.title)}</td>
        <td class="mono">${f.aiBaseScore}</td>
        <td class="mono"><strong style="color:${colorForScore(f.aiScore)}">${f.aiScore}</strong></td>
        <td>${f.reductionPct > 0 ? `<span class="badge badge-ok">↓ ${f.reductionPct}%</span>` : `<span class="badge badge-pending">No change</span>`}</td>
        <td><span class="badge ${badgeClass(f.tier.label)}">${esc(f.tier.label)}</span></td>
      </tr>`
      )
      .join("");

    el.innerHTML = `
      <div class="grid-asymmetric">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Remediation Action Plan (MP7 Section 6)</h2>
              <p class="card-sub">Toggle controls below to model multiplicative residual risk reduction</p>
            </div>
            <div style="display:flex;gap:6px">
              <button class="btn btn-sm" id="btnSimAll">Apply All</button>
              <button class="btn btn-sm" id="btnSimNone">Clear</button>
            </div>
          </div>
          ${simHtml}
        </div>

        <div style="display:flex;flex-direction:column;gap:16px">
          <div class="card">
            <div class="card-header">
              <div>
                <h2 class="card-title">Simulated Risk Posture</h2>
                <p class="card-sub">Updates instantaneously as you toggle fixes</p>
              </div>
            </div>
            <div id="simGauge"></div>
            <div style="display:flex;justify-content:space-around;text-align:center;margin-top:12px;padding-top:12px;border-top:1px solid var(--border)">
              <div><div class="kpi-label">Baseline</div><div style="font-size:20px;font-weight:800">${posture.baseRisk}</div></div>
              <div><div class="kpi-label">Simulated</div><div style="font-size:20px;font-weight:800;color:${colorForScore(posture.currentRisk)}">${posture.currentRisk}</div></div>
              <div><div class="kpi-label">Reduction</div><div style="font-size:20px;font-weight:800;color:var(--ok)">−${posture.delta}</div></div>
            </div>
          </div>

          <div class="card">
            <div class="card-header"><div><h2 class="card-title">Before vs After by Finding</h2></div></div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>ID</th><th>Finding</th><th>Base</th><th>Now</th><th>Δ</th><th>Tier</th></tr></thead>
                <tbody>${impactRows}</tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    `;

    CHARTS.renderRiskGauge(document.getElementById("simGauge"), posture);

    el.querySelectorAll('input[data-rem]').forEach((cb) => {
      cb.addEventListener("change", () => {
        const set = new Set(state.appliedRemIds);
        if (cb.checked) set.add(cb.dataset.rem);
        else set.delete(cb.dataset.rem);
        state.appliedRemIds = Array.from(set);
        saveState();
        renderAll();
      });
    });

    document.getElementById("btnSimAll").onclick = () => {
      state.appliedRemIds = BASE.remediations.map((r) => r.id);
      saveState();
      renderAll();
      showToast("Simulated all 5 recommended MP7 remediations.");
    };
    document.getElementById("btnSimNone").onclick = () => {
      state.appliedRemIds = [];
      saveState();
      renderAll();
      showToast("Cleared simulated remediations.");
    };
  }

  /* ------------------------------------------------------------------------ */
  /* VIEW 6: AI ASSISTANT                                                     */
  /* ------------------------------------------------------------------------ */
  function renderAssistant(evaluated, posture, controls) {
    const el = document.getElementById("view-assistant");
    const prompts = [
      "What should I fix first?",
      "Explain MS17-010 and F-01",
      "Why is there an IP mismatch?",
      "How does the AI scoring formula work?",
      "What is the status of Project 8?",
      "Are Metasploitable 2 findings included?"
    ];

    el.innerHTML = `
      <div class="card" style="padding:0;border:none;background:transparent;box-shadow:none">
        <div class="chat-shell">
          <div class="chat-messages" id="chatMessages">
            ${state.chatHistory
              .map((m) => `<div class="chat-bubble ${m.role}">${formatRichText(m.text)}</div>`)
              .join("")}
          </div>
          <div class="chat-prompts">
            ${prompts.map((p) => `<button class="btn btn-sm" data-prompt="${esc(p)}">${esc(p)}</button>`).join("")}
          </div>
          <form class="chat-input-row" id="chatForm">
            <input class="input" id="chatInput" placeholder="Ask about your Project 7 & 8 assessment..." autocomplete="off" />
            <button type="submit" class="btn btn-primary">Ask AI</button>
          </form>
        </div>
      </div>
    `;

    const msgs = document.getElementById("chatMessages");
    msgs.scrollTop = msgs.scrollHeight;

    function send(text) {
      const q = text.trim();
      if (!q) return;
      state.chatHistory.push({ role: "user", text: q });
      const reply = AI.answerQuestion(q, {
        evaluated,
        controls,
        discrepancy: BASE.evidenceDiscrepancy,
        appliedRemIds: new Set(state.appliedRemIds),
        posture,
        demoMode: state.demoMode
      });
      state.chatHistory.push({ role: "bot", text: reply });
      saveState();
      renderAssistant(evaluated, posture, controls);
    }

    el.querySelectorAll("[data-prompt]").forEach((b) => {
      b.addEventListener("click", () => send(b.dataset.prompt));
    });
    document.getElementById("chatForm").addEventListener("submit", (e) => {
      e.preventDefault();
      const input = document.getElementById("chatInput");
      send(input.value);
    });
  }

  /* ------------------------------------------------------------------------ */
  /* MODALS                                                                   */
  /* ------------------------------------------------------------------------ */
  function openModal(kicker, title, html) {
    document.getElementById("modalKicker").textContent = kicker;
    document.getElementById("modalTitle").textContent = title;
    document.getElementById("modalBody").innerHTML = html;
    document.getElementById("modalBackdrop").classList.remove("hidden");
  }

  function closeModal() {
    document.getElementById("modalBackdrop").classList.add("hidden");
  }

  function openFindingModal(fid, evaluated) {
    const f = evaluated.find((x) => x.id === fid);
    if (!f) return;

    const factorBars = f.contributions
      .map(
        (c) => `
      <div class="factor-row">
        <div><strong>${esc(c.label)}</strong> <span style="color:var(--text-muted);font-size:11px">(${c.weightPct}%)</span></div>
        <div class="comp-track"><div class="comp-fill" style="width:${c.raw}%;background:${c.color}"></div></div>
        <div class="mono" style="text-align:right">${c.raw} → +${c.weighted.toFixed(1)}</div>
      </div>`
      )
      .join("");

    openModal(
      `${f.id} • Rank #${f.priorityRank} • ${f.isDemo ? "DEMO DATA" : f.evidenceBasis}`,
      f.title,
      `
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px">
        <span class="badge ${badgeClass(f.tier.label)}">${esc(f.tier.label)}</span>
        <span class="badge badge-info">AI Score: ${f.aiScore}/100 (Base ${f.aiBaseScore})</span>
        <span class="badge badge-pending">CVSS: ${(Number(f.cvssScore) || 0).toFixed(1)}</span>
        <span class="badge badge-pending">SLA: ${esc(f.slaTarget || "Review")}</span>
        ${f.reductionPct > 0 ? `<span class="badge badge-ok">Simulated ↓ ${f.reductionPct}%</span>` : ""}
      </div>

      <div class="brief-box" style="margin-bottom:14px">
        <h3>AI Priority Rationale</h3>
        <p style="margin:0">${esc(f.rationale)}</p>
      </div>

      <h3 style="font-size:13.5px;margin:0 0 8px;color:var(--navy)">Factor Contribution Breakdown</h3>
      <div style="margin-bottom:16px">${factorBars}</div>

      <div class="kv-list" style="margin-bottom:14px">
        <div class="kv-key">Asset</div><div class="kv-val mono">${esc(f.asset)}</div>
        <div class="kv-key">CVE / Reference</div><div class="kv-val mono">${esc(f.cve)}</div>
        <div class="kv-key">CVSS Basis</div><div class="kv-val">${esc(f.cvssSource || "Heuristic")}</div>
        <div class="kv-key">Evidence Summary</div><div class="kv-val">${esc(f.evidenceSummary)}</div>
        <div class="kv-key">Remediation</div><div class="kv-val">${esc(f.remediationSummary)}</div>
      </div>
      ${
        f.sourceUrl
          ? `<a class="btn btn-sm btn-secondary" href="${esc(f.sourceUrl)}" target="_blank" rel="noopener noreferrer">View Official NVD Advisory ↗</a>`
          : ""
      }
      `
    );
  }

  function openP8EditorModal(controlId) {
    const idx = state.controls.findIndex((c) => c.id === controlId);
    if (idx === -1) return;
    const c = state.controls[idx];
    const existingFinding = state.customFindings.find((f) => f.p8DomainId === c.id);

    openModal(
      `${c.id} • Mini Project 8 Control`,
      `Edit: ${c.domain}`,
      `
      <form id="p8EditForm">
        <div class="form-grid">
          <div class="form-group">
            <label for="edStatus">Control Status</label>
            <select id="edStatus">
              ${["Not Assessed", "Pass", "Warn", "Fail", "Partial (MP7)"]
                .map((s) => `<option value="${s}" ${c.status === s ? "selected" : ""}>${s}</option>`)
                .join("")}
            </select>
          </div>
          <div class="form-group">
            <label for="edSeverity">Risk Severity</label>
            <select id="edSeverity">
              ${["Pending", "Critical", "High", "Medium", "Low", "Informational"]
                .map((s) => `<option value="${s}" ${c.severity === s ? "selected" : ""}>${s}</option>`)
                .join("")}
            </select>
          </div>
          <div class="form-group">
            <label for="edOs">Operating System Scope</label>
            <select id="edOs">
              ${["Windows & Linux", "Windows", "Linux"]
                .map((s) => `<option value="${s}" ${c.osTarget === s ? "selected" : ""}>${s}</option>`)
                .join("")}
            </select>
          </div>
          <div class="form-group">
            <label for="edCvss">Estimated CVSS (0–10, optional)</label>
            <input type="number" step="0.1" min="0" max="10" id="edCvss" class="input" value="${existingFinding ? existingFinding.cvssScore : c.severity === "Critical" ? 9.0 : c.severity === "High" ? 7.5 : c.severity === "Medium" ? 5.5 : 3.0}" />
          </div>
          <div class="form-group full">
            <label for="edFindingTitle">Queue Finding Title (adds to AI Queue when Fail/Warn)</label>
            <input type="text" id="edFindingTitle" class="input" placeholder="e.g., Weak password lockout policy on Windows/Linux lab host" value="${esc(existingFinding ? existingFinding.title : "")}" />
          </div>
          <div class="form-group full">
            <label for="edNotes">Actual Evidence / Command Output Summary</label>
            <textarea id="edNotes" rows="3" placeholder="Paste concise evidence summary from your Project 8 report...">${esc(c.evidenceNotes || "")}</textarea>
          </div>
        </div>
        <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:14px">
          <button type="button" class="btn" id="btnCancelP8Edit">Cancel</button>
          <button type="submit" class="btn btn-primary">Save &amp; Re-Prioritise</button>
        </div>
      </form>`
    );

    document.getElementById("btnCancelP8Edit").onclick = closeModal;
    document.getElementById("p8EditForm").addEventListener("submit", (e) => {
      e.preventDefault();
      const status = document.getElementById("edStatus").value;
      const severity = document.getElementById("edSeverity").value;
      const osScope = document.getElementById("edOs").value;
      const cvss = Math.min(10, Math.max(0, Number(document.getElementById("edCvss").value) || 0));
      const fTitle = document.getElementById("edFindingTitle").value.trim();
      const notes = document.getElementById("edNotes").value.trim();

      state.controls[idx].status = status;
      state.controls[idx].severity = severity;
      state.controls[idx].osTarget = osScope;
      state.controls[idx].evidenceNotes = notes;

      // Sync custom finding in AI Queue
      state.customFindings = state.customFindings.filter((f) => f.p8DomainId !== c.id);
      if ((status === "Fail" || status === "Warn") && (fTitle || notes)) {
        const sevBase = Math.round(cvss * 10);
        const lik = severity === "Critical" ? 5 : severity === "High" ? 4 : severity === "Medium" ? 3 : 2;
        state.customFindings.push({
          id: `MP8-${c.id.replace("P8-", "")}`,
          project: "MP8",
          category: c.domain,
          p8DomainId: c.id,
          title: fTitle || `${c.domain} — ${status} finding`,
          asset: `${osScope} Lab Host`,
          osScope,
          reportSeverity: severity === "Pending" ? "Medium" : severity,
          cve: "N/A (MP8 Control)",
          cvssScore: cvss,
          cvssSource: "User-entered Project 8 estimate",
          cvssVector: "MP8 Host Control",
          status: "Open",
          evidenceBasis: "User-supplied — Project 8",
          evidenceSummary: notes || `Recorded under ${c.domain} (${status}).`,
          likelihood: lik,
          impact: lik,
          factors: {
            cvss: sevBase,
            exploit: Math.min(100, Math.round(sevBase * 0.92)),
            exposure: c.id === "P8-03" || c.id === "P8-04" ? 80 : 52,
            eol: c.id === "P8-06" ? 75 : 40,
            confidence: notes ? 85 : 65,
            quickWin: 78
          },
          remediationIds: [],
          remediationSummary: `Remediate ${c.domain} control and re-verify on ${osScope}.`,
          slaTarget: severity === "Critical" ? "Immediate" : severity === "High" ? "7 days" : "30 days"
        });
      }

      saveState();
      closeModal();
      renderAll();
      showToast(`Saved ${c.id} (${c.domain}) and updated AI Priority Queue.`);
    });
  }

  /* ------------------------------------------------------------------------ */
  /* IMPORT / EXPORT                                                          */
  /* ------------------------------------------------------------------------ */
  function downloadText(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function handleExport(kind, evaluated, posture, controls) {
    if (kind === "print") {
      window.print();
      return;
    }
    if (kind === "json") {
      const payload = {
        meta: BASE.meta,
        demoModeActive: state.demoMode,
        weightsNormalized: AI.normalizeWeights(state.weights),
        appliedRemediations: state.appliedRemIds,
        portfolioPosture: posture,
        prioritisedFindings: evaluated,
        project8Controls: controls,
        historicalExcluded: BASE.historicalContext
      };
      downloadText("mp9-ai-prioritisation-report.json", JSON.stringify(payload, null, 2), "application/json");
      showToast("Exported JSON dataset.");
    } else if (kind === "csv") {
      const headers = ["Rank", "ID", "Project", "Title", "Asset", "CVE", "AI_Score", "AI_Base", "Reduction_Pct", "Tier", "CVSS", "SLA", "Evidence_Basis"];
      const rows = evaluated.map((f) =>
        [f.priorityRank, f.id, f.project, f.title, f.asset, f.cve, f.aiScore, f.aiBaseScore, f.reductionPct, f.tier.label, f.cvssScore, f.slaTarget || "", f.evidenceBasis]
          .map((v) => `"${String(v).replace(/"/g, '""')}"`)
          .join(",")
      );
      downloadText("mp9-prioritised-findings.csv", [headers.join(","), ...rows].join("\n"), "text/csv");
      showToast("Exported prioritised CSV.");
    } else if (kind === "md") {
      const md = [
        `# Mini Project 9 — AI-Assisted Vulnerability Prioritisation Brief`,
        ``,
        `- **Prepared by:** ${BASE.meta.preparedBy}`,
        `- **Date:** ${new Date().toISOString().slice(0, 10)}`,
        `- **Portfolio Risk Score:** ${posture.currentRisk}/100 (Grade ${posture.grade} — ${posture.label})${posture.delta > 0 ? ` [↓ ${posture.delta} simulated]` : ""}`,
        `- **Project 8 Status:** ${state.demoMode ? "DEMO MODE ACTIVE (not for submission)" : `${controls.filter((c) => c.status !== "Not Assessed").length}/8 domains updated`}`,
        ``,
        `## Evidence Discrepancy Preserved`,
        `${BASE.evidenceDiscrepancy.summary}`,
        ``,
        `## Prioritised Findings Queue`,
        `| Rank | ID | Project | Finding | Tier | AI Score | CVSS | SLA |`,
        `|---|---|---|---|---|---:|---:|---|`,
        ...evaluated.map(
          (f) => `| ${f.priorityRank} | ${f.id} | ${f.project}${f.isDemo ? " (DEMO)" : ""} | ${f.title} | ${f.tier.label} | ${f.aiScore} | ${Number(f.cvssScore).toFixed(1)} | ${f.slaTarget || "Review"} |`
        ),
        ``,
        `## Project 8 Control Coverage`,
        ...controls.map((c) => `- **${c.id} — ${c.domain}**: ${c.status} (${c.severity})`),
        ``,
        `## Historical Context (Excluded from Active Totals)`,
        `${BASE.historicalContext.title}: 5 carried-over findings (1 Critical, 4 High) excluded per MP7 Section 8.`
      ].join("\n");
      downloadText("mp9-executive-brief.md", md, "text/markdown");
      showToast("Exported Markdown executive brief.");
    }
  }

  function handleP8Import(file) {
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const text = String(reader.result || "");
        let importedControls = [];
        if (file.name.toLowerCase().endsWith(".json")) {
          const parsed = JSON.parse(text);
          importedControls = Array.isArray(parsed) ? parsed : parsed.controls || [];
        } else {
          // Simple CSV parser: id,status,severity,osScope,findingTitle,cvssScore,evidenceNotes
          const lines = text.split(/\r?\n/).filter((l) => l.trim());
          const header = lines.shift().split(",").map((h) => h.trim().replace(/^"|"$/g, ""));
          importedControls = lines.map((line) => {
            const cols = line.split(",").map((v) => v.trim().replace(/^"|"$/g, ""));
            const obj = {};
            header.forEach((h, i) => (obj[h] = cols[i] || ""));
            return obj;
          });
        }

        let updated = 0;
        importedControls.forEach((imp) => {
          const target = state.controls.find(
            (c) => c.id === imp.id || c.domain.toLowerCase() === String(imp.domain || "").toLowerCase()
          );
          if (!target) return;
          if (imp.status) target.status = imp.status;
          if (imp.severity) target.severity = imp.severity;
          if (imp.osScope) target.osTarget = imp.osScope;
          if (imp.evidenceNotes != null) target.evidenceNotes = imp.evidenceNotes;

          state.customFindings = state.customFindings.filter((f) => f.p8DomainId !== target.id);
          if (target.status === "Fail" || target.status === "Warn") {
            const cvss = Math.min(10, Math.max(0, Number(imp.cvssScore) || 5.5));
            const sevBase = Math.round(cvss * 10);
            state.customFindings.push({
              id: `MP8-${target.id.replace("P8-", "")}`,
              project: "MP8",
              category: target.domain,
              p8DomainId: target.id,
              title: imp.findingTitle || `${target.domain} — ${target.status}`,
              asset: `${target.osTarget} Lab Host`,
              osScope: target.osTarget,
              reportSeverity: target.severity === "Pending" ? "Medium" : target.severity,
              cve: "N/A (MP8 Import)",
              cvssScore: cvss,
              cvssSource: "Imported Project 8 report data",
              cvssVector: "MP8 Import",
              status: "Open",
              evidenceBasis: `Imported from ${file.name}`,
              evidenceSummary: target.evidenceNotes || `Imported control status: ${target.status}.`,
              likelihood: target.severity === "High" || target.severity === "Critical" ? 4 : 3,
              impact: target.severity === "High" || target.severity === "Critical" ? 4 : 3,
              factors: { cvss: sevBase, exploit: Math.round(sevBase * 0.9), exposure: 58, eol: 40, confidence: 85, quickWin: 76 },
              remediationIds: [],
              remediationSummary: `Remediate ${target.domain} per Project 8 findings.`,
              slaTarget: target.severity === "Critical" ? "Immediate" : target.severity === "High" ? "7 days" : "30 days"
            });
          }
          updated++;
        });

        state.demoMode = false;
        saveState();
        renderAll();
        showToast(`Imported ${updated} Project 8 control record(s) from ${file.name}.`);
      } catch (err) {
        showToast(`Import failed: ${err.message}`);
      }
    };
    reader.readAsText(file);
  }

  /* ------------------------------------------------------------------------ */
  /* MASTER RENDER & EVENTS                                                   */
  /* ------------------------------------------------------------------------ */
  function switchView(viewName) {
    state.view = viewName;
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${viewName}`));
    document.getElementById("sidebar").classList.remove("open");
    saveState();
    renderAll();
  }

  function renderAll() {
    document.documentElement.setAttribute("data-theme", state.theme);
    const controls = getEffectiveControls();
    const findings = getActiveFindings();
    const evaluated = AI.evaluateFindings(findings, state.weights, new Set(state.appliedRemIds), BASE.remediations);
    const posture = AI.computePortfolioPosture(evaluated);

    renderTopMeta(evaluated, controls);
    renderNotices();

    if (state.view === "overview") renderOverview(evaluated, posture, controls);
    else if (state.view === "queue") renderQueue(evaluated);
    else if (state.view === "mp7") renderMP7();
    else if (state.view === "mp8") renderMP8(controls);
    else if (state.view === "remediation") renderRemediation(evaluated, posture);
    else if (state.view === "assistant") renderAssistant(evaluated, posture, controls);

    window._latestContext = { evaluated, posture, controls };
  }

  // Bind global controls
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.getElementById("mobileMenuBtn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });
  document.getElementById("btnThemeToggle").addEventListener("click", () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    saveState();
    renderAll();
  });
  document.getElementById("btnResetState").addEventListener("click", () => {
    if (!confirm("Reset all weights, simulated fixes, demo mode, and custom edits back to the verified Project 7 baseline?")) return;
    const theme = state.theme;
    state = defaultState();
    state.theme = theme;
    saveState();
    renderAll();
    showToast("Dashboard reset to verified baseline.");
  });
  document.getElementById("btnExportMenu").addEventListener("click", (e) => {
    e.stopPropagation();
    document.getElementById("exportDropdown").classList.toggle("hidden");
  });
  document.addEventListener("click", () => {
    document.getElementById("exportDropdown").classList.add("hidden");
  });
  document.querySelectorAll("#exportDropdown button").forEach((btn) => {
    btn.addEventListener("click", () => {
      const ctx = window._latestContext;
      handleExport(btn.dataset.export, ctx.evaluated, ctx.posture, ctx.controls);
    });
  });
  document.getElementById("p8FileInput").addEventListener("change", (e) => {
    if (e.target.files && e.target.files[0]) {
      handleP8Import(e.target.files[0]);
      e.target.value = "";
    }
  });
  document.getElementById("modalCloseBtn").addEventListener("click", closeModal);
  document.getElementById("modalBackdrop").addEventListener("click", (e) => {
    if (e.target.id === "modalBackdrop") closeModal();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeModal();
  });

  // Initial render
  switchView(state.view);
})();
