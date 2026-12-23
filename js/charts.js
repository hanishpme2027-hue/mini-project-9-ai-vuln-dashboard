/**
 * Mini Project 9 — Offline Pure-SVG Interactive Chart Library
 * Zero external CDN dependencies — works seamlessly when opened locally from a .zip file.
 */

window.DashboardCharts = (function () {
  function esc(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function tierColor(label) {
    const s = String(label).toLowerCase();
    if (s.includes("critical")) return "#dc2626";
    if (s.includes("high")) return "#ea580c";
    if (s.includes("medium")) return "#d97706";
    if (s.includes("low")) return "#0d9488";
    if (s.includes("info")) return "#2563eb";
    return "#94a3b8";
  }

  /**
   * 1. Risk Posture Semi-Circular Gauge with Optional Simulated Delta Marker
   */
  function renderRiskGauge(container, posture) {
    if (!container) return;
    const score = Math.max(0, Math.min(100, posture.currentRisk || 0));
    const base = Math.max(0, Math.min(100, posture.baseRisk || 0));
    const cx = 130, cy = 118, r = 88;
    const startAngle = Math.PI;
    const totalArc = Math.PI * r;
    const progress = (score / 100) * totalArc;
    const strokeColor =
      score >= 80 ? "#dc2626" : score >= 65 ? "#ea580c" : score >= 45 ? "#d97706" : score >= 25 ? "#0d9488" : "#059669";

    const angleFor = (val) => startAngle - (val / 100) * Math.PI;
    const polar = (val, radius) => {
      const a = angleFor(val);
      return { x: cx + radius * Math.cos(a), y: cy - radius * Math.sin(a) };
    };
    const basePt = polar(base, r);
    const curPt = polar(score, r);

    container.innerHTML = `
      <svg viewBox="0 0 260 148" class="chart-svg gauge-svg" role="img" aria-label="Portfolio Risk Posture Score ${score} out of 100">
        <defs>
          <linearGradient id="gaugeTrack" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#059669" stop-opacity="0.22"/>
            <stop offset="50%" stop-color="#d97706" stop-opacity="0.24"/>
            <stop offset="100%" stop-color="#dc2626" stop-opacity="0.28"/>
          </linearGradient>
        </defs>
        <path d="M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}"
              fill="none" stroke="url(#gaugeTrack)" stroke-width="18" stroke-linecap="round"/>
        <path d="M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}"
              fill="none" stroke="${strokeColor}" stroke-width="18" stroke-linecap="round"
              stroke-dasharray="${progress.toFixed(1)} ${totalArc.toFixed(1)}"
              style="transition: stroke-dasharray 0.45s ease, stroke 0.35s ease;"/>
        ${posture.delta > 0 ? `
          <circle cx="${basePt.x.toFixed(1)}" cy="${basePt.y.toFixed(1)}" r="5.5"
                  fill="var(--surface)" stroke="#64748b" stroke-width="2">
            <title>Baseline before simulation: ${base}/100</title>
          </circle>
        ` : ""}
        <circle cx="${curPt.x.toFixed(1)}" cy="${curPt.y.toFixed(1)}" r="6"
                fill="${strokeColor}" stroke="var(--surface)" stroke-width="2.5">
          <title>Current Risk Score: ${score}/100</title>
        </circle>
        <text x="${cx}" y="${cy - 24}" text-anchor="middle" class="gauge-score">${score}</text>
        <text x="${cx}" y="${cy - 4}" text-anchor="middle" class="gauge-sub">/ 100 • Grade ${esc(posture.grade)}</text>
        <text x="${cx - r}" y="${cy + 20}" text-anchor="middle" class="gauge-tick">0</text>
        <text x="${cx}" y="${cy + 20}" text-anchor="middle" class="gauge-label">${esc(posture.label)}</text>
        <text x="${cx + r}" y="${cy + 20}" text-anchor="middle" class="gauge-tick">100</text>
      </svg>
      ${posture.delta > 0 ? `
        <div class="gauge-delta-pill">↓ ${posture.delta} pts reduced from baseline (${base})</div>
      ` : `
        <div class="gauge-delta-hint">Baseline posture • toggle fixes in Simulator</div>
      `}
    `;
  }

  /**
   * 2. Priority Tier Distribution Donut Chart
   */
  function renderSeverityDonut(container, evaluatedFindings) {
    if (!container) return;
    const buckets = [
      { key: "Critical", color: "#dc2626", count: 0 },
      { key: "High", color: "#ea580c", count: 0 },
      { key: "Medium", color: "#d97706", count: 0 },
      { key: "Low", color: "#0d9488", count: 0 },
      { key: "Informational", color: "#2563eb", count: 0 }
    ];

    evaluatedFindings.forEach((f) => {
      const lbl = f.tier.label;
      if (lbl.startsWith("Critical")) buckets[0].count++;
      else if (lbl.startsWith("High")) buckets[1].count++;
      else if (lbl.startsWith("Medium")) buckets[2].count++;
      else if (lbl.startsWith("Low")) buckets[3].count++;
      else buckets[4].count++;
    });

    const total = Math.max(1, evaluatedFindings.length);
    const r = 56, cx = 74, cy = 74, circ = 2 * Math.PI * r;
    let offset = 0;

    const slices = buckets
      .filter((b) => b.count > 0)
      .map((b) => {
        const len = (b.count / total) * circ;
        const svg = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${b.color}" stroke-width="18"
          stroke-dasharray="${len.toFixed(2)} ${(circ - len).toFixed(2)}"
          stroke-dashoffset="${(-offset).toFixed(2)}"
          transform="rotate(-90 ${cx} ${cy})">
          <title>${b.key}: ${b.count} finding(s)</title>
        </circle>`;
        offset += len;
        return svg;
      })
      .join("");

    const legend = buckets
      .map(
        (b) => `
      <div class="donut-legend-row">
        <span class="legend-dot" style="background:${b.color}"></span>
        <span class="legend-name">${esc(b.key)}</span>
        <strong class="legend-val">${b.count}</strong>
      </div>`
      )
      .join("");

    container.innerHTML = `
      <div class="donut-wrap">
        <svg viewBox="0 0 148 148" class="donut-svg" role="img" aria-label="AI Priority Tier Distribution">
          <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="var(--border)" stroke-width="18"/>
          ${slices}
          <text x="${cx}" y="${cy - 2}" text-anchor="middle" class="donut-center-num">${evaluatedFindings.length}</text>
          <text x="${cx}" y="${cy + 14}" text-anchor="middle" class="donut-center-sub">Active Items</text>
        </svg>
        <div class="donut-legend">${legend}</div>
      </div>
    `;
  }

  /**
   * 3. 5×5 Likelihood vs Impact Risk Matrix Heatmap
   */
  function renderRiskMatrix(container, evaluatedFindings, onSelectFinding) {
    if (!container) return;
    const cellMap = {};
    evaluatedFindings.forEach((f) => {
      const l = Math.min(5, Math.max(1, Number(f.likelihood) || 1));
      const imp = Math.min(5, Math.max(1, Number(f.impact) || 1));
      const k = `${l}-${imp}`;
      if (!cellMap[k]) cellMap[k] = [];
      cellMap[k].push(f);
    });

    const cellTone = (l, i) => {
      const prod = l * i;
      if (prod >= 20) return "rm-crit";
      if (prod >= 12) return "rm-high";
      if (prod >= 6) return "rm-med";
      return "rm-low";
    };

    let rowsHtml = "";
    for (let l = 5; l >= 1; l--) {
      let cells = `<div class="rm-axis-y">L${l}</div>`;
      for (let imp = 1; imp <= 5; imp++) {
        const items = cellMap[`${l}-${imp}`] || [];
        const chips = items
          .map(
            (f) =>
              `<button class="rm-chip" data-fid="${esc(f.id)}" title="${esc(f.id + ': ' + f.title + ' (AI ' + f.aiScore + '/100)')}">${esc(f.id)}</button>`
          )
          .join("");
        cells += `<div class="rm-cell ${cellTone(l, imp)}">${chips}</div>`;
      }
      rowsHtml += `<div class="rm-row">${cells}</div>`;
    }

    container.innerHTML = `
      <div class="rm-grid">
        ${rowsHtml}
        <div class="rm-row rm-axis-x-row">
          <div class="rm-axis-corner">L / I</div>
          <div class="rm-axis-x">I1</div>
          <div class="rm-axis-x">I2</div>
          <div class="rm-axis-x">I3</div>
          <div class="rm-axis-x">I4</div>
          <div class="rm-axis-x">I5</div>
        </div>
      </div>
      <div class="rm-caption">Y-axis: Likelihood (1–5) • X-axis: Impact (1–5) • Click any badge to inspect AI scoring</div>
    `;

    if (onSelectFinding) {
      container.querySelectorAll(".rm-chip").forEach((btn) => {
        btn.addEventListener("click", () => onSelectFinding(btn.dataset.fid));
      });
    }
  }

  /**
   * 4. AI Priority Score vs Base CVSS Comparison Bar Chart
   */
  function renderComparisonBars(container, evaluatedFindings, onSelectFinding) {
    if (!container) return;
    const rows = evaluatedFindings.slice(0, 7);
    if (!rows.length) {
      container.innerHTML = `<div class="empty-state">No findings match the current filter.</div>`;
      return;
    }

    const html = rows
      .map((f) => {
        const cvssPct = Math.round((Number(f.cvssScore) || 0) * 10);
        const color = tierColor(f.tier.label);
        return `
        <button class="comp-row" data-fid="${esc(f.id)}" title="Click to view explainable breakdown for ${esc(f.id)}">
          <div class="comp-label">
            <span class="comp-id">${esc(f.id)}</span>
            <span class="comp-title">${esc(f.title)}</span>
          </div>
          <div class="comp-bars">
            <div class="comp-track">
              <div class="comp-fill" style="width:${f.aiScore}%; background:${color}"></div>
              ${f.reductionPct > 0 ? `<div class="comp-ghost" style="width:${f.aiBaseScore}%"></div>` : ""}
            </div>
            <div class="comp-track cvss-track">
              <div class="comp-fill-cvss" style="width:${cvssPct}%"></div>
            </div>
          </div>
          <div class="comp-nums">
            <strong style="color:${color}">${f.aiScore}</strong>
            <span class="cvss-num">${(Number(f.cvssScore) || 0).toFixed(1)}</span>
          </div>
        </button>`;
      })
      .join("");

    container.innerHTML = `
      <div class="comp-legend">
        <span><i class="legend-dot" style="background:var(--accent)"></i> AI Priority (0–100)</span>
        <span><i class="legend-dot" style="background:#94a3b8"></i> Base CVSS × 10</span>
      </div>
      <div class="comp-list">${html}</div>
    `;

    if (onSelectFinding) {
      container.querySelectorAll(".comp-row").forEach((btn) => {
        btn.addEventListener("click", () => onSelectFinding(btn.dataset.fid));
      });
    }
  }

  /**
   * 5. Project 8 — 8-Domain Security Control Radar Chart
   */
  function renderControlRadar(container, controls) {
    if (!container) return;
    const cx = 145, cy = 128, maxR = 82;
    const n = controls.length || 8;

    const statusScore = (status) => {
      if (status === "Pass") return 1.0;
      if (status === "Warn") return 0.55;
      if (status === "Partial (MP7)") return 0.35;
      if (status === "Fail") return 0.18;
      return 0.06; // Not Assessed
    };

    const pointAt = (idx, ratio, radius = maxR) => {
      const angle = (Math.PI * 2 * idx) / n - Math.PI / 2;
      return {
        x: cx + Math.cos(angle) * radius * ratio,
        y: cy + Math.sin(angle) * radius * ratio
      };
    };

    const rings = [0.25, 0.5, 0.75, 1.0]
      .map((r) => {
        const pts = controls.map((_, i) => {
          const p = pointAt(i, r);
          return `${p.x.toFixed(1)},${p.y.toFixed(1)}`;
        }).join(" ");
        return `<polygon points="${pts}" fill="none" stroke="var(--border)" stroke-width="1"/>`;
      })
      .join("");

    const axes = controls
      .map((c, i) => {
        const p = pointAt(i, 1);
        const lp = pointAt(i, 1.24);
        const anchor = lp.x < cx - 8 ? "end" : lp.x > cx + 8 ? "start" : "middle";
        return `
          <line x1="${cx}" y1="${cy}" x2="${p.x.toFixed(1)}" y2="${p.y.toFixed(1)}" stroke="var(--border)" stroke-width="1"/>
          <text x="${lp.x.toFixed(1)}" y="${(lp.y + 3).toFixed(1)}" text-anchor="${anchor}" class="radar-label">${esc(c.shortLabel)}</text>
        `;
      })
      .join("");

    const dataPts = controls
      .map((c, i) => {
        const p = pointAt(i, statusScore(c.status));
        return `${p.x.toFixed(1)},${p.y.toFixed(1)}`;
      })
      .join(" ");

    const dots = controls
      .map((c, i) => {
        const p = pointAt(i, statusScore(c.status));
        const col =
          c.status === "Pass" ? "#059669" :
          c.status === "Warn" ? "#d97706" :
          c.status === "Fail" ? "#dc2626" :
          c.status === "Partial (MP7)" ? "#0f6b75" : "#94a3b8";
        return `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="4.5" fill="${col}" stroke="var(--surface)" stroke-width="1.5">
          <title>${esc(c.domain)}: ${esc(c.status)}</title>
        </circle>`;
      })
      .join("");

    container.innerHTML = `
      <svg viewBox="0 0 290 256" class="chart-svg radar-svg" role="img" aria-label="Project 8 Control Coverage Radar">
        ${rings}
        ${axes}
        <polygon points="${dataPts}" fill="rgba(15,107,117,0.18)" stroke="#0f6b75" stroke-width="2"/>
        ${dots}
      </svg>
    `;
  }

  return {
    renderRiskGauge,
    renderSeverityDonut,
    renderRiskMatrix,
    renderComparisonBars,
    renderControlRadar
  };
})();
