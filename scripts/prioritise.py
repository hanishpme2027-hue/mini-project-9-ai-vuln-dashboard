#!/usr/bin/env python3
"""
Mini Project 9 — Explainable AI-Assisted Vulnerability Prioritisation CLI
Zero external dependencies (Python 3 standard library only).

Usage:
    python scripts/prioritise.py
    python scripts/prioritise.py --input data/assessment-snapshot.json --export-csv ranked.csv
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Dict, List, Tuple

FACTOR_KEYS = ("cvss", "exploit", "exposure", "eol", "confidence", "quickWin")
DEFAULT_WEIGHTS = {
    "cvss": 30,
    "exploit": 25,
    "exposure": 15,
    "eol": 15,
    "confidence": 10,
    "quickWin": 5,
}


def normalize_weights(weights: Dict[str, float]) -> Dict[str, float]:
    total = sum(max(0.0, float(weights.get(k, 0.0))) for k in FACTOR_KEYS)
    if total <= 0:
        return {k: 1.0 / len(FACTOR_KEYS) for k in FACTOR_KEYS}
    return {k: max(0.0, float(weights.get(k, 0.0))) / total for k in FACTOR_KEYS}


def score_to_tier(score: int, report_severity: str) -> str:
    if report_severity == "Informational" and score < 25:
        return "Informational"
    if score >= 85:
        return "Critical (P0)"
    if score >= 65:
        return "High (P1)"
    if score >= 40:
        return "Medium (P2)"
    if score >= 20:
        return "Low (P3)"
    return "Informational"


def evaluate_findings(findings: List[dict], weights: Dict[str, float]) -> Tuple[List[dict], dict]:
    norm = normalize_weights(weights)
    results = []
    for f in findings:
        factors = f.get("factors", {})
        score = round(sum(float(factors.get(k, 0.0)) * norm[k] for k in FACTOR_KEYS))
        score = max(0, min(100, int(score)))
        tier = score_to_tier(score, f.get("reportSeverity", ""))
        item = dict(f)
        item["aiScore"] = score
        item["aiTier"] = tier
        results.append(item)

    results.sort(key=lambda x: (x["aiScore"], float(x.get("cvssScore", 0.0))), reverse=True)
    for idx, item in enumerate(results, start=1):
        item["rank"] = idx

    active = [r for r in results if r.get("reportSeverity") != "Informational"]
    if active:
        peak = max(r["aiScore"] for r in active)
        mean = sum(r["aiScore"] for r in active) / len(active)
        portfolio = round(peak * 0.6 + mean * 0.4)
    else:
        portfolio = 0

    grade = "F" if portfolio >= 80 else "D" if portfolio >= 65 else "C" if portfolio >= 45 else "B" if portfolio >= 25 else "A"
    return results, {"portfolioRiskScore": portfolio, "grade": grade, "activeCount": len(active)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Score and rank vulnerabilities for Mini Project 9.")
    parser.add_argument(
        "--input",
        default=str(Path(__file__).resolve().parent.parent / "data" / "assessment-snapshot.json"),
        help="Path to assessment JSON snapshot.",
    )
    parser.add_argument("--export-csv", help="Optional path to write ranked CSV output.")
    args = parser.parse_args()

    payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
    weights = payload.get("defaultWeights", DEFAULT_WEIGHTS)
    ranked, posture = evaluate_findings(payload.get("findings", []), weights)

    print(f"\n=== {payload.get('dashboardTitle', 'Mini Project 9')} ===")
    print(f"Prepared by: {payload.get('preparedBy', 'N/A')} | MP8 Attached: {payload.get('project8ReportAttached', False)}")
    print(f"Portfolio Risk Score: {posture['portfolioRiskScore']}/100 (Grade {posture['grade']}) | Active Findings: {posture['activeCount']}\n")

    print(f"{'Rank':<5} {'ID':<6} {'Proj':<5} {'Score':<6} {'CVSS':<5} {'Tier':<15} {'Title'}")
    print("-" * 92)
    for r in ranked:
        print(
            f"#{r['rank']:<4} {r['id']:<6} {r['project']:<5} {r['aiScore']:<6} "
            f"{float(r.get('cvssScore', 0.0)):<5.1f} {r['aiTier']:<15} {r['title']}"
        )

    hist = payload.get("historicalExcluded")
    if hist:
        print(
            f"\n[Excluded Historical Context] {hist['asset']}: "
            f"{hist['totalCarriedOver']} carried-over findings "
            f"({hist['critical']} Critical, {hist['high']} High) — not included in active totals."
        )

    if args.export_csv:
        out_path = Path(args.export_csv)
        with out_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["Rank", "ID", "Project", "AI_Score", "Tier", "CVSS", "Title", "Asset", "CVE", "SLA", "Evidence_Basis"])
            for r in ranked:
                writer.writerow([
                    r["rank"], r["id"], r["project"], r["aiScore"], r["aiTier"],
                    r.get("cvssScore", 0.0), r["title"], r.get("asset", ""),
                    r.get("cve", ""), r.get("slaTarget", ""), r.get("evidenceBasis", "")
                ])
        print(f"\nExported CSV to: {out_path}")


if __name__ == "__main__":
    main()
