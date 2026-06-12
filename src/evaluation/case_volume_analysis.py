"""Case-load analysis: what the deterministic policy gate would do.

Applies the committed case-creation policy (src/iris/case_creation_policy.py)
to the recorded model verdicts of the cross-model experiment and reports, per
model, how many cases the gate would open per run, how many of those fall on
ground-truth-positive alerts, and the severity composition of the cases
opened for unconfirmed alerts. No new model runs are involved: the result is
a deterministic function of the logged triage outputs.

Ground-truth labels are read from the per-seed details CSV written by
evaluate_triage_against_gt.py (the label is a per-alert property, identical
across models), so run_evaluator_batch.sh must have been run first.

Usage (from the repository root):
    python src/evaluation/case_volume_analysis.py \
        --triage-root Triaged/stage2 \
        --gt-details results/eval/stage2/gemma4_e4b/seed1_details.csv \
        --out results/tables/case_volume.csv
"""

from __future__ import annotations

import argparse
import csv
import glob
import json
import statistics
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.iris.case_creation_policy import should_create_case

SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")


def load_gt_labels(details_csv: str) -> dict[str, bool]:
    labels: dict[str, bool] = {}
    with open(details_csv, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            labels[row["alert_id"]] = row["gt_positive"].strip().lower() == "true"
    return labels


def analyse_run(path: str, gt: dict[str, bool]) -> dict:
    records = json.load(open(path, encoding="utf-8"))
    out = {
        "cases": 0,
        "on_gt_pos": 0,
        "on_gt_neg": 0,
        "parse_failures": 0,
        "neg_severity": Counter(),
    }
    for rec in records:
        triage = rec.get("triage")
        alert_id = str((rec.get("meta") or {}).get("alert_id"))
        if triage is None:
            out["parse_failures"] += 1
            continue
        if not should_create_case(triage):
            continue
        out["cases"] += 1
        if gt.get(alert_id):
            out["on_gt_pos"] += 1
        else:
            out["on_gt_neg"] += 1
            out["neg_severity"][str(triage.get("severity", "?"))] += 1
    return out


def mean_sd(values: list[float]) -> tuple[float, float]:
    if len(values) < 2:
        return (values[0] if values else 0.0), 0.0
    return statistics.mean(values), statistics.stdev(values)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--triage-root", default="Triaged/stage2",
                        help="Directory holding one subdirectory of triage_*.json per model.")
    parser.add_argument("--gt-details",
                        default="results/eval/stage2/gemma4_e4b/seed1_details.csv",
                        help="Any evaluator details CSV; supplies the per-alert GT labels.")
    parser.add_argument("--out", default="results/tables/case_volume.csv",
                        help="Output CSV path.")
    args = parser.parse_args()

    gt = load_gt_labels(args.gt_details)
    n_pos = sum(gt.values())
    print(f"GT labels: {len(gt)} alerts, {n_pos} positive\n")

    rows = []
    for model_dir in sorted(glob.glob(str(Path(args.triage_root) / "*") + "/")):
        model = Path(model_dir.rstrip("/")).name
        runs = [analyse_run(p, gt)
                for p in sorted(glob.glob(model_dir + "triage_*.json"))]
        if not runs:
            continue
        cases_m, cases_sd = mean_sd([r["cases"] for r in runs])
        pos_m, _ = mean_sd([r["on_gt_pos"] for r in runs])
        neg_m, _ = mean_sd([r["on_gt_neg"] for r in runs])
        pf_m, _ = mean_sd([r["parse_failures"] for r in runs])
        sev_means = {
            sev: sum(r["neg_severity"].get(sev, 0) for r in runs) / len(runs)
            for sev in SEVERITIES
        }
        rows.append({
            "model": model,
            "n_seeds": len(runs),
            "cases_mean": round(cases_m, 1),
            "cases_sd": round(cases_sd, 1),
            "cases_on_gt_positive_mean": round(pos_m, 1),
            "cases_on_gt_negative_mean": round(neg_m, 1),
            "parse_failures_mean": round(pf_m, 1),
            **{f"gt_negative_{s.lower()}_mean": round(v, 1)
               for s, v in sev_means.items()},
        })

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    print(f"{'model':14} {'cases':>7} {'on GT+':>7} {'on GT-':>7}  severity of GT- cases")
    for r in rows:
        sev = ", ".join(f"{s}:{r[f'gt_negative_{s.lower()}_mean']}"
                        for s in SEVERITIES
                        if r[f"gt_negative_{s.lower()}_mean"] > 0)
        print(f"{r['model']:14} {r['cases_mean']:>7} {r['cases_on_gt_positive_mean']:>7} "
              f"{r['cases_on_gt_negative_mean']:>7}  {sev}")
    print(f"\nWrote {out_path}")


if __name__ == "__main__":
    main()
