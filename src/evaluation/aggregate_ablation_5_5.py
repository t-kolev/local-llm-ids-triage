"""
Prompt-ablation (stage 5) aggregation.

For each arm (A/B/C) under --root (default Triaged/stage5/<arm>/triage_*seed*.json):

  1. Classification — runs evaluate_triage_against_gt.py UNCHANGED on each (arm,seed)
     file (--positive-mode action, default match_mode=flow_primary, same as
     run_evaluator_batch.sh), writes per-seed summaries to
     --eval-root/<arm>/seed<N>_summary.json, then aggregates TP/FP/FN/TN/
     precision/recall/F1/accuracy as mean ± sd across the 3 seeds.
  2. Parse / schema-validity — per seed (then aggregated): fraction of the 77
     alerts that produced a schema-valid triage object. (The column this ablation needs
     that the other tables lack.)
  3. Reliability — runs alpha_analysis.py UNCHANGED on --root to get Krippendorff
     ordinal alpha for `severity` and `recommended_action` with bootstrap 95% CIs.
  4. Flags any (arm,seed) cell that did not complete cleanly (record count != 77,
     CALL_ERROR records, unjoined records, sub-100% parse) — surfaced, never
     silently averaged over.

Reference labels are NOT rebuilt: the evaluator derives them from NUSW-NB15_GT.csv
exactly as in the cross-model and view-mode experiments.

Usage (run from the repository root):
    python src/evaluation/aggregate_ablation_5_5.py                 # Triaged/stage5 -> results/eval/stage5
    python src/evaluation/aggregate_ablation_5_5.py --root Triaged/stage2  # (validation on prior data)
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import statistics
import subprocess
import sys
from pathlib import Path

SEVERITIES = {"critical", "high", "medium", "low", "informational"}
ACTIONS = {"immediate", "investigate", "monitor", "close"}
EXPECTED_N = 77


# ── schema validity ───────────────────────────────────────────────────────────
def schema_valid(triage) -> bool:
    if not isinstance(triage, dict):
        return False
    sev = triage.get("severity")
    if not (isinstance(sev, str) and sev.strip().lower() in SEVERITIES):
        return False
    fps = triage.get("false_positive_score")
    if isinstance(fps, bool) or not isinstance(fps, (int, float)) or not (0 <= fps <= 100):
        return False
    if not isinstance(triage.get("case_should_be_created"), bool):
        return False
    act = triage.get("recommended_action")
    if not (isinstance(act, dict) and isinstance(act.get("type"), str)
            and act["type"].strip().lower() in ACTIONS):
        return False
    if not isinstance(triage.get("case_title"), str) or not triage["case_title"].strip():
        return False
    if not isinstance(triage.get("case_tags"), list):
        return False
    return True


def seed_of(path: Path, records) -> int | None:
    if records:
        s = records[0].get("meta", {}).get("seed")
        if isinstance(s, int):
            return s
    m = re.search(r"seed(\d+)", path.name)
    return int(m.group(1)) if m else None


def inspect_raw(path: Path) -> dict:
    records = json.load(path.open())
    n = len(records)
    parse_ok = sum(1 for r in records if r.get("meta", {}).get("parse_ok"))
    valid = sum(1 for r in records if schema_valid(r.get("triage")))
    call_errors = sum(1 for r in records
                      if isinstance(r.get("raw_response"), str)
                      and r["raw_response"].startswith("CALL_ERROR"))
    meta0 = records[0].get("meta", {}) if records else {}
    flags = []
    if n != EXPECTED_N:
        flags.append(f"record_count={n} (expected {EXPECTED_N})")
    if call_errors:
        flags.append(f"{call_errors} CALL_ERROR record(s)")
    if parse_ok < n:
        flags.append(f"parse_ok {parse_ok}/{n}")
    if valid < n:
        flags.append(f"schema_valid {valid}/{n}")
    return {
        "seed": seed_of(path, records), "n": n,
        "parse_ok": parse_ok, "schema_valid": valid, "call_errors": call_errors,
        "parse_rate": parse_ok / n if n else 0.0,
        "schema_rate": valid / n if n else 0.0,
        "model": meta0.get("model"), "arm": meta0.get("arm"),
        "temperature": meta0.get("temperature"), "think": meta0.get("think"),
        "prompt_sha256": meta0.get("prompt_sha256"),
        "flags": flags,
    }


def run_evaluator(triage_file: Path, eval_dir: Path, seed: int, args) -> dict:
    eval_dir.mkdir(parents=True, exist_ok=True)
    summ = eval_dir / f"seed{seed}_summary.json"
    if summ.exists() and args.skip_existing_eval:
        return json.load(summ.open())
    cmd = [
        sys.executable, str(Path(__file__).resolve().parent / "evaluate_triage_against_gt.py"),
        "--alerts-csv", args.alerts_csv,
        "--triage-json", str(triage_file),
        "--gt-csv", args.gt_csv,
        "--positive-mode", "action",
        "--details-csv", str(eval_dir / f"seed{seed}_details.csv"),
        "--missed-gt-csv", str(eval_dir / f"seed{seed}_missed.csv"),
        "--summary-json", str(summ),
    ]
    log = (eval_dir / f"seed{seed}_stdout.log").open("w")
    subprocess.run(cmd, check=True, stdout=log, stderr=subprocess.STDOUT)
    return json.load(summ.open())


def msd(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return (None, None)
    return (statistics.mean(vals),
            statistics.stdev(vals) if len(vals) > 1 else 0.0)


def fmt(mean, sd, pct=False, dp=3):
    if mean is None:
        return "n/a"
    if pct:
        return f"{mean*100:.1f} ± {sd*100:.1f}"
    return f"{mean:.{dp}f} ± {sd:.{dp}f}"


def run_alpha(root: Path, out_csv: Path) -> dict:
    cmd = [sys.executable, str(Path(__file__).resolve().parent / "alpha_analysis.py"),
           "--root", str(root), "--out", str(out_csv)]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    alpha = {}
    with out_csv.open() as f:
        for row in csv.DictReader(f):
            alpha.setdefault(row["cell"], {})[row["field"]] = row
    return alpha


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="Triaged/stage5",
                    help="dir with <arm>/triage_*seed*.json subdirs")
    ap.add_argument("--eval-root", default="results/eval/stage5")
    ap.add_argument("--alerts-csv", default="data/wazuh_alerts.csv")
    ap.add_argument("--gt-csv", default="data/NUSW-NB15_GT.csv")
    ap.add_argument("--skip-existing-eval", action="store_true",
                    help="reuse seedN_summary.json if already present")
    args = ap.parse_args()

    root = Path(args.root)
    eval_root = Path(args.eval_root)
    arms = sorted(d.name for d in root.iterdir()
                  if d.is_dir() and list(d.glob("triage_*.json")))
    if not arms:
        raise SystemExit(f"No arm subdirs with triage_*.json under {root}")

    print(f"Reliability (Krippendorff ordinal alpha) over {root} ...")
    alpha = run_alpha(root, eval_root / "ablation_5_5_alpha.csv")

    per_arm = {}
    all_flags = []
    for arm in arms:
        files = sorted(root.glob(f"{arm}/triage_*.json"))
        cells = []
        for f in files:
            raw = inspect_raw(f)
            seed = raw["seed"] if raw["seed"] is not None else len(cells) + 1
            summ = run_evaluator(f, eval_root / arm, seed, args)
            cm = summ["alert_level_confusion_matrix"]
            mx = summ["metrics"]
            joined = summ["counts"]["triage_records_joined_to_alerts"]
            loaded = summ["counts"]["triage_records_loaded"]
            if joined != loaded:
                raw["flags"].append(f"joined {joined}/{loaded} to alert rows")
            cell = {**raw, "seed": seed, **cm, **mx,
                    "match_mode": summ["inputs"]["match_mode"],
                    "tol": summ["inputs"]["tolerance_seconds"]}
            cells.append(cell)
            for fl in raw["flags"]:
                all_flags.append(f"arm {arm} seed {seed}: {fl}")
        per_arm[arm] = cells

    # ── report ──
    mm = per_arm[arms[0]][0]["match_mode"]; tol = per_arm[arms[0]][0]["tol"]
    print("\n" + "=" * 78)
    print(f"PROMPT-ABLATION RESULTS   (model gemma4:e4b, STANDARD, T=0.3, "
          f"seeds 1-3)")
    print(f"classification: positive-mode=action, match_mode={mm}, tol={tol}s "
          f"(same as the cross-model and view-mode experiments)")
    print("=" * 78)

    rows = []
    for arm in arms:
        c = per_arm[arm]
        agg = {k: msd([x[k] for x in c]) for k in
               ("TP", "FP", "FN", "TN", "precision", "recall", "f1", "accuracy",
                "parse_rate", "schema_rate")}
        sha = c[0]["prompt_sha256"]
        print(f"\n── Arm {arm}  (n_seeds={len(c)}, prompt_sha256={str(sha)[:16]}) ──")
        print(f"   TP {fmt(*agg['TP'],dp=1)}   FP {fmt(*agg['FP'],dp=1)}   "
              f"FN {fmt(*agg['FN'],dp=1)}   TN {fmt(*agg['TN'],dp=1)}")
        print(f"   Precision {fmt(*agg['precision'])}   Recall {fmt(*agg['recall'])}")
        print(f"   F1        {fmt(*agg['f1'])}   Accuracy {fmt(*agg['accuracy'])}")
        print(f"   Parse-rate   {fmt(*agg['parse_rate'],pct=True)} %   "
              f"Schema-valid {fmt(*agg['schema_rate'],pct=True)} %")
        a_sev = alpha.get(arm, {}).get("severity", {})
        a_act = alpha.get(arm, {}).get("recommended_action", {})

        def ashow(a):
            if not a or a.get("alpha") in (None, "", "None"):
                return f"N/A ({a.get('note','')})" if a else "N/A"
            lo, hi = a.get("ci_low"), a.get("ci_high")
            ci = f" [{lo}, {hi}]" if lo not in (None, "", "None") else ""
            return f"{a['alpha']}{ci}"
        print(f"   alpha(severity)  {ashow(a_sev)}")
        print(f"   alpha(action)    {ashow(a_act)}")
        rows.append({
            "arm": arm, "n_seeds": len(c), "prompt_sha256": sha,
            **{f"{k}_mean": agg[k][0] for k in agg},
            **{f"{k}_sd": agg[k][1] for k in agg},
            "alpha_severity": a_sev.get("alpha"), "alpha_severity_ci_low": a_sev.get("ci_low"),
            "alpha_severity_ci_high": a_sev.get("ci_high"),
            "alpha_action": a_act.get("alpha"), "alpha_action_ci_low": a_act.get("ci_low"),
            "alpha_action_ci_high": a_act.get("ci_high"),
        })

    print("\n" + "=" * 78)
    if all_flags:
        print("DEGRADED / INCOMPLETE CELLS  (flagged, not averaged over silently):")
        for fl in all_flags:
            print(f"  ⚠ {fl}")
    else:
        print("All cells completed cleanly: 77 records, 100% parse, fully joined.")
    print("=" * 78)

    out_csv = eval_root / "ablation_5_5_summary.csv"
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with out_csv.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print(f"\nWrote {out_csv}")
    print(f"Wrote {eval_root / 'ablation_5_5_alpha.csv'}")


if __name__ == "__main__":
    main()
