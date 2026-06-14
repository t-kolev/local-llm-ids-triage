"""
Stratified triage evaluation by Suricata signature specificity.

Reads pre-evaluated per-alert details CSVs from results/eval/ and computes
confusion matrix metrics separately for high-specificity and low-specificity
alert strata. The data sources mirror Table 5.3 (RQ3); all models read from the Stage 2
model-ablation matrix (STANDARD view, v2 prompt):
  - gemma4_e4b : results/eval/stage2/gemma4_e4b/
  - qwen3_14b  : results/eval/stage2/qwen3_14b/
  - qwen3_4b   : results/eval/stage2/qwen3_4b/

Each seed directory contains seedN_details.csv with one row per alert and
columns including: alert_id, confusion (TP/FP/FN/TN), signature.

Usage (run from the repository root; defaults already point at these paths):
  python src/evaluation/stratified_analysis.py \
    --eval-dir results/eval \
    --alerts-json data/alerts_curated_eval.json \
    --specificity-json data/signature_specificity.json \
    [--output-csv results/tables/stratified_results.csv]
"""

import argparse
import csv
import json
import os
import statistics
import sys


def load_sig_stratum(alerts_json_path, specificity_json_path):
    """Return dict mapping signature name -> 'high'|'low'."""
    with open(specificity_json_path) as f:
        sid_stratum = json.load(f)  # {"2230012": "high", ...}

    with open(alerts_json_path) as f:
        alerts = json.load(f)

    sig_stratum = {}
    for alert in alerts:
        sid = str(alert["ids_alert"]["signature_id"])
        name = alert["ids_alert"]["signature"]
        if sid in sid_stratum and name not in sig_stratum:
            sig_stratum[name] = sid_stratum[sid]

    return sig_stratum


def confusion_for_seed(csv_path, sig_stratum):
    """
    Read a seedN_details.csv and return per-stratum confusion counts.
    Returns: {"high": {"TP": n, "FP": n, "FN": n, "TN": n},
              "low":  {"TP": n, ...}}
    """
    counts = {s: {"TP": 0, "FP": 0, "FN": 0, "TN": 0} for s in ("high", "low")}
    skipped = 0
    with open(csv_path, newline="") as f:
        for row in csv.DictReader(f):
            sig = row.get("signature", "")
            stratum = sig_stratum.get(sig)
            if stratum is None:
                skipped += 1
                continue
            conf = row.get("confusion", "")
            if conf in counts[stratum]:
                counts[stratum][conf] += 1
    if skipped:
        print(f"  [warn] {csv_path}: {skipped} rows with unclassified signature", file=sys.stderr)
    return counts


def metrics(cm):
    """Compute precision, recall, F1, accuracy from a confusion dict."""
    tp, fp, fn, tn = cm["TP"], cm["FP"], cm["FN"], cm["TN"]
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec  = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1   = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0
    acc  = (tp + tn) / (tp + fp + fn + tn) if (tp + fp + fn + tn) > 0 else 0.0
    return prec, rec, f1, acc


def mean_std(values):
    if len(values) == 0:
        return 0.0, 0.0
    m = statistics.mean(values)
    s = statistics.pstdev(values) if len(values) > 1 else 0.0
    return m, s


def aggregate_seeds(seed_cms):
    """
    seed_cms: list of {"TP": n, ...} dicts, one per seed.
    Returns aggregated mean±std for all metrics.
    """
    keys = ["TP", "FP", "FN", "TN"]
    result = {}
    for k in keys:
        vals = [cm[k] for cm in seed_cms]
        result[f"{k}_mean"], result[f"{k}_std"] = mean_std(vals)

    precs, recs, f1s, accs = [], [], [], []
    for cm in seed_cms:
        p, r, f, a = metrics(cm)
        precs.append(p); recs.append(r); f1s.append(f); accs.append(a)

    result["precision_mean"], result["precision_std"] = mean_std(precs)
    result["recall_mean"],    result["recall_std"]    = mean_std(recs)
    result["F1_mean"],        result["F1_std"]        = mean_std(f1s)
    result["accuracy_mean"],  result["accuracy_std"]  = mean_std(accs)
    result["n_replicates"] = len(seed_cms)
    return result


def find_seed_csvs(directory):
    """Return sorted list of seedN_details.csv paths in a directory.

    Returns an empty list for a missing directory so callers can skip cells
    that were not evaluated (e.g. models added to the matrix but not yet run).
    """
    if not os.path.isdir(directory):
        return []
    paths = []
    for fname in sorted(os.listdir(directory)):
        if fname.startswith("seed") and fname.endswith("_details.csv"):
            paths.append(os.path.join(directory, fname))
    return paths


def print_table(rows):
    """rows: list of (model, stratum, agg_dict)"""
    header = (
        f"{'Model':<15} {'Stratum':<6} {'N':>2}  "
        f"{'TP':>6} {'FP':>6} {'FN':>6} {'TN':>6}  "
        f"{'Prec':>7} {'Rec':>7} {'F1':>7} {'Acc':>7}"
    )
    print(header)
    print("-" * len(header))
    for model, stratum, agg in rows:
        def v(k):
            m, s = agg[f"{k}_mean"], agg[f"{k}_std"]
            if k in ("TP", "FP", "FN", "TN"):
                return f"{m:.1f}±{s:.1f}"
            return f"{m:.3f}±{s:.3f}"
        print(
            f"{model:<15} {stratum:<6} {agg['n_replicates']:>2}  "
            f"{v('TP'):>6} {v('FP'):>6} {v('FN'):>6} {v('TN'):>6}  "
            f"{v('precision'):>7} {v('recall'):>7} {v('F1'):>7} {v('accuracy'):>7}"
        )


def write_csv(rows, output_path):
    fieldnames = [
        "model", "stratum", "n_replicates",
        "TP_mean", "TP_std", "FP_mean", "FP_std",
        "FN_mean", "FN_std", "TN_mean", "TN_std",
        "precision_mean", "precision_std",
        "recall_mean", "recall_std",
        "F1_mean", "F1_std",
        "accuracy_mean", "accuracy_std",
    ]
    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for model, stratum, agg in rows:
            row = {"model": model, "stratum": stratum}
            row.update(agg)
            # keep only fieldnames keys
            writer.writerow({k: row[k] for k in fieldnames})
    print(f"\nResults written to: {output_path}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--eval-dir",        default="results/eval",                     help="Root eval directory (default: results/eval)")
    parser.add_argument("--alerts-json",     default="data/alerts_curated_eval.json",    help="Path to alerts_curated_eval.json")
    parser.add_argument("--specificity-json",default="data/signature_specificity.json",  help="Path to signature_specificity.json")
    parser.add_argument("--output-csv",      default="results/tables/stratified_results.csv", help="Output CSV path")
    args = parser.parse_args()

    sig_stratum = load_sig_stratum(args.alerts_json, args.specificity_json)
    print(f"Loaded {len(sig_stratum)} signature → stratum mappings")

    # Model → seed CSV directory mapping that reproduces Table 5.3 (RQ3).
    # Every model lives under the Stage 2 model-ablation matrix
    # (stage2/<safe_model>), all evaluated under the fixed STANDARD/v2 config.
    model_dirs = {
        "gemma4_e4b": os.path.join(args.eval_dir, "stage2", "gemma4_e4b"),
        "qwen3_14b":  os.path.join(args.eval_dir, "stage2", "qwen3_14b"),
        "qwen3_4b":   os.path.join(args.eval_dir, "stage2", "qwen3_4b"),
        "qwen3_32b":  os.path.join(args.eval_dir, "stage2", "qwen3_32b"),
        "gpt-oss_20b": os.path.join(args.eval_dir, "stage2", "gpt-oss_20b"),
    }

    rows = []  # (model, stratum, agg_dict)

    for model, directory in model_dirs.items():
        seed_csvs = find_seed_csvs(directory)
        if not seed_csvs:
            print(f"[warn] No seed CSVs found in {directory}", file=sys.stderr)
            continue
        print(f"\n{model}: {len(seed_csvs)} seeds from {directory}")

        # Per-stratum list of per-seed confusion dicts
        seed_cms = {"high": [], "low": []}
        for csv_path in seed_csvs:
            cm_by_stratum = confusion_for_seed(csv_path, sig_stratum)
            for stratum in ("high", "low"):
                seed_cms[stratum].append(cm_by_stratum[stratum])

        for stratum in ("high", "low"):
            agg = aggregate_seeds(seed_cms[stratum])
            rows.append((model, stratum, agg))

    print("\n")
    print_table(rows)
    write_csv(rows, args.output_csv)


if __name__ == "__main__":
    main()
