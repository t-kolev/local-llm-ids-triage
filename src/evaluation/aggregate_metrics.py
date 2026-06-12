#!/usr/bin/env python3
"""
Aggregate per-replicate evaluator summaries + alpha CSVs into thesis tables.

Reads:
    results/eval/stage2/<model>/seed{N}_summary.json
    results/eval/stage3/<view>/<model>/seed{N}_summary.json
    results/tables/stage2_alpha.csv
    results/tables/stage3_alpha.csv

Writes:
    results/tables/thesis_table_rq3.csv   # Stage 2: model comparison under fixed config
    results/tables/thesis_table_rq2.csv   # Stage 3: view-mode comparison on each model
    results/tables/thesis_table_rq3.tex   # LaTeX booktabs version of RQ3 table
    results/tables/thesis_table_rq2.tex   # LaTeX booktabs version of RQ2 table

Usage (run from the repository root):
    python3 src/aggregate_metrics.py
"""
from __future__ import annotations

import csv
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any


EVAL_ROOT     = Path("results/eval")
STAGE2_ALPHA  = Path("results/tables/stage2_alpha.csv")
STAGE3_ALPHA  = Path("results/tables/stage3_alpha.csv")
STAGE4_ALPHA  = Path("results/tables/stage4_alpha.csv")

OUT_RQ3_CSV   = Path("results/tables/thesis_table_rq3.csv")
OUT_RQ2_CSV   = Path("results/tables/thesis_table_rq2.csv")
OUT_RQ2E_CSV  = Path("results/tables/thesis_table_rq2_enriched.csv")   # Stage 4: all 5 models x views
OUT_RQ3_TEX   = Path("results/tables/thesis_table_rq3.tex")
OUT_RQ2_TEX   = Path("results/tables/thesis_table_rq2.tex")
OUT_RQ2E_TEX  = Path("results/tables/thesis_table_rq2_enriched.tex")

# Models present in the ORIGINAL thesis run; anything else is a later addition.
# Used to tag each row's cohort so new results are distinguishable from old.
ORIGINAL_MODELS = {"gemma4_e4b", "qwen3_14b", "qwen3_4b"}


def cohort(model: str) -> str:
    return "original" if model in ORIGINAL_MODELS else "new"


def load_summary(path: Path) -> dict[str, Any]:
    with path.open() as f:
        return json.load(f)


def collect_stage2() -> dict[str, list[dict]]:
    """Returns {model: [summary_per_seed, ...]}."""
    cells: dict[str, list[dict]] = defaultdict(list)
    root = EVAL_ROOT / "stage2"
    for path in sorted(root.glob("*/seed*_summary.json")):
        model = path.parent.name
        cells[model].append(load_summary(path))
    return cells


def collect_stage3() -> dict[tuple[str, str], list[dict]]:
    """Returns {(view, model): [summary_per_seed, ...]}."""
    cells: dict[tuple[str, str], list[dict]] = defaultdict(list)
    root = EVAL_ROOT / "stage3"
    for path in sorted(root.glob("*/*/seed*_summary.json")):
        model = path.parent.name
        view  = path.parent.parent.name
        cells[(view, model)].append(load_summary(path))
    return cells


def collect_stage4() -> dict[tuple[str, str], list[dict]]:
    """Enriched view ablation (all 5 models). Returns {(view, model): [summary,...]}."""
    cells: dict[tuple[str, str], list[dict]] = defaultdict(list)
    root = EVAL_ROOT / "stage4"
    for path in sorted(root.glob("*/*/seed*_summary.json")):
        model = path.parent.name
        view  = path.parent.parent.name
        cells[(view, model)].append(load_summary(path))
    return cells


def load_alpha(path: Path) -> dict[str, dict[str, dict]]:
    """
    Returns {cell_label: {field: {'alpha':..., 'ci_low':..., 'ci_high':..., 'note':...}}}
    cell_label is the literal value in the CSV's `cell` column.
    """
    out: dict[str, dict[str, dict]] = defaultdict(dict)
    if not path.exists():
        return out
    with path.open() as f:
        for row in csv.DictReader(f):
            cell = row["cell"]
            field = row["field"]
            def num(x: str) -> float | None:
                if x in ("", None, "None"):
                    return None
                try:
                    return float(x)
                except ValueError:
                    return None
            out[cell][field] = {
                "alpha":   num(row.get("alpha", "")),
                "ci_low":  num(row.get("ci_low", "")),
                "ci_high": num(row.get("ci_high", "")),
                "note":    row.get("note", ""),
            }
    return out


def mean_std(values: list[float]) -> tuple[float, float]:
    if not values:
        return float("nan"), float("nan")
    if len(values) == 1:
        return values[0], 0.0
    return statistics.mean(values), statistics.stdev(values)


def fmt_mean_std(values: list[float], digits: int = 3) -> str:
    m, s = mean_std(values)
    if math.isnan(m):
        return "—"
    if len(values) == 1:
        return f"{m:.{digits}f}"
    return f"{m:.{digits}f} ± {s:.{digits}f}"


def fmt_alpha(alpha_row: dict | None) -> str:
    if not alpha_row or alpha_row.get("alpha") is None:
        note = (alpha_row or {}).get("note", "")
        return "N/A" + (f" ({note[:30]})" if note else "")
    a = alpha_row["alpha"]
    lo = alpha_row.get("ci_low")
    hi = alpha_row.get("ci_high")
    if lo is None or hi is None:
        return f"{a:.3f}"
    return f"{a:.3f} [{lo:.2f}, {hi:.2f}]"


def metrics_from_summaries(summaries: list[dict]) -> dict[str, list[float]]:
    out = {
        "precision": [],
        "recall": [],
        "f1": [],
        "accuracy": [],
        "tp": [],
        "fp": [],
        "fn": [],
        "tn": [],
    }
    for s in summaries:
        m = s.get("metrics", {})
        cm = s.get("alert_level_confusion_matrix", {})
        out["precision"].append(m.get("precision", float("nan")))
        out["recall"].append(m.get("recall",    float("nan")))
        out["f1"].append(m.get("f1",            float("nan")))
        out["accuracy"].append(m.get("accuracy", float("nan")))
        out["tp"].append(cm.get("TP", float("nan")))
        out["fp"].append(cm.get("FP", float("nan")))
        out["fn"].append(cm.get("FN", float("nan")))
        out["tn"].append(cm.get("TN", float("nan")))
    return out


def write_rq3_table(stage2: dict, alpha: dict) -> None:
    """Stage 2 / RQ3: one row per model."""
    rows = []
    # original models first, then new ones; alphabetical within each cohort
    for model in sorted(stage2.keys(), key=lambda mdl: (cohort(mdl) == "new", mdl)):
        summaries = stage2[model]
        m = metrics_from_summaries(summaries)
        alpha_cell = alpha.get(model, {})
        rows.append({
            "model": model,
            "cohort": cohort(model),
            "n_seeds": len(summaries),
            "tp":         fmt_mean_std(m["tp"], digits=1),
            "fp":         fmt_mean_std(m["fp"], digits=1),
            "fn":         fmt_mean_std(m["fn"], digits=1),
            "tn":         fmt_mean_std(m["tn"], digits=1),
            "precision":  fmt_mean_std(m["precision"]),
            "recall":     fmt_mean_std(m["recall"]),
            "f1":         fmt_mean_std(m["f1"]),
            "accuracy":   fmt_mean_std(m["accuracy"]),
            "alpha_severity": fmt_alpha(alpha_cell.get("severity")),
            "alpha_action":   fmt_alpha(alpha_cell.get("recommended_action")),
        })

    with OUT_RQ3_CSV.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"Wrote {OUT_RQ3_CSV}")

    # LaTeX booktabs version
    with OUT_RQ3_TEX.open("w") as f:
        f.write(r"""\begin{table}[ht]
\centering
\caption{Stage 2 — RQ3 cross-model comparison under fixed configuration
(v2 prompt, AUTO view, $T=0.3$, $n=3$ replicates per cell).
Quality metrics are mean $\pm$ std across seeds; $\alpha$ values are point
estimates with bootstrap 95\% CIs.}
\label{tab:rq3}
\begin{tabular}{lrrrrrrrr}
\toprule
Model & TP & FP & FN & TN & Precision & Recall & F1 & $\alpha_{sev}$ \\
\midrule
""")
        for r in rows:
            mark = r"$^{\dagger}$" if r["cohort"] == "new" else ""
            f.write(f"{r['model'].replace('_', r'\\_')}{mark} & "
                    f"{r['tp']} & {r['fp']} & {r['fn']} & {r['tn']} & "
                    f"{r['precision']} & {r['recall']} & {r['f1']} & "
                    f"{r['alpha_severity']} \\\\\n")
        f.write(r"""\bottomrule
\end{tabular}

\smallskip
{\footnotesize $^{\dagger}$ model added after the original evaluation.}
\end{table}
""")
    print(f"Wrote {OUT_RQ3_TEX}")


def write_rq2_table(stage3: dict, alpha: dict) -> None:
    """Stage 3 / RQ2: one row per (view, model)."""
    rows = []
    for (view, model) in sorted(stage3.keys()):
        summaries = stage3[(view, model)]
        m = metrics_from_summaries(summaries)
        alpha_label = f"{view}/{model}"
        alpha_cell = alpha.get(alpha_label, {})
        rows.append({
            "view": view,
            "model": model,
            "n_seeds": len(summaries),
            "tp":         fmt_mean_std(m["tp"], digits=1),
            "fp":         fmt_mean_std(m["fp"], digits=1),
            "fn":         fmt_mean_std(m["fn"], digits=1),
            "tn":         fmt_mean_std(m["tn"], digits=1),
            "precision":  fmt_mean_std(m["precision"]),
            "recall":     fmt_mean_std(m["recall"]),
            "f1":         fmt_mean_std(m["f1"]),
            "accuracy":   fmt_mean_std(m["accuracy"]),
            "alpha_severity": fmt_alpha(alpha_cell.get("severity")),
            "alpha_action":   fmt_alpha(alpha_cell.get("recommended_action")),
        })

    with OUT_RQ2_CSV.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"Wrote {OUT_RQ2_CSV}")

    with OUT_RQ2_TEX.open("w") as f:
        f.write(r"""\begin{table}[ht]
\centering
\caption{Stage 3 — RQ2 view-mode ablation (v2 prompt, $T=0.3$,
$n=3$ replicates per cell except where noted). The MINIMAL/qwen3:4b cell
was excluded due to a serving-layer failure unrelated to model behaviour.
AUTO is omitted because it coincided with STANDARD on the eval set.}
\label{tab:rq2}
\begin{tabular}{llrrrrrrrr}
\toprule
View & Model & TP & FP & FN & TN & Precision & Recall & F1 & $\alpha_{sev}$ \\
\midrule
""")
        prev_view = None
        for r in rows:
            view_cell = r["view"] if r["view"] != prev_view else ""
            prev_view = r["view"]
            note = "" if r["n_seeds"] == 3 else f" ($n={r['n_seeds']}$)"
            f.write(f"{view_cell} & "
                    f"{r['model'].replace('_', r'\\_')}{note} & "
                    f"{r['tp']} & {r['fp']} & {r['fn']} & {r['tn']} & "
                    f"{r['precision']} & {r['recall']} & {r['f1']} & "
                    f"{r['alpha_severity']} \\\\\n")
        f.write(r"""\bottomrule
\end{tabular}
\end{table}
""")
    print(f"Wrote {OUT_RQ2_TEX}")


def write_rq2_enriched_table(stage4: dict, alpha: dict) -> None:
    """Stage 4 / RQ2 (enriched, all 5 models): one row per (view, model), with cohort."""
    rows = []
    for (view, model) in sorted(stage4.keys(),
                                key=lambda vm: (vm[0], cohort(vm[1]) == "new", vm[1])):
        summaries = stage4[(view, model)]
        m = metrics_from_summaries(summaries)
        alpha_cell = alpha.get(f"{view}/{model}", {})
        rows.append({
            "view": view,
            "model": model,
            "cohort": cohort(model),
            "n_seeds": len(summaries),
            "tp": fmt_mean_std(m["tp"], digits=1),
            "fp": fmt_mean_std(m["fp"], digits=1),
            "fn": fmt_mean_std(m["fn"], digits=1),
            "tn": fmt_mean_std(m["tn"], digits=1),
            "precision": fmt_mean_std(m["precision"]),
            "recall":    fmt_mean_std(m["recall"]),
            "f1":        fmt_mean_std(m["f1"]),
            "accuracy":  fmt_mean_std(m["accuracy"]),
            "alpha_severity": fmt_alpha(alpha_cell.get("severity")),
            "alpha_action":   fmt_alpha(alpha_cell.get("recommended_action")),
        })

    with OUT_RQ2E_CSV.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"Wrote {OUT_RQ2E_CSV}")

    with OUT_RQ2E_TEX.open("w") as f:
        f.write(r"""\begin{table}[ht]
\centering
\caption{Stage 4 — RQ2 enriched view-mode ablation across all five models
(v2 prompt, $T=0.3$, $n=3$ replicates per cell; FULL = topology + port-hints
+ batch-frequency enrichment). $^{\dagger}$ marks models added after the
original evaluation.}
\label{tab:rq2-enriched}
\begin{tabular}{llrrrrrrrr}
\toprule
View & Model & TP & FP & FN & TN & Precision & Recall & F1 & $\alpha_{sev}$ \\
\midrule
""")
        prev_view = None
        for r in rows:
            view_cell = r["view"] if r["view"] != prev_view else ""
            prev_view = r["view"]
            mark = r"$^{\dagger}$" if r["cohort"] == "new" else ""
            note = "" if r["n_seeds"] == 3 else f" ($n={r['n_seeds']}$)"
            f.write(f"{view_cell} & "
                    f"{r['model'].replace('_', r'\\_')}{mark}{note} & "
                    f"{r['tp']} & {r['fp']} & {r['fn']} & {r['tn']} & "
                    f"{r['precision']} & {r['recall']} & {r['f1']} & "
                    f"{r['alpha_severity']} \\\\\n")
        f.write(r"""\bottomrule
\end{tabular}
\end{table}
""")
    print(f"Wrote {OUT_RQ2E_TEX}")


def main() -> None:
    stage2 = collect_stage2()
    stage3 = collect_stage3()
    stage4 = collect_stage4()
    alpha2 = load_alpha(STAGE2_ALPHA)
    alpha3 = load_alpha(STAGE3_ALPHA)
    alpha4 = load_alpha(STAGE4_ALPHA)

    if not stage2:
        raise SystemExit(f"No Stage 2 summaries found under {EVAL_ROOT}/stage2 — "
                         "did you run run_evaluator_batch.sh first?")

    print(f"Found Stage 2 cells: {sorted(stage2.keys())}")
    print(f"Found Stage 3 cells: {sorted(stage3.keys())}")
    print(f"Found Stage 4 cells: {sorted(stage4.keys())}\n")

    write_rq3_table(stage2, alpha2)
    print()
    write_rq2_table(stage3, alpha3)
    if stage4:
        print()
        write_rq2_enriched_table(stage4, alpha4)


if __name__ == "__main__":
    main()