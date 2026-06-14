#!/usr/bin/env python3
"""
Krippendorff's alpha for triage replicates.

Computes inter-replicate agreement (ordinal alpha) on `severity` and
`recommended_action` across the 3 replicate runs of each (model/view) cell.
Reports point estimates + bootstrap 95% CIs.

Two input sources are supported:
  --root          raw triage outputs (Triaged/<stage>/.../triage_*.json)
  --details-root  committed evaluator details (results/eval/<stage>/.../seed*_details.csv)

The details CSVs carry the same per-alert `severity` and `action` (=
recommended_action type), so the agreement scores are identical to the raw-JSON
path — use it to (re)generate an alpha table without the bulky raw outputs.

Usage (run from the repository root):
    python src/evaluation/alpha_analysis.py --root Triaged/stage2 --out results/tables/stage2_alpha.csv
    python src/evaluation/alpha_analysis.py --details-root results/eval/stage4 --out results/tables/stage4_alpha.csv

Install dependencies first:
    pip install krippendorff numpy pandas
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

try:
    import krippendorff
except ImportError as e:
    raise SystemExit("Missing dependency: pip install krippendorff") from e


# Ordinal scales — order matters; lower index = lower rank.
SEVERITY_SCALE = ["Informational", "Low", "Medium", "High", "Critical"]
ACTION_SCALE   = ["Close", "Monitor", "Investigate", "Immediate"]

SEVERITY_INDEX = {label.lower(): i for i, label in enumerate(SEVERITY_SCALE)}
ACTION_INDEX   = {label.lower(): i for i, label in enumerate(ACTION_SCALE)}


def to_ordinal(value, mapping):
    if value is None:
        return np.nan
    return mapping.get(str(value).strip().lower(), np.nan)


def load_replicate(path: Path) -> dict[str, dict]:
    """Load one triage_results JSON file → {alert_id: triage_dict}."""
    with path.open() as f:
        data = json.load(f)
    if isinstance(data, list):
        return {rec["meta"]["alert_id"]: rec.get("triage", {}) for rec in data}
    return {k: v.get("triage", {}) for k, v in data.items()}


def load_replicate_from_details(path: Path) -> dict[str, dict]:
    """Load one evaluator seed*_details.csv → {alert_id: triage-like dict}.

    Mirrors the shape produced by load_replicate so build_reliability_matrix
    works unchanged: `severity` is a string, `recommended_action` is a
    {type: ...} dict.
    """
    out: dict[str, dict] = {}
    with path.open(newline="") as f:
        for row in csv.DictReader(f):
            out[row["alert_id"]] = {
                "severity": row.get("severity"),
                "recommended_action": {"type": row.get("action")},
            }
    return out


def build_reliability_matrix(replicates, field, mapping):
    """(n_raters, n_alerts) matrix of ordinal codes; missing = NaN.

    For `recommended_action` the value is a dict {type, detail}; we read the
    `.type` subfield. For other fields (e.g. `severity`) we read the value
    directly.
    """
    all_alerts = sorted(set().union(*(set(r.keys()) for r in replicates)))
    M = np.full((len(replicates), len(all_alerts)), np.nan)
    for i, rep in enumerate(replicates):
        for j, aid in enumerate(all_alerts):
            triage = rep.get(aid) or {}
            raw = triage.get(field)
            # recommended_action is a nested dict; extract .type
            if field == "recommended_action" and isinstance(raw, dict):
                raw = raw.get("type")
            M[i, j] = to_ordinal(raw, mapping)
    return M


def alpha_with_bootstrap(matrix, n_bootstrap=1000, seed=42):
    """
    Returns (alpha, ci_low, ci_high, note).
    `note` is "" on success, or a diagnostic if alpha can't be computed.
    """
    rng = np.random.default_rng(seed)
    n_items = matrix.shape[1]

    # Detect the zero-variance case before krippendorff does:
    # if every non-NaN value in the matrix is identical, alpha is undefined
    # but we want to report it as "perfect agreement / no variance" rather
    # than crash.
    valid = matrix[~np.isnan(matrix)]
    if valid.size == 0:
        return np.nan, np.nan, np.nan, "no valid values"
    if np.unique(valid).size == 1:
        const_val = int(valid[0])
        return (
            np.nan, np.nan, np.nan,
            f"degenerate: all replicates returned the same value ({const_val})",
        )

    try:
        point = krippendorff.alpha(
            reliability_data=matrix,
            level_of_measurement="ordinal",
        )
    except ValueError as e:
        return np.nan, np.nan, np.nan, f"krippendorff error: {e}"

    boots = []
    for _ in range(n_bootstrap):
        idx = rng.integers(0, n_items, size=n_items)
        sample = matrix[:, idx]
        sample_valid = sample[~np.isnan(sample)]
        if sample_valid.size == 0 or np.unique(sample_valid).size == 1:
            continue
        try:
            a = krippendorff.alpha(reliability_data=sample,
                                   level_of_measurement="ordinal")
            if np.isfinite(a):
                boots.append(a)
        except Exception:
            continue
    if not boots:
        return point, np.nan, np.nan, ""
    lo, hi = np.percentile(boots, [2.5, 97.5])
    return point, lo, hi, ""


def discover_cells(root: Path):
    """
    Discover replicate cells under `root`. Supports two layouts:

      Stage 2 (flat):   root/<model>/triage_*.json
      Stage 4 (nested): root/<view>/<model>/triage_*.json

    Cell name is the deepest directory containing replicates. For Stage 4
    cells, the cell label becomes "<view>/<model>" so different models under
    the same view stay separate.
    """
    cells = defaultdict(list)
    # depth-1: root/<X>/triage_*.json  (Stage 2)
    for path in sorted(root.glob("*/triage_*.json")):
        cells[path.parent.name].append(path)
    # depth-2: root/<X>/<Y>/triage_*.json  (Stage 4)
    for path in sorted(root.glob("*/*/triage_*.json")):
        label = f"{path.parent.parent.name}/{path.parent.name}"
        cells[label].append(path)
    return {k: sorted(v) for k, v in cells.items() if len(v) >= 2}


def discover_cells_details(root: Path):
    """Discover replicate cells from evaluator seed*_details.csv files.

    Same two layouts as discover_cells:
      Stage 2 (flat):   root/<model>/seed*_details.csv
      Stage 4 (nested): root/<view>/<model>/seed*_details.csv
    """
    cells = defaultdict(list)
    for path in sorted(root.glob("*/seed*_details.csv")):
        cells[path.parent.name].append(path)
    for path in sorted(root.glob("*/*/seed*_details.csv")):
        label = f"{path.parent.parent.name}/{path.parent.name}"
        cells[label].append(path)
    return {k: sorted(v) for k, v in cells.items() if len(v) >= 2}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=None,
                    help="raw triage outputs, e.g. Triaged/stage2 or Triaged/stage4")
    ap.add_argument("--details-root", type=Path, default=None,
                    help="committed evaluator details, e.g. results/eval/stage4")
    ap.add_argument("--out", type=Path, required=True,
                    help="output CSV path")
    ap.add_argument("--bootstrap", type=int, default=1000)
    args = ap.parse_args()

    if (args.root is None) == (args.details_root is None):
        raise SystemExit("Provide exactly one of --root or --details-root")

    if args.details_root is not None:
        cells = discover_cells_details(args.details_root)
        load = load_replicate_from_details
        source = args.details_root
    else:
        cells = discover_cells(args.root)
        load = load_replicate
        source = args.root
    if not cells:
        raise SystemExit(f"No replicate cells found under {source}")

    rows = []
    for cell, paths in cells.items():
        print(f"\n[{cell}]  {len(paths)} replicates")
        replicates = [load(p) for p in paths]
        for field, mapping in [
            ("severity", SEVERITY_INDEX),
            ("recommended_action", ACTION_INDEX),
        ]:
            M = build_reliability_matrix(replicates, field, mapping)
            n_valid = (~np.isnan(M)).all(axis=0).sum()
            a, lo, hi, note = alpha_with_bootstrap(M, n_bootstrap=args.bootstrap)
            if np.isnan(a):
                print(f"  {field:22s}  α = N/A  ({note})  "
                      f"(n_alerts = {n_valid})")
            elif np.isnan(lo):
                print(f"  {field:22s}  α = {a:.3f}  [CI unavailable: {note}]  "
                      f"(n_alerts = {n_valid})")
            else:
                print(f"  {field:22s}  α = {a:.3f}  [{lo:.3f}, {hi:.3f}]  "
                      f"(n_alerts = {n_valid})")
            rows.append({
                "cell": cell,
                "field": field,
                "alpha": None if np.isnan(a) else round(a, 4),
                "ci_low": None if np.isnan(lo) else round(lo, 4),
                "ci_high": None if np.isnan(hi) else round(hi, 4),
                "n_replicates": len(paths),
                "n_alerts_valid": int(n_valid),
                "note": note,
            })

    df = pd.DataFrame(rows)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(args.out, index=False)
    print(f"\nWrote {args.out}")
    print("\n" + df.to_string(index=False))


if __name__ == "__main__":
    main()