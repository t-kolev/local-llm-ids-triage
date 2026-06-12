#!/usr/bin/env python3
"""
Evaluate triage decisions against NUSW-NB15 ground truth.

This script separates three different questions:
1. Did a raw alert match a GT attack row at all?
2. Of the alerts the triage agent actually processed, which matched GT?
3. Of the GT-matching triaged alerts, which did the agent treat as suspicious?

It supports either:
- full triage result files (with `meta` / `triage` objects), or
- condensed IRIS import result files (with `alert_id`, `severity`, `action`, `status`).

Three GT-matching procedures are available via --match-mode:
  strict_alert      : per-alert 5-tuple match, alert timestamp within GT interval ± 2 s
  flow_primary      : per-flow 5-tuple match, flow.start within GT interval ± 10 s (DEFAULT)
  host_pair_episode : per-flow (proto + src/dst host only), flow.start within GT interval ± 60 s

NOTE: On the UNSW-NB15 curated evaluation set (77 alerts, 62 distinct flows),
strict_alert and flow_primary produce identical confusion-matrix counts — this
is expected structural behaviour, not a bug.
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import pandas as pd


ALERT_TS_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
)

# Recommended-action types counted as an "attack" prediction under the
# action positive mode used for all thesis metrics; Monitor and Close are
# deliberately mapped to model-negative.
DEFAULT_POSITIVE_ACTIONS = ("Investigate", "Immediate", "Contain", "Escalate")

_DEFAULT_TOL: Dict[str, int] = {
    "strict_alert": 2,
    "flow_primary": 10,
    "host_pair_episode": 60,
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Evaluate triage results against NUSW-NB15 ground truth.",
    )
    parser.add_argument("--alerts-csv", default="data/wazuh_alerts.csv", help="Path to the raw Wazuh alerts CSV.")
    parser.add_argument(
        "--triage-json",
        default="Triaged/early_runs/cloud/triage_results_cloud_gpt_120b_iris_import_results.json",
        help="Path to either full triage results JSON or condensed import-results JSON.",
    )
    parser.add_argument("--gt-csv", default="data/NUSW-NB15_GT.csv", help="Path to the GT CSV.")
    parser.add_argument(
        "--import-results-json",
        default="",
        help="Optional condensed import-results JSON used to enrich full triage results with final status.",
    )
    parser.add_argument(
        "--positive-mode",
        choices=("action", "import", "fp_score", "hybrid"),
        default="action",
        help="How to convert the triage output into positive/negative labels.",
    )
    parser.add_argument(
        "--positive-actions",
        default=",".join(DEFAULT_POSITIVE_ACTIONS),
        help="Comma-separated recommended actions counted as positive in action/hybrid mode.",
    )
    parser.add_argument(
        "--fp-threshold",
        type=float,
        default=50.0,
        help="false_positive_score <= threshold counts as positive in fp_score/hybrid mode.",
    )
    parser.add_argument(
        "--match-mode",
        choices=("strict_alert", "flow_primary", "host_pair_episode"),
        default="flow_primary",
        help=(
            "GT matching procedure. "
            "strict_alert: per-alert 5-tuple match (original behaviour). "
            "flow_primary: per-flow 5-tuple match, flow.start ± 10 s (new default — "
            "empirically equivalent to strict_alert on this evaluation set). "
            "host_pair_episode: per-flow host-pair only, ports ignored, ± 60 s."
        ),
    )
    parser.add_argument(
        "--tolerance-seconds",
        type=int,
        default=None,
        help=(
            "Time tolerance override in seconds. "
            "Defaults: strict_alert=2, flow_primary=10, host_pair_episode=60."
        ),
    )
    parser.add_argument(
        "--details-csv",
        default="triage_vs_gt_details.csv",
        help="Output CSV with one row per triaged alert.",
    )
    parser.add_argument(
        "--missed-gt-csv",
        default="triage_vs_gt_missed_gt.csv",
        help="Output CSV with GT rows that were not matched by a positive triaged alert.",
    )
    parser.add_argument(
        "--summary-json",
        default="triage_vs_gt_summary.json",
        help="Output JSON summary path.",
    )
    return parser.parse_args()


def safe_int(value: Any) -> Optional[int]:
    try:
        if value is None:
            return None
        if isinstance(value, bool):
            return int(value)
        text = str(value).strip()
        if not text or text.lower() in {"nan", "none", "null"}:
            return None
        return int(float(text))
    except Exception:
        return None


def safe_float(value: Any) -> Optional[float]:
    try:
        if value is None:
            return None
        text = str(value).strip()
        if not text or text.lower() in {"nan", "none", "null"}:
            return None
        return float(text)
    except Exception:
        return None


def safe_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"nan", "none", "null"}:
        return None
    return text


def parse_alert_ts(value: str) -> float:
    text = value.strip()
    for fmt in ALERT_TS_FORMATS:
        try:
            return datetime.strptime(text, fmt).astimezone(timezone.utc).timestamp()
        except ValueError:
            continue
    raise ValueError(f"Unsupported alert timestamp: {value!r}")


def normalize_proto(value: Any) -> Optional[str]:
    text = safe_str(value)
    return text.lower() if text else None


def load_alerts(path: Path) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []
    # _source.id must be read as str to preserve float-formatted IDs like '1768134862.5192107'
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            event_ts = safe_str(row.get("_source.data.timestamp"))
            alert_id = safe_str(row.get("_source.id"))
            if not alert_id or not event_ts:
                continue
            alerts.append(
                {
                    "alert_id": alert_id,
                    "event_ts": parse_alert_ts(event_ts),
                    "event_ts_raw": event_ts,
                    "proto": normalize_proto(row.get("_source.data.proto")),
                    "src_ip": safe_str(row.get("_source.data.src_ip")),
                    "src_port": safe_int(row.get("_source.data.src_port")),
                    "dst_ip": safe_str(row.get("_source.data.dest_ip")),
                    "dst_port": safe_int(row.get("_source.data.dest_port")),
                    "flow_id": safe_str(row.get("_source.data.flow_id")),
                    "flow_start_raw": safe_str(row.get("_source.data.flow.start")),
                    "signature": safe_str(row.get("_source.data.alert.signature")),
                    "category": safe_str(row.get("_source.data.alert.category")),
                }
            )
    return alerts


def load_gt(path: Path) -> Tuple[List[Dict[str, Any]], Dict[Tuple[Any, ...], List[int]]]:
    rows: List[Dict[str, Any]] = []
    by_tuple: Dict[Tuple[Any, ...], List[int]] = defaultdict(list)

    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for idx, row in enumerate(reader):
            gt_row = {
                "gt_row_id": idx,
                "start": safe_int(row.get("Start time")),
                "end": safe_int(row.get("Last time")),
                "proto": normalize_proto(row.get("Protocol")),
                "src_ip": safe_str(row.get("Source IP")),
                "src_port": safe_int(row.get("Source Port")),
                "dst_ip": safe_str(row.get("Destination IP")),
                "dst_port": safe_int(row.get("Destination Port")),
                "attack_category": safe_str(row.get("Attack category")),
                "attack_subcategory": safe_str(row.get("Attack subcategory")),
                "attack_name": safe_str(row.get("Attack Name")),
                "attack_reference": safe_str(row.get("Attack Reference")),
            }
            if gt_row["start"] is None or gt_row["end"] is None:
                continue
            rows.append(gt_row)
            key = (
                gt_row["proto"],
                gt_row["src_ip"],
                gt_row["src_port"],
                gt_row["dst_ip"],
                gt_row["dst_port"],
            )
            by_tuple[key].append(gt_row["gt_row_id"])

    gt_lookup = {row["gt_row_id"]: row for row in rows}
    return list(gt_lookup.values()), by_tuple


def extract_decision(entry: Dict[str, Any]) -> Dict[str, Any]:
    if "triage" in entry or "meta" in entry:
        meta = entry.get("meta", {}) if isinstance(entry.get("meta"), dict) else {}
        triage = entry.get("triage", {}) if isinstance(entry.get("triage"), dict) else {}
        action_block = triage.get("recommended_action")
        action = None
        if isinstance(action_block, dict):
            action = safe_str(action_block.get("type"))
        elif action_block is not None:
            action = safe_str(action_block)
        return {
            "alert_id": safe_str(meta.get("alert_id")),
            "severity": safe_str(triage.get("severity")),
            "action": action,
            "false_positive_score": safe_float(triage.get("false_positive_score")),
            "case_should_be_created": triage.get("case_should_be_created"),
            "status": None,
            "source_format": "full",
        }

    return {
        "alert_id": safe_str(entry.get("alert_id")),
        "severity": safe_str(entry.get("severity")),
        "action": safe_str(entry.get("action")),
        "false_positive_score": safe_float(entry.get("false_positive_score")),
        "case_should_be_created": entry.get("case_should_be_created"),
        "status": safe_str(entry.get("status")),
        "source_format": "condensed",
    }


def load_decisions(path: Path) -> Dict[str, Dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, list):
        raise ValueError(f"{path} must contain a JSON array")

    decisions: Dict[str, Dict[str, Any]] = {}
    for entry in data:
        if not isinstance(entry, dict):
            continue
        decision = extract_decision(entry)
        alert_id = decision.get("alert_id")
        if not alert_id:
            continue
        decisions[alert_id] = decision
    return decisions


def merge_import_status(
    decisions: Dict[str, Dict[str, Any]],
    import_decisions: Dict[str, Dict[str, Any]],
) -> None:
    for alert_id, import_decision in import_decisions.items():
        existing = decisions.get(alert_id)
        if existing is None:
            decisions[alert_id] = import_decision
            continue
        if not existing.get("status") and import_decision.get("status"):
            existing["status"] = import_decision["status"]


def is_positive(
    decision: Dict[str, Any],
    positive_mode: str,
    positive_actions: Set[str],
    fp_threshold: float,
) -> bool:
    action = decision.get("action")
    fps = decision.get("false_positive_score")
    case_should = decision.get("case_should_be_created")
    status = decision.get("status")

    if positive_mode == "action":
        return action in positive_actions
    if positive_mode == "import":
        if case_should is True:
            return True
        return status == "success"
    if positive_mode == "fp_score":
        return fps is not None and fps <= fp_threshold

    if case_should is True or status == "success":
        return True
    if action in positive_actions:
        return True
    return fps is not None and fps <= fp_threshold


def candidate_gt_ids(
    alert: Dict[str, Any],
    by_tuple: Dict[Tuple[Any, ...], List[int]],
) -> List[int]:
    key = (
        alert.get("proto"),
        alert.get("src_ip"),
        alert.get("src_port"),
        alert.get("dst_ip"),
        alert.get("dst_port"),
    )
    ids = list(by_tuple.get(key, []))
    reverse_key = (
        alert.get("proto"),
        alert.get("dst_ip"),
        alert.get("dst_port"),
        alert.get("src_ip"),
        alert.get("src_port"),
    )
    for row_id in by_tuple.get(reverse_key, []):
        if row_id not in ids:
            ids.append(row_id)
    return ids


def match_alert_to_gt(
    alert: Dict[str, Any],
    gt_lookup: Dict[int, Dict[str, Any]],
    by_tuple: Dict[Tuple[Any, ...], List[int]],
    time_tolerance_seconds: float,
) -> List[Dict[str, Any]]:
    matches: List[Dict[str, Any]] = []
    for row_id in candidate_gt_ids(alert, by_tuple):
        gt_row = gt_lookup[row_id]
        if gt_row["start"] - time_tolerance_seconds <= alert["event_ts"] <= gt_row["end"] + time_tolerance_seconds:
            matches.append(gt_row)
    return matches


# ── flow-level GT matchers (used by flow_primary and host_pair_episode) ──────

def _build_flow_table(alerts: List[Dict[str, Any]]) -> pd.DataFrame:
    """One representative row per flow_id (earliest flow_start)."""
    rows = [{
        "flow_id":       a.get("flow_id"),
        "proto_l":       a.get("proto"),   # already lowercased by normalize_proto
        "src_ip":        a.get("src_ip"),
        "src_port":      a.get("src_port"),
        "dst_ip":        a.get("dst_ip"),
        "dst_port":      a.get("dst_port"),
        "flow_start_raw": a.get("flow_start_raw"),
    } for a in alerts]
    df = pd.DataFrame(rows)
    df["flow_start"] = pd.to_datetime(df["flow_start_raw"], utc=True, errors="coerce")
    df["src_port"] = pd.to_numeric(df["src_port"], errors="coerce").astype("Int64")
    df["dst_port"] = pd.to_numeric(df["dst_port"], errors="coerce").astype("Int64")
    df = (df.sort_values("flow_start")
            .groupby("flow_id", as_index=False)
            .first())
    return df


def _build_gt_df(gt_rows: List[Dict[str, Any]]) -> pd.DataFrame:
    """Convert already-loaded GT row dicts to a pandas DataFrame."""
    gt = pd.DataFrame(gt_rows)
    gt["start_dt"] = pd.to_datetime(gt["start"], unit="s", utc=True)
    gt["end_dt"]   = pd.to_datetime(gt["end"],   unit="s", utc=True)
    gt["proto_l"]  = gt["proto"]   # already lowercased
    gt["src_port"] = pd.to_numeric(gt["src_port"], errors="coerce").astype("Int64")
    gt["dst_port"] = pd.to_numeric(gt["dst_port"], errors="coerce").astype("Int64")
    return gt


def _match_flows_to_gt(
    flows: pd.DataFrame,
    gt: pd.DataFrame,
    match_ports: bool,
    tol_s: int,
) -> Set[str]:
    """Return the set of flow_ids that match any GT row under the given rules."""
    tol = pd.Timedelta(seconds=tol_s)
    matched: Set[str] = set()
    for _, f in flows.iterrows():
        if pd.isna(f["flow_start"]):
            continue
        if match_ports and (pd.isna(f["src_port"]) or pd.isna(f["dst_port"])):
            continue
        proto_match = gt["proto_l"] == f["proto_l"]
        if match_ports:
            forward = (
                (gt["src_ip"] == f["src_ip"]) & (gt["src_port"] == f["src_port"]) &
                (gt["dst_ip"] == f["dst_ip"]) & (gt["dst_port"] == f["dst_port"])
            )
            reverse = (
                (gt["src_ip"] == f["dst_ip"]) & (gt["src_port"] == f["dst_port"]) &
                (gt["dst_ip"] == f["src_ip"]) & (gt["dst_port"] == f["src_port"])
            )
        else:
            forward = (gt["src_ip"] == f["src_ip"]) & (gt["dst_ip"] == f["dst_ip"])
            reverse = (gt["src_ip"] == f["dst_ip"]) & (gt["dst_ip"] == f["src_ip"])
        candidates = gt[proto_match & (forward | reverse)]
        if candidates.empty:
            continue
        hit = candidates[
            (f["flow_start"] >= candidates["start_dt"] - tol) &
            (f["flow_start"] <= candidates["end_dt"]   + tol)
        ]
        if not hit.empty:
            matched.add(str(f["flow_id"]))
    return matched


# ── metric helpers ────────────────────────────────────────────────────────────

def precision(tp: int, fp: int) -> float:
    denom = tp + fp
    return tp / denom if denom else 0.0


def recall(tp: int, fn: int) -> float:
    denom = tp + fn
    return tp / denom if denom else 0.0


def f1_score(p: float, r: float) -> float:
    denom = p + r
    return 2 * p * r / denom if denom else 0.0


def accuracy(tp: int, fp: int, fn: int, tn: int) -> float:
    denom = tp + fp + fn + tn
    return (tp + tn) / denom if denom else 0.0


def main() -> int:
    args = parse_args()

    tol_s: int = args.tolerance_seconds if args.tolerance_seconds is not None else _DEFAULT_TOL[args.match_mode]

    alerts = load_alerts(Path(args.alerts_csv))
    alerts_by_id = {alert["alert_id"]: alert for alert in alerts}

    gt_rows, gt_by_tuple = load_gt(Path(args.gt_csv))
    gt_lookup = {row["gt_row_id"]: row for row in gt_rows}

    decisions = load_decisions(Path(args.triage_json))
    if args.import_results_json:
        import_decisions = load_decisions(Path(args.import_results_json))
        merge_import_status(decisions, import_decisions)

    positive_actions = {item.strip() for item in args.positive_actions.split(",") if item.strip()}

    # ── compute GT labels per alert depending on match mode ───────────────────
    # This block constructs the binary reference label: an alert is positive
    # iff it matches a GT attack row on 5-tuple/host-pair within the time
    # tolerance of the selected match mode.
    # gt_positive_by_alert_id: True  → this alert's reference label is "attack"
    # raw_alert_matches: per-alert list of matching GT row dicts (used for detail CSV
    #                    enrichment; populated only in strict_alert mode)
    raw_alert_matches: Dict[str, List[Dict[str, Any]]] = {}
    gt_to_raw_alerts: Dict[int, Set[str]] = defaultdict(set)
    gt_positive_by_alert_id: Dict[str, bool] = {}

    if args.match_mode == "strict_alert":
        for alert in alerts:
            matches = match_alert_to_gt(
                alert=alert,
                gt_lookup=gt_lookup,
                by_tuple=gt_by_tuple,
                time_tolerance_seconds=float(tol_s),
            )
            raw_alert_matches[alert["alert_id"]] = matches
            gt_positive_by_alert_id[alert["alert_id"]] = bool(matches)
            for gt_row in matches:
                gt_to_raw_alerts[gt_row["gt_row_id"]].add(alert["alert_id"])
    else:
        # flow_primary or host_pair_episode: pandas-based per-flow matching
        flow_df = _build_flow_table(alerts)
        gt_df   = _build_gt_df(gt_rows)
        gt_positive_flow_ids = _match_flows_to_gt(
            flows=flow_df,
            gt=gt_df,
            match_ports=(args.match_mode == "flow_primary"),
            tol_s=tol_s,
        )
        for alert in alerts:
            fid = alert.get("flow_id")
            gt_positive_by_alert_id[alert["alert_id"]] = (fid is not None and fid in gt_positive_flow_ids)
            raw_alert_matches[alert["alert_id"]] = []  # no per-row detail in flow modes

    # ── main evaluation loop ──────────────────────────────────────────────────
    detail_rows: List[Dict[str, Any]] = []
    gt_to_triaged_alerts: Dict[int, Set[str]] = defaultdict(set)
    gt_to_positive_triaged_alerts: Dict[int, Set[str]] = defaultdict(set)
    gt_to_negative_triaged_alerts: Dict[int, Set[str]] = defaultdict(set)

    joined_triage_count = 0
    missing_alert_ids: List[str] = []

    tp = fp = fn = tn = 0

    for alert_id, decision in decisions.items():
        alert = alerts_by_id.get(alert_id)
        if alert is None:
            missing_alert_ids.append(alert_id)
            continue

        joined_triage_count += 1
        predicted_positive = is_positive(
            decision=decision,
            positive_mode=args.positive_mode,
            positive_actions=positive_actions,
            fp_threshold=args.fp_threshold,
        )
        gt_positive = gt_positive_by_alert_id.get(alert_id, False)
        matches = raw_alert_matches.get(alert_id, [])

        if predicted_positive and gt_positive:
            confusion = "TP"
            tp += 1
        elif predicted_positive and not gt_positive:
            confusion = "FP"
            fp += 1
        elif not predicted_positive and gt_positive:
            confusion = "FN"
            fn += 1
        else:
            confusion = "TN"
            tn += 1

        matched_ids = [row["gt_row_id"] for row in matches]
        for gt_row in matches:
            gt_to_triaged_alerts[gt_row["gt_row_id"]].add(alert_id)
            target = gt_to_positive_triaged_alerts if predicted_positive else gt_to_negative_triaged_alerts
            target[gt_row["gt_row_id"]].add(alert_id)

        attack_categories = sorted({row["attack_category"] for row in matches if row.get("attack_category")})
        attack_subcategories = sorted({row["attack_subcategory"] for row in matches if row.get("attack_subcategory")})
        attack_names = sorted({row["attack_name"] for row in matches if row.get("attack_name")})

        detail_rows.append(
            {
                "alert_id": alert_id,
                "predicted_positive": predicted_positive,
                "gt_positive": gt_positive,
                "confusion": confusion,
                "action": decision.get("action"),
                "severity": decision.get("severity"),
                "status": decision.get("status"),
                "false_positive_score": decision.get("false_positive_score"),
                "signature": alert.get("signature"),
                "alert_category": alert.get("category"),
                "event_ts": alert.get("event_ts_raw"),
                "proto": alert.get("proto"),
                "src_ip": alert.get("src_ip"),
                "src_port": alert.get("src_port"),
                "dst_ip": alert.get("dst_ip"),
                "dst_port": alert.get("dst_port"),
                "matched_gt_count": len(matches),
                "matched_gt_row_ids": ",".join(str(item) for item in matched_ids),
                "matched_gt_attack_categories": " | ".join(attack_categories),
                "matched_gt_attack_subcategories": " | ".join(attack_subcategories),
                "matched_gt_attack_names": " | ".join(attack_names),
            }
        )

    p = precision(tp, fp)
    r = recall(tp, fn)
    f1 = f1_score(p, r)
    acc = accuracy(tp, fp, fn, tn)

    gt_matched_by_any_raw_alert = set(gt_to_raw_alerts.keys())
    gt_matched_by_any_triaged_alert = set(gt_to_triaged_alerts.keys())
    gt_matched_by_positive_triaged_alert = set(gt_to_positive_triaged_alerts.keys())
    gt_matched_by_negative_triaged_alert = set(gt_to_negative_triaged_alerts.keys())
    gt_matched_by_negative_triaged_alert_only = (
        gt_matched_by_negative_triaged_alert - gt_matched_by_positive_triaged_alert
    )

    missed_gt_rows: List[Dict[str, Any]] = []
    for gt_row_id in sorted(gt_matched_by_any_raw_alert):
        if gt_row_id in gt_matched_by_positive_triaged_alert:
            continue

        gt_row = gt_lookup[gt_row_id]
        if gt_row_id in gt_matched_by_negative_triaged_alert:
            miss_status = "matched_by_negative_triaged_alert_only"
        else:
            miss_status = "matched_by_raw_alert_but_not_triaged"

        missed_gt_rows.append(
            {
                "coverage_status": miss_status,
                "gt_row_id": gt_row_id,
                "start": gt_row.get("start"),
                "end": gt_row.get("end"),
                "proto": gt_row.get("proto"),
                "src_ip": gt_row.get("src_ip"),
                "src_port": gt_row.get("src_port"),
                "dst_ip": gt_row.get("dst_ip"),
                "dst_port": gt_row.get("dst_port"),
                "attack_category": gt_row.get("attack_category"),
                "attack_subcategory": gt_row.get("attack_subcategory"),
                "attack_name": gt_row.get("attack_name"),
                "raw_alert_ids": ",".join(sorted(gt_to_raw_alerts.get(gt_row_id, set()))),
                "triaged_alert_ids": ",".join(sorted(gt_to_triaged_alerts.get(gt_row_id, set()))),
                "negative_triaged_alert_ids": ",".join(sorted(gt_to_negative_triaged_alerts.get(gt_row_id, set()))),
            }
        )

    summary = {
        "inputs": {
            "alerts_csv": args.alerts_csv,
            "triage_json": args.triage_json,
            "gt_csv": args.gt_csv,
            "import_results_json": args.import_results_json or None,
            "positive_mode": args.positive_mode,
            "positive_actions": sorted(positive_actions),
            "fp_threshold": args.fp_threshold,
            "match_mode": args.match_mode,
            "tolerance_seconds": tol_s,
        },
        "counts": {
            "raw_alerts_loaded": len(alerts),
            "triage_records_loaded": len(decisions),
            "triage_records_joined_to_alerts": joined_triage_count,
            "triage_records_missing_alert_row": len(missing_alert_ids),
            "gt_rows_loaded": len(gt_rows),
            "gt_rows_matched_by_any_raw_alert": len(gt_matched_by_any_raw_alert),
            "gt_rows_matched_by_any_triaged_alert": len(gt_matched_by_any_triaged_alert),
            "gt_rows_matched_by_positive_triaged_alert": len(gt_matched_by_positive_triaged_alert),
            "gt_rows_matched_by_negative_triaged_alert": len(gt_matched_by_negative_triaged_alert),
            "gt_rows_missed_by_agent_given_triaged_alert": len(gt_matched_by_negative_triaged_alert_only),
            "gt_rows_matched_by_raw_alert_but_not_triaged": len(
                gt_matched_by_any_raw_alert - gt_matched_by_any_triaged_alert
            ),
            "gt_rows_not_matched_by_any_raw_alert": len(gt_rows) - len(gt_matched_by_any_raw_alert),
        },
        "alert_level_confusion_matrix": {
            "TP": tp,
            "FP": fp,
            "FN": fn,
            "TN": tn,
        },
        "metrics": {
            "precision": round(p, 6),
            "recall": round(r, 6),
            "f1": round(f1, 6),
            "accuracy": round(acc, 6),
        },
        "missing_alert_ids": missing_alert_ids,
    }

    details_path = Path(args.details_csv)
    with details_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(detail_rows[0].keys()) if detail_rows else [
            "alert_id",
            "predicted_positive",
            "gt_positive",
            "confusion",
        ])
        writer.writeheader()
        writer.writerows(detail_rows)

    missed_gt_path = Path(args.missed_gt_csv)
    with missed_gt_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(missed_gt_rows[0].keys()) if missed_gt_rows else [
            "coverage_status",
            "gt_row_id",
        ])
        writer.writeheader()
        writer.writerows(missed_gt_rows)

    summary_path = Path(args.summary_json)
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"Loaded raw alerts: {len(alerts)}")
    print(f"Loaded triage records: {len(decisions)}")
    print(f"Joined triage records to alert rows: {joined_triage_count}")
    print(f"Loaded GT rows: {len(gt_rows)}")
    print(f"Match mode: {args.match_mode}  tolerance: {tol_s} s")
    print("")
    print(f"Alert-level confusion: TP={tp} FP={fp} FN={fn} TN={tn}")
    print(f"Precision={p:.4f} Recall={r:.4f} F1={f1:.4f} Accuracy={acc:.4f}")
    print("")
    print(f"GT rows matched by any raw alert: {len(gt_matched_by_any_raw_alert)}")
    print(f"GT rows matched by any triaged alert: {len(gt_matched_by_any_triaged_alert)}")
    print(f"GT rows matched by positive triaged alerts: {len(gt_matched_by_positive_triaged_alert)}")
    print(f"GT rows matched by negative triaged alerts: {len(gt_matched_by_negative_triaged_alert)}")
    print(f"GT rows missed by the agent among triaged alerts: {len(gt_matched_by_negative_triaged_alert_only)}")
    print("")
    print(f"Wrote alert details to: {details_path}")
    print(f"Wrote missed GT rows to: {missed_gt_path}")
    print(f"Wrote summary JSON to: {summary_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
