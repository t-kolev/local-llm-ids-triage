"""
Few-shot exemplar candidate SELECTION (no verdicts written).

- Excludes every alert whose alert_id (or wazuh_doc_id) is in the 77-alert
  curated eval set (alerts_curated_eval.json).
- Labels GT match status using the SAME logic as evaluate_triage_against_gt.py
  (per-alert 5-tuple + time-interval membership, forward/reverse, tolerance).
- Builds the exact STANDARD-view payload via agent_view.build_agent_payload.
- Ranks candidates into 3 decision-space buckets and prints compact summaries.

Selection only. Gold verdicts are authored by hand afterwards.
"""
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

# Repo root on sys.path so `src.*` imports resolve when run as a plain script.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.preprocessing.agent_view import build_agent_payload, payload_to_json, ViewConfig

GT_TOL_S = 10.0  # flow_primary default tolerance


# ── inlined verbatim from evaluate_triage_against_gt.py (avoids pandas import) ──
def _safe_int(value):
    try:
        if value is None:
            return None
        text = str(value).strip()
        if not text or text.lower() in {"nan", "none", "null"}:
            return None
        return int(float(text))
    except Exception:
        return None


def _safe_str(value):
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"nan", "none", "null"}:
        return None
    return text


def _norm_proto(value):
    t = _safe_str(value)
    return t.lower() if t else None


def load_gt(path):
    rows, by_tuple = [], defaultdict(list)
    with Path(path).open(newline="", encoding="utf-8") as handle:
        for idx, row in enumerate(csv.DictReader(handle)):
            gt = {
                "gt_row_id": idx,
                "start": _safe_int(row.get("Start time")),
                "end": _safe_int(row.get("Last time")),
                "proto": _norm_proto(row.get("Protocol")),
                "src_ip": _safe_str(row.get("Source IP")),
                "src_port": _safe_int(row.get("Source Port")),
                "dst_ip": _safe_str(row.get("Destination IP")),
                "dst_port": _safe_int(row.get("Destination Port")),
                "attack_category": _safe_str(row.get("Attack category")),
                "attack_subcategory": _safe_str(row.get("Attack subcategory")),
                "attack_name": _safe_str(row.get("Attack Name")),
            }
            if gt["start"] is None or gt["end"] is None:
                continue
            rows.append(gt)
            by_tuple[(gt["proto"], gt["src_ip"], gt["src_port"],
                      gt["dst_ip"], gt["dst_port"])].append(gt["gt_row_id"])
    lookup = {r["gt_row_id"]: r for r in rows}
    return list(lookup.values()), by_tuple


def candidate_gt_ids(alert, by_tuple):
    key = (alert.get("proto"), alert.get("src_ip"), alert.get("src_port"),
           alert.get("dst_ip"), alert.get("dst_port"))
    ids = list(by_tuple.get(key, []))
    rkey = (alert.get("proto"), alert.get("dst_ip"), alert.get("dst_port"),
            alert.get("src_ip"), alert.get("src_port"))
    for rid in by_tuple.get(rkey, []):
        if rid not in ids:
            ids.append(rid)
    return ids

# ── subnet roles (UNSW-NB15 testbed layout, verified against GT) ──
def subnet_role(ip):
    if not ip:
        return "unknown"
    p = ".".join(ip.split(".")[:3])
    return {
        "175.45.176": "attacker",
        "149.171.126": "victim",
        "59.166.0": "benign_client",
        "10.0.2": "sensor",
    }.get(p, "other")


def event_ts(alert):
    raw = alert.get("event_timestamp")
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw).astimezone(timezone.utc).timestamp()
    except ValueError:
        return None


def to_match_dict(alert):
    n = alert.get("network") or {}
    return {
        "proto": (n.get("proto") or "").lower() or None,
        "src_ip": n.get("src_ip"),
        "src_port": n.get("src_port"),
        "dst_ip": n.get("dest_ip"),
        "dst_port": n.get("dest_port"),
    }


def gt_matches(alert, gt_lookup, by_tuple):
    ts = event_ts(alert)
    if ts is None:
        return []
    md = to_match_dict(alert)
    hits = []
    for row_id in candidate_gt_ids(md, by_tuple):
        g = gt_lookup[row_id]
        if g["start"] - GT_TOL_S <= ts <= g["end"] + GT_TOL_S:
            hits.append(g)
    return hits


def main():
    eval_set = json.load(open("data/alerts_curated_eval.json"))
    excl_alert_ids = {a.get("alert_id") for a in eval_set}
    excl_doc_ids = {a.get("wazuh_doc_id") for a in eval_set}
    print(f"Eval set: {len(eval_set)} alerts | "
          f"{len(excl_alert_ids)} unique alert_ids, {len(excl_doc_ids)} unique doc_ids")

    alerts = json.load(open("data/alerts_normalized_full.json"))
    gt_rows, by_tuple = load_gt(Path("data/NUSW-NB15_GT.csv"))
    gt_lookup = {r["gt_row_id"]: r for r in gt_rows}
    print(f"Normalized alerts: {len(alerts)} | GT rows: {len(gt_rows)}\n")

    cands = []
    for a in alerts:
        aid = a.get("alert_id")
        if aid in excl_alert_ids or a.get("wazuh_doc_id") in excl_doc_ids:
            continue  # HARD exclusion
        payload = build_agent_payload(a, ViewConfig.STANDARD)
        pjson = payload_to_json(payload)
        hits = gt_matches(a, gt_lookup, by_tuple)
        n = a.get("network") or {}
        ids = a.get("ids_alert") or {}
        cands.append({
            "alert_id": aid,
            "doc_id": a.get("wazuh_doc_id"),
            "signature": ids.get("signature"),
            "category": ids.get("category"),
            "level": (a.get("rule") or {}).get("level"),
            "proto": n.get("proto"),
            "app_proto": n.get("app_proto"),
            "src_role": subnet_role(n.get("src_ip")),
            "dst_role": subnet_role(n.get("dest_ip")),
            "gt_hit": bool(hits),
            "gt_attack": sorted({h.get("attack_category") for h in hits if h.get("attack_category")}),
            "gt_name": sorted({h.get("attack_name") for h in hits if h.get("attack_name")})[:3],
            "n_gt": len(hits),
            "plen": len(pjson),
            "payload": payload,
            "raw": a,
        })

    print(f"Candidates after exclusion: {len(cands)}")
    pos = [c for c in cands if c["gt_hit"]]
    neg = [c for c in cands if not c["gt_hit"]]
    print(f"  GT-positive: {len(pos)} | GT-negative: {len(neg)}")

    # median payload length for compactness reference
    lens = sorted(c["plen"] for c in cands)
    med = lens[len(lens)//2]
    print(f"  payload chars: min={lens[0]} median={med} max={lens[-1]}\n")

    from collections import Counter
    print("GT-positive by signature (top):")
    for s, c in Counter(p["signature"] for p in pos).most_common(12):
        print(f"   {c:4d}  {s}")
    print("\nGT-negative by signature (top):")
    for s, c in Counter(p["signature"] for p in neg).most_common(12):
        print(f"   {c:4d}  {s}")

    # role breakdown
    print("\nGT-negative by (src_role->dst_role):")
    for k, c in Counter(f'{p["src_role"]}->{p["dst_role"]}' for p in neg).most_common():
        print(f"   {c:4d}  {k}")
    print("\nGT-positive by (src_role->dst_role):")
    for k, c in Counter(f'{p["src_role"]}->{p["dst_role"]}' for p in pos).most_common():
        print(f"   {c:4d}  {k}")

    # save full candidate set (minus payload/raw duplication kept) for the next step
    slim = [{k: v for k, v in c.items() if k not in ("raw",)} for c in cands]
    json.dump(slim, open("data/fewshot_candidate_pool.json", "w"), indent=2, default=str)
    print(f"\nWrote data/fewshot_candidate_pool.json ({len(slim)} candidates)")


if __name__ == "__main__":
    main()
