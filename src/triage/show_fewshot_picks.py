"""Verify exclusion + print exact STANDARD payloads for the chosen exemplar candidates.
SELECTION ONLY — no triage verdicts are produced here."""
import json
import sys
from pathlib import Path

# Repo root on sys.path so `src.*` imports resolve when run as a plain script.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.preprocessing.agent_view import build_agent_payload, payload_to_json, ViewConfig

# FINAL exemplar set (locked). Spans the decision space:
#   1. clear attack      — GT-positive, specific signature (SMB file overlap / MS08-062)
#   2. clear benign      — GT-negative, benign-client stream artifact (closeable FP)
#   3. middle-ground     — GT-positive on the noisiest signature (3.8% precision);
#                          call is "how hard to escalate", not "is it real" (FTP DoS)
PICKS = {
    "1. clear_attack   (SMB file overlap / MS08-062 Exploit)": "1768134757.113599",
    "2. clear_benign   (STREAM invalid ack, benign client)":   "1768134883.6263681",
    "3. middle_ground  (FTP one-direction, GT DoS, noisy sig)": "1768134764.354837",
}

eval_set = json.load(open("data/alerts_curated_eval.json"))
excl_alert_ids = {a.get("alert_id") for a in eval_set}
excl_doc_ids = {a.get("wazuh_doc_id") for a in eval_set}

alerts = {a["alert_id"]: a for a in json.load(open("data/alerts_normalized_full.json"))}
pool = {c["alert_id"]: c for c in json.load(open("data/fewshot_candidate_pool.json"))}

print("=" * 78)
print("EXCLUSION CHECK (belt-and-braces): membership of each chosen ID in the")
print("77-alert curated eval set (alerts_curated_eval.json), by alert_id AND doc_id")
print("=" * 78)
all_clear = True
for label, aid in PICKS.items():
    a = alerts[aid]
    did = a.get("wazuh_doc_id")
    in_aid = aid in excl_alert_ids
    in_did = did in excl_doc_ids
    clear = not (in_aid or in_did)
    all_clear = all_clear and clear
    print(f"  {label:32s} id={aid:22s} alert_id_in_eval={in_aid}  doc_id_in_eval={in_did}  -> {'EXCLUDED-OK' if clear else '*** IN EVAL SET ***'}")
print(f"\nRESULT: {'ALL chosen candidates are OUTSIDE the 77-alert eval set.' if all_clear else 'COLLISION DETECTED — do not use.'}")

print("\n" + "=" * 78)
print("FULL STANDARD-VIEW PAYLOADS (exactly as build_agent_payload(... STANDARD) emits)")
print("=" * 78)
for label, aid in PICKS.items():
    a = alerts[aid]
    c = pool[aid]
    payload = build_agent_payload(a, ViewConfig.STANDARD)
    print(f"\n##### {label}  | id={aid}")
    print(f"# GT match status: hit={c['gt_hit']}  n_gt={c['n_gt']}  attack_category={c['gt_attack']}")
    if c["gt_name"]:
        print(f"#   gt_attack_name: {c['gt_name']}")
    print(f"# direction: {c['src_role']} -> {c['dst_role']}   payload_chars={c['plen']}")
    print(payload_to_json(payload))
