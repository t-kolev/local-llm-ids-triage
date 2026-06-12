"""
Build the three prompt-ablation arms into an auditable registry.

  Arm A  = repo SYSTEM_PROMPT_V1, VERBATIM ("your existing prompt, unchanged").
  Arm B  = Arm A with EXACTLY two edits:
             (1) the instruction line, and
             (2) `reasoning` moved to the top of the object with a prospective
                 description (and removed from the end).
           Everything else is byte-identical to Arm A (asserted via diff).
  Arm C  = Arm A structure, VERBATIM, with a few-shot block appended after the
           scoring-guidance block: three worked examples, each
             "Example N\nInput:\n{payload}\nOutput:\n{gold}".
           Payloads are byte-for-byte build_agent_payload(alert, STANDARD).
           Gold verdicts are the fixed, provided files — not regenerated.

Outputs:
  fewshot_5_5/payload_{1,2,3}.json   (byte-exact STANDARD payloads, for audit)
  fewshot_5_5/arm_{A,B,C}.txt        (final prompt text, for audit)
  ablation_5_5_prompts.json          (registry: arm -> {prompt, sha256, key_order})

Selection/assembly only — no triage verdicts are generated here.
"""
import difflib
import hashlib
import json
import re
import sys
from pathlib import Path

# Repo root on sys.path so `src.*` imports resolve when run as a plain script.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.preprocessing.agent_view import build_agent_payload, payload_to_json, ViewConfig

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
FS = ROOT / "prompts" / "fewshot_5_5"

# Exemplar alert_ids, locked in show_fewshot_picks.py (final trio).
EXEMPLARS = [
    ("1768134757.113599", FS / "gold_1_smb.json"),
    ("1768134883.6263681", FS / "gold_2_tcpstream.json"),
    ("1768134764.354837", FS / "gold_3_ftp.json"),
]


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def extract_v1() -> str:
    """Pull SYSTEM_PROMPT_V1 byte-for-byte from the shared runner."""
    src = (HERE / "triage_ablation_prompts.py").read_text(encoding="utf-8")
    m = re.search(r'SYSTEM_PROMPT_V1 = """(.*?)"""', src, re.S)
    if not m:
        raise SystemExit("Could not locate SYSTEM_PROMPT_V1 in triage_ablation_prompts.py")
    return m.group(1)


# ── Arm B: the two exact edits ────────────────────────────────────────────────
B_INSTR_OLD = "Return exactly one JSON object with this structure:"
B_INSTR_NEW = (
    "Return exactly one JSON object. Begin with the reasoning field: work through "
    "the evidence step by step there before assigning any verdict, and make every "
    "other field follow from that reasoning."
)
B_REASON_TAIL = (
    ',\n  "reasoning": "<2-3 sentences explaining why this severity, '
    'false positive score, and action were chosen>"'
)
B_REASON_HEAD = (
    '  "reasoning": "<step-by-step analysis BEFORE deciding anything below: what '
    "the rule level, IDS signature, protocol context, ports, flow direction, "
    "fired_times and anomaly fields indicate, and what they jointly imply for "
    'severity and action>",\n'
)


def derive_arm_b(arm_a: str) -> str:
    # Edit 1: the instruction line.
    if arm_a.count(B_INSTR_OLD) != 1:
        raise SystemExit("Arm B edit 1 anchor not found exactly once.")
    b = arm_a.replace(B_INSTR_OLD, B_INSTR_NEW)
    # Edit 2a: remove reasoning from the end of the object (+ its leading comma).
    if b.count(B_REASON_TAIL) != 1:
        raise SystemExit("Arm B edit 2 (tail removal) anchor not found exactly once.")
    b = b.replace(B_REASON_TAIL, "")
    # Edit 2b: insert reasoning (prospective) as the first field after "{\n".
    anchor = 'Return exactly one JSON object. Begin with the reasoning field:'
    # the object opens at the first "{\n" AFTER the instruction line
    obj_open = b.index("{\n", b.index(anchor))
    b = b[: obj_open + 2] + B_REASON_HEAD + b[obj_open + 2:]
    return b


def assemble_arm_c(arm_a: str) -> tuple[str, list[dict]]:
    alerts = {a["alert_id"]: a for a in json.load(open(ROOT / "data" / "alerts_normalized_full.json"))}
    blocks = [
        "Here are examples of correctly triaged alerts. "
        "Follow the same reasoning and output format.",
    ]
    audit = []
    for i, (aid, gold_path) in enumerate(EXEMPLARS, 1):
        payload = build_agent_payload(alerts[aid], ViewConfig.STANDARD)
        payload_str = payload_to_json(payload)  # byte-for-byte STANDARD payload
        (FS / f"payload_{i}.json").write_text(payload_str + "\n", encoding="utf-8")

        gold_text = gold_path.read_text(encoding="utf-8")
        gold_obj = json.loads(gold_text)  # validates parseability (incl. \\spoolss)
        gold_str = json.dumps(gold_obj, indent=2)  # canonical, still verdict-first

        blocks.append(f"Example {i}\nInput:\n{payload_str}\nOutput:\n{gold_str}")
        audit.append({"alert_id": aid, "gold_file": gold_path.name,
                      "payload_sha256": sha256(payload_str),
                      "gold_sha256": sha256(gold_text)})
    # Few-shot block appended after the scoring-guidance block (= end of Arm A).
    arm_c = arm_a.rstrip("\n") + "\n\n" + "\n\n".join(blocks) + "\n"
    return arm_c, audit


def main():
    arm_a = extract_v1()
    arm_b = derive_arm_b(arm_a)
    arm_c, c_audit = assemble_arm_c(arm_a)

    # ── verify Arm B is exactly the two intended edits ──
    diff = list(difflib.unified_diff(
        arm_a.splitlines(keepends=True), arm_b.splitlines(keepends=True),
        fromfile="arm_A", tofile="arm_B", n=1))
    print("=" * 72)
    print("ARM B — unified diff vs Arm A (must be only: instruction line + reasoning move)")
    print("=" * 72)
    print("".join(diff))

    # sanity: B with the two edits reverted must equal A
    revert = (arm_b
              .replace(B_REASON_HEAD, "")
              .replace(B_INSTR_NEW, B_INSTR_OLD))
    # re-add tail reasoning to reverted to reconstruct A
    revert = revert.replace(
        '  "confidence": "High" | "Medium" | "Low"\n}',
        '  "confidence": "High" | "Medium" | "Low"' + B_REASON_TAIL + "\n}")
    print("Arm B reverts to Arm A byte-for-byte:", revert == arm_a)

    # ── write audit text files ──
    (FS / "arm_A.txt").write_text(arm_a, encoding="utf-8")
    (FS / "arm_B.txt").write_text(arm_b, encoding="utf-8")
    (FS / "arm_C.txt").write_text(arm_c, encoding="utf-8")

    registry = {
        "A": {"label": "verdict-first baseline (repo v1, verbatim)",
              "prompt": arm_a, "sha256": sha256(arm_a),
              "schema_key_order": ["severity", "false_positive_score",
                  "case_should_be_created", "case_title", "case_summary",
                  "threat_narrative", "recommended_action", "case_tags",
                  "confidence", "reasoning"]},
        "B": {"label": "reason-before-verdict (A + 2 edits)",
              "prompt": arm_b, "sha256": sha256(arm_b),
              "schema_key_order": ["reasoning", "severity", "false_positive_score",
                  "case_should_be_created", "case_title", "case_summary",
                  "threat_narrative", "recommended_action", "case_tags",
                  "confidence"]},
        "C": {"label": "few-shot (A structure + 3 worked examples)",
              "prompt": arm_c, "sha256": sha256(arm_c),
              "schema_key_order": ["severity", "false_positive_score",
                  "case_should_be_created", "case_title", "case_summary",
                  "threat_narrative", "recommended_action", "case_tags",
                  "confidence", "reasoning"],
              "exemplars": c_audit},
    }
    out = ROOT / "prompts" / "ablation_5_5_prompts.json"
    out.write_text(json.dumps(registry, indent=2), encoding="utf-8")

    print("\n" + "=" * 72)
    print("PROMPT REGISTRY  ->", out.name)
    print("=" * 72)
    for arm in ("A", "B", "C"):
        r = registry[arm]
        print(f"  Arm {arm}: {len(r['prompt']):5d} chars  sha256={r['sha256']}  ({r['label']})")
    print("\nArm C exemplars (byte-exact payloads + fixed gold verdicts):")
    for e in c_audit:
        print(f"  {e['alert_id']:22s} gold={e['gold_file']:20s} "
              f"payload_sha={e['payload_sha256'][:12]} gold_sha={e['gold_sha256'][:12]}")
    print("\nAll three gold verdicts parsed as valid JSON (\\\\spoolss escaping OK).")


if __name__ == "__main__":
    main()
