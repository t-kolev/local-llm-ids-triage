from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

# Repo root on sys.path so `src.*` imports resolve when run as a plain script.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.preprocessing.agent_view import load_alerts, build_agent_payload, payload_to_json, ViewConfig
from src.preprocessing.batch_stats import compute_batch_stats
from src.iris.case_creation_policy import should_create_case
from src.iris.iris_reporter import report_to_iris


# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────

load_dotenv()

# Local Ollama endpoint. All thesis runs set OLLAMA_URL via the sbatch
# scripts to this same localhost endpoint; override via env if needed.
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/chat")
DEFAULT_MODEL = os.environ.get("OLLAMA_MODEL", "qwen3:4b")
DELAY_BETWEEN_ALERTS = 0.2

IRIS_URL = os.environ.get("IRIS_URL", "https://localhost:443")
IRIS_API_KEY = os.environ.get("IRIS_API_KEY", "")
IRIS_VERIFY_TLS = os.environ.get("IRIS_VERIFY_TLS", "false").lower() == "true"

VIEW_MODE = ViewConfig.STANDARD


# ─────────────────────────────────────────────
# SYSTEM PROMPTS
# ─────────────────────────────────────────────
#
# Two prompts are defined for the prompt ablation study:
#
#   v1 — baseline prompt. Original schema with categorical confidence,
#        case-creation rules, and scoring guidance that treats the IDS
#        signature as primary evidence. Field order: severity first,
#        reasoning last.
#
#   v2 — structured prompt. Reason-first key ordering, float confidence,
#        signature-skepticism block telling the model to anchor on flow
#        features rather than rule text, and `case_title` guidance that
#        forbids restating the Suricata signature.
#
# Both prompts target the same downstream schema fields, so the same
# parser, policy gate, and IRIS reporter can consume their output.

SYSTEM_PROMPT_V1 = """You are a senior SOC analyst triaging security alerts.
You will receive a single security alert as JSON and must return a triage decision as valid JSON only.

Do not return markdown.
Do not return explanations outside the JSON.

Return exactly one JSON object with this structure:

{
  "severity": "Critical" | "High" | "Medium" | "Low" | "Informational",
  "false_positive_score": <integer 0-100>,
  "case_should_be_created": true | false,
  "case_title": "<short IR case title, max 120 characters>",
  "case_summary": "<2-3 sentence concise summary for the IRIS case description>",
  "threat_narrative": "<2-3 sentence plain English explanation of what is happening, affected asset, likely intent, and why it matters>",
  "recommended_action": {
    "type": "Immediate" | "Investigate" | "Monitor" | "Close",
    "detail": "<clear analyst action, concrete and operational>"
  },
  "case_tags": ["<tag1>", "<tag2>", "<tag3>"],
  "confidence": "High" | "Medium" | "Low",
  "reasoning": "<2-3 sentences explaining why this severity, false positive score, and action were chosen>"
}

Rules:
- case_should_be_created:
  - true for Critical and High alerts
  - true for Medium alerts only if there is meaningful suspicion or analyst investigation is required
  - true for Low alerts when the action is Monitor and the event should remain visible for analyst follow-up
  - false for Low alerts when the action is Close
  - false for Informational alerts unless there is a strong reason to track them
- case_title:
  - short, specific, and readable by analysts
  - include the main alert type or signature and key context such as source IP, destination IP, or host if useful
  - avoid generic titles like Suspicious Activity Detected
- case_summary:
  - write as text suitable for the IRIS case description
  - include what happened, who was involved, why it may matter, and the next step
- case_tags:
  - 3 to 6 short tags
  - use lowercase with hyphens where appropriate
  - include useful protocol or alert-family tags when possible
- false_positive_score:
  - 0 means definitely malicious
  - 100 means definitely benign
- confidence:
  - Low if key context is missing
  - Medium if evidence is mixed
  - High if evidence strongly supports the conclusion

Scoring guidance:
- Use rule level, IDS signature severity, protocol context, port usage, flow direction, action, fired_times, and anomaly fields together
- Repeated generic anomaly alerts with weak indicators often suggest false positives
- Unusual ports alone are not enough for High severity
- Only choose Immediate if the alert strongly suggests active compromise or clearly malicious behavior
"""


SYSTEM_PROMPT_V2 = """You are a senior SOC analyst triaging security alerts.
You will receive a single security alert as JSON and must return a triage decision as valid JSON only.

Do not return markdown.
Do not return explanations outside the JSON.

IMPORTANT — reason before you label.
Fill the JSON fields strictly in the order given below. Start with `reasoning`: walk through
the evidence in the payload (rule level, IDS signature, protocol context, flow, anomalies,
fired_times, etc.) and state what it implies. Only after reasoning, commit to a
`threat_narrative`, then `severity`, `false_positive_score`, `confidence`,
`recommended_action`, and the case fields. The label fields must be consistent with the
reasoning above them.

Return exactly one JSON object with this structure and key order:

{
  "reasoning": "<2-6 sentences. Cite concrete evidence from the payload (field names and values). Explain what the evidence implies about maliciousness, severity, and likely disposition. This field MUST come first and MUST be written before any label field.>",
  "threat_narrative": "<2-3 sentence plain English explanation of what is happening, affected asset, likely intent, and why it matters>",
  "severity": "Critical" | "High" | "Medium" | "Low" | "Informational",
  "false_positive_score": <integer 0-100>,
  "confidence": <float between 0.0 and 1.0>,
  "recommended_action": {
    "type": "Immediate" | "Investigate" | "Monitor" | "Close",
    "detail": "<clear analyst action, concrete and operational>"
  },
  "case_should_be_created": true | false,
  "case_title": "<short IR case title, max 120 characters>",
  "case_summary": "<2-3 sentence concise summary for the IRIS case description>",
  "case_tags": ["<tag1>", "<tag2>", "<tag3>"]
}

How to weigh the evidence:
- Anchor your assessment on the underlying flow behaviour: rule level, protocol,
  src/dest ports, flow direction, action, fired_times, and byte/packet counts
  where present. Ask whether the overall pattern is consistent with a real
  attack on the affected asset.
- Treat ids_signature and rule_description as a weak hint only. The Suricata
  rule text is frequently noisy, generic, or misleading for the underlying
  traffic; it tells you *some* rule matched, not what is actually happening.
- A scary-sounding signature is not, on its own, sufficient to raise severity.
  A benign-sounding signature is not, on its own, sufficient to lower it.
- When the signature text disagrees with the flow features, prefer the flow
  features and say so briefly in your reasoning.
- Repeated generic anomaly alerts with weak flow indicators often suggest false
  positives. Unusual ports alone are not enough for High severity.
- Only choose Immediate if the flow evidence strongly suggests active compromise
  or clearly malicious behaviour.

Field rules:
- case_should_be_created:
  - true for Critical and High alerts
  - true for Medium alerts only if there is meaningful suspicion or analyst investigation is required
  - true for Low alerts when the action is Monitor and the event should remain visible for analyst follow-up
  - false for Low alerts when the action is Close
  - false for Informational alerts unless there is a strong reason to track them
- case_title:
  - short, specific, and readable by analysts
  - describe the observed behaviour and key context such as source IP, destination IP, or host
  - do not simply restate the Suricata signature text
  - avoid generic titles like Suspicious Activity Detected
- case_summary:
  - write as text suitable for the IRIS case description
  - include what happened, who was involved, why it may matter, and the next step
- case_tags:
  - 3 to 6 short tags
  - use lowercase with hyphens where appropriate
  - include useful protocol or alert-family tags when possible
- false_positive_score:
  - 0 means definitely malicious
  - 100 means definitely benign
- confidence:
  - value in [0.0, 1.0]
  - <= 0.4 if key context is missing
  - ~0.5-0.7 if evidence is mixed
  - >= 0.8 if evidence strongly supports the conclusion
"""


SYSTEM_PROMPTS: dict[str, str] = {
    "v1": SYSTEM_PROMPT_V1,
    "v2": SYSTEM_PROMPT_V2,
}

# ── prompt-ablation arms (A/B/C) ──────────────────────────────────────────────
# Loaded from the auditable registry built by build_ablation_5_5_prompts.py.
# Arm A is byte-identical to v1; B and C are derived/assembled there. Loading is
# additive: it does not change v1/v2, so existing stage2/stage4 runs are
# unaffected. PROMPT_SHA256 lets each run record exactly which prompt it used.
PROMPT_SHA256: dict[str, str] = {}
_REGISTRY_PATH = Path(__file__).resolve().parents[2] / "prompts" / "ablation_5_5_prompts.json"
if _REGISTRY_PATH.exists():
    _reg = json.loads(_REGISTRY_PATH.read_text(encoding="utf-8"))
    for _arm, _entry in _reg.items():
        SYSTEM_PROMPTS[_arm] = _entry["prompt"]
        PROMPT_SHA256[_arm] = _entry["sha256"]
for _name, _text in SYSTEM_PROMPTS.items():
    PROMPT_SHA256.setdefault(_name, hashlib.sha256(_text.encode("utf-8")).hexdigest())


# Canonical key order for the triage JSON response under each prompt
# version. Only v2 enforces an order via the prompt; v1 lets the model
# emit keys in any order. Consumers that re-emit the schema (tests,
# evaluator) should read from here rather than hard-coding orderings.
TRIAGE_SCHEMA_KEY_ORDER: dict[str, tuple[str, ...]] = {
    "v1": (
        "severity",
        "false_positive_score",
        "case_should_be_created",
        "case_title",
        "case_summary",
        "threat_narrative",
        "recommended_action",
        "case_tags",
        "confidence",
        "reasoning",
    ),
    "v2": (
        "reasoning",
        "threat_narrative",
        "severity",
        "false_positive_score",
        "confidence",
        "recommended_action",
        "case_should_be_created",
        "case_title",
        "case_summary",
        "case_tags",
    ),
}


# ─────────────────────────────────────────────
# OLLAMA
# ─────────────────────────────────────────────

def call_ollama(payload_json: str, model: str, system_prompt: str,
                temperature: float = 0.1, seed: int | None = None,
                think: bool | None = None) -> str:
    options = {"temperature": temperature}
    if seed is not None:
        options["seed"] = seed
    body = {
        "model": model,
        "stream": False,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": f"Triage this alert:\n\n{payload_json}"},
        ],
        "options": options,
    }
    # Only send the "think" key when explicitly requested, so default behaviour
    # (and existing stage2/stage4 reproducibility) is unchanged.
    if think is not None:
        body["think"] = think

    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        OLLAMA_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(req, timeout=180) as resp:
        result = json.loads(resp.read().decode("utf-8"))

    return result["message"]["content"].strip()


def parse_triage_response(raw: str) -> tuple[dict | None, str | None]:
    text = raw.strip()

    # Strip any chain-of-thought block before JSON extraction. Harmless when no
    # such block is present (e.g. gemma); required for thinking models.
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S | re.I).strip()

    if text.startswith("```"):
        lines = text.splitlines()
        text = "\n".join(
            line for line in lines
            if not line.strip().startswith("```")
        ).strip()

    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed, None
        return None, raw
    except json.JSONDecodeError:
        return None, raw


# ─────────────────────────────────────────────
# IRIS
# ─────────────────────────────────────────────

def iris_ssl_context():
    if IRIS_VERIFY_TLS:
        return None
    return ssl._create_unverified_context()


def normalize_case_tags(tags) -> str:
    if not isinstance(tags, list):
        return "suricata,wazuh,llm-triage"
    clean = []
    for tag in tags:
        if isinstance(tag, str):
            value = tag.strip().lower().replace(" ", "-")
            if value:
                clean.append(value)
    if not clean:
        clean = ["suricata", "wazuh", "llm-triage"]
    return ",".join(clean[:6])


def build_iris_case_payload(
    alert: dict,
    triage: dict,
    customer_id: int,
    classification_id: int | None = None,
) -> dict:
    alert_id = str(alert.get("alert_id", ""))
    case_name = triage.get("case_title") or f"Alert {alert_id}"

    description_parts = [
        f"Alert ID: {alert_id}",
        f"Timestamp: {alert.get('timestamp', '')}",
        "",
        "Case summary:",
        triage.get("case_summary", ""),
        "",
        "Threat narrative:",
        triage.get("threat_narrative", ""),
        "",
        "Recommended action:",
        f"{(triage.get('recommended_action') or {}).get('type', '')} - {(triage.get('recommended_action') or {}).get('detail', '')}",
        "",
        "Reasoning:",
        triage.get("reasoning", ""),
        "",
        f"Severity: {triage.get('severity', '')}",
        f"False positive score: {triage.get('false_positive_score', '')}",
        f"Confidence: {triage.get('confidence', '')}",
    ]

    payload = {
        "case_soc_id": alert_id,
        "case_customer": customer_id,
        "case_name": case_name[:120],
        "case_description": "\n".join(description_parts).strip(),
        "classification_id": classification_id if classification_id is not None else None,
        "custom_attributes": {
            "llm_model": DEFAULT_MODEL,
            "source": "wazuh-suricata-ollama",
        },
    }

    payload["case_tags"] = normalize_case_tags(triage.get("case_tags", []))

    if payload["classification_id"] is None:
        payload.pop("classification_id")

    return payload


def create_iris_case(case_payload: dict) -> dict:
    if not IRIS_API_KEY:
        raise RuntimeError("IRIS_API_KEY is empty")

    url = f"{IRIS_URL.rstrip('/')}/manage/cases/add"
    data = json.dumps(case_payload).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {IRIS_API_KEY}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    with urllib.request.urlopen(req, timeout=60, context=iris_ssl_context()) as resp:
        return json.loads(resp.read().decode("utf-8"))


# ─────────────────────────────────────────────
# RESULT WRAPPER
# ─────────────────────────────────────────────

def build_result(
    alert: dict,
    payload: dict,
    triage: dict | None,
    raw_response: str | None,
    model: str,
    prompt_version: str,
    duration_ms: int,
    iris_attempted: bool,
    iris_payload: dict | None,
    iris_result: dict | None,
    arm: str | None = None,
    seed: int | None = None,
    temperature: float | None = None,
    think: bool | None = None,
    prompt_sha256: str | None = None,
) -> dict:
    return {
        "meta": {
            "alert_id": alert.get("alert_id"),
            "timestamp": alert.get("timestamp"),
            "model": model,
            "arm": arm if arm is not None else prompt_version,
            "prompt_version": prompt_version,
            "prompt_sha256": prompt_sha256,
            "view_mode": VIEW_MODE.value,
            "temperature": temperature,
            "seed": seed,
            "think": think,
            "duration_ms": duration_ms,
            "triaged_at": datetime.now(timezone.utc).isoformat(),
            "parse_ok": triage is not None,
            "iris_attempted": iris_attempted,
        },
        "alert_summary": {
            "rule_level": (alert.get("rule") or {}).get("level"),
            "rule_description": (alert.get("rule") or {}).get("description"),
            "src_ip": (alert.get("network") or {}).get("src_ip"),
            "src_port": (alert.get("network") or {}).get("src_port"),
            "dest_ip": (alert.get("network") or {}).get("dest_ip"),
            "dest_port": (alert.get("network") or {}).get("dest_port"),
            "app_proto": (alert.get("network") or {}).get("app_proto"),
            "ids_signature": (alert.get("ids_alert") or {}).get("signature"),
        },
        "payload_sent": payload,
        "triage": triage,
        "raw_response": raw_response,
        "iris_payload": iris_payload,
        "iris_result": iris_result,
    }


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

def run_triage(
    input_path: str | Path,
    output_path: str | Path,
    model: str,
    customer_id: int,
    prompt_version: str = "v2",
    classification_id: int | None = None,
    limit: int | None = None,
    create_cases: bool = True,
    temperature: float = 0.1,
    seed: int | None = None,
    think: bool | None = None,
    arm: str | None = None,
):
    global DEFAULT_MODEL
    DEFAULT_MODEL = model

    if prompt_version not in SYSTEM_PROMPTS:
        raise ValueError(
            f"Unknown prompt_version {prompt_version!r}. "
            f"Available: {sorted(SYSTEM_PROMPTS)}"
        )
    system_prompt = SYSTEM_PROMPTS[prompt_version]
    prompt_sha256 = PROMPT_SHA256.get(prompt_version)
    if arm is None:
        arm = prompt_version

    input_path = Path(input_path)
    output_path = Path(output_path)

    print(f"Model:    {model}")
    print(f"Arm:      {arm}")
    print(f"Prompt:   {prompt_version}  (sha256={prompt_sha256})")
    print(f"Think:    {think}")
    print(f"Input:    {input_path}")
    print(f"Output:   {output_path}")
    print(f"Mode:     {VIEW_MODE.value}")
    print(f"Temp:     {temperature}")
    print(f"Seed:     {seed}")
    print(f"IRIS:     {IRIS_URL}")
    print(f"Cases:    {'enabled' if create_cases else 'disabled'}")
    print(f"Customer: {customer_id}")
    if classification_id is not None:
        print(f"Classification ID: {classification_id}")
    if limit:
        print(f"Limit:    {limit} alerts")
    print()

    alerts = load_alerts(input_path)
    if limit:
        alerts = alerts[:limit]

    # Frequency enrichment for FULL is computed over the alerts that actually
    # reach the model, so this must run AFTER the --limit slice above.
    batch_stats = compute_batch_stats(alerts)

    total = len(alerts)
    results = []
    flagged = 0
    cases_created = 0

    for i, alert in enumerate(alerts, 1):
        alert_id = alert.get("alert_id", f"row-{i}")
        rule_desc = (alert.get("rule") or {}).get("description", "")
        print(f"[{i}/{total}] {alert_id} — {rule_desc[:60]}", end=" ... ", flush=True)

        payload = build_agent_payload(alert, VIEW_MODE, batch_stats=batch_stats)
        payload_json = payload_to_json(payload)

        t0 = time.monotonic()
        try:
            raw = call_ollama(payload_json, model, system_prompt,
                              temperature=temperature, seed=seed, think=think)
        except Exception as exc:
            print(f"OLLAMA ERROR ({exc})")
            results.append(
                build_result(
                    alert=alert,
                    payload=payload,
                    triage=None,
                    raw_response=f"CALL_ERROR: {exc}",
                    model=model,
                    prompt_version=prompt_version,
                    duration_ms=0,
                    iris_attempted=False,
                    iris_payload=None,
                    iris_result=None,
                    arm=arm,
                    seed=seed,
                    temperature=temperature,
                    think=think,
                    prompt_sha256=prompt_sha256,
                )
            )
            flagged += 1
            continue

        duration_ms = int((time.monotonic() - t0) * 1000)
        triage, raw_flagged = parse_triage_response(raw)

        iris_attempted = False
        iris_payload = None
        iris_result = None
        result = build_result(
            alert=alert,
            payload=payload,
            triage=triage,
            raw_response=raw_flagged,
            model=model,
            prompt_version=prompt_version,
            duration_ms=duration_ms,
            iris_attempted=False,
            iris_payload=None,
            iris_result=None,
            arm=arm,
            seed=seed,
            temperature=temperature,
            think=think,
            prompt_sha256=prompt_sha256,
        )

        if triage:
            severity = triage.get("severity", "?")
            fp_score = triage.get("false_positive_score", "?")
            action = (triage.get("recommended_action") or {}).get("type", "?")

            if create_cases and should_create_case(triage):
                iris_attempted = True
                try:
                    iris_result = report_to_iris(
                        result,
                        raw_alert=alert,
                        customer_id=customer_id,
                        classification_id=classification_id,
                    )
                    iris_payload = iris_result.get("planned")
                    if iris_result.get("status") in {"success", "partial"}:
                        cases_created += 1
                        outcome = "CASE CREATED" if iris_result.get("status") == "success" else "CASE CREATED (PARTIAL)"
                        print(f"{severity} | FP:{fp_score} | {action} | {outcome} | {duration_ms}ms")
                    else:
                        print(f"{severity} | FP:{fp_score} | {action} | CASE ERROR | {duration_ms}ms")
                except Exception as exc:
                    iris_result = {"status": "error", "message": str(exc)}
                    print(f"{severity} | FP:{fp_score} | {action} | IRIS ERROR ({exc}) | {duration_ms}ms")
            else:
                print(f"{severity} | FP:{fp_score} | {action} | NO CASE | {duration_ms}ms")
        else:
            print(f"PARSE FAILED | {duration_ms}ms")
            flagged += 1

        result["meta"]["iris_attempted"] = iris_attempted
        result["iris_payload"] = iris_payload
        result["iris_result"] = iris_result
        results.append(result)

        time.sleep(DELAY_BETWEEN_ALERTS)

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(results, f, default=str, indent=2)

    print()
    print(f"Done. {total} alerts triaged, {flagged} flagged, {cases_created} cases created.")
    print(f"Prompt version: {prompt_version}")
    print(f"Results saved to {output_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Triage Wazuh alerts with Ollama and create DFIR-IRIS cases.")
    parser.add_argument("input", help="Path to alerts_normalized_full.json")
    parser.add_argument("output", help="Path to save triage results JSON")
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Ollama model name")
    parser.add_argument(
        "--prompt-version",
        default="v2",
        choices=sorted(SYSTEM_PROMPTS),
        help="System prompt version to use. v1 = baseline, v2 = structured (reason-first, signature-skeptical).",
    )
    parser.add_argument("--limit", type=int, default=None, help="Only triage the first N alerts")
    parser.add_argument("--mode", default="STANDARD", choices=["MINIMAL", "STANDARD", "FULL"], help="Agent view mode")
    parser.add_argument("--temperature", type=float, default=0.1,
                        help="Sampling temperature passed to Ollama (use >0 for replicate runs)")
    parser.add_argument("--seed", type=int, default=None,
                        help="Sampling seed passed to Ollama (for replicate reproducibility)")
    parser.add_argument("--no-think", action="store_true",
                        help="Send think=false to Ollama and strip <think> blocks (prompt-ablation regime).")
    parser.add_argument("--arm", default=None,
                        help="Experiment arm label recorded in meta (defaults to --prompt-version).")
    parser.add_argument("--customer-id", type=int, required=True, help="DFIR-IRIS customer ID")
    parser.add_argument("--classification-id", type=int, default=None, help="Optional DFIR-IRIS classification ID")
    parser.add_argument("--no-case-create", action="store_true", help="Do triage only, do not create IRIS cases")
    args = parser.parse_args()

    VIEW_MODE = ViewConfig[args.mode]

    run_triage(
        input_path=args.input,
        output_path=args.output,
        model=args.model,
        customer_id=args.customer_id,
        prompt_version=args.prompt_version,
        classification_id=args.classification_id,
        limit=args.limit,
        create_cases=not args.no_case_create,
        temperature=args.temperature,
        seed=args.seed,
        think=False if args.no_think else None,
        arm=args.arm,
    )