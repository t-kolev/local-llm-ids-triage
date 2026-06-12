from __future__ import annotations

import argparse
import json
import os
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

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/chat")
DEFAULT_MODEL = os.environ.get("OLLAMA_MODEL", "qwen3:4b")
DELAY_BETWEEN_ALERTS = 0.1

IRIS_URL = os.environ.get("IRIS_URL", "https://localhost:443")
IRIS_API_KEY = os.environ.get("IRIS_API_KEY", "")
IRIS_VERIFY_TLS = os.environ.get("IRIS_VERIFY_TLS", "false").lower() == "true"

VIEW_MODE = ViewConfig.STANDARD


# ─────────────────────────────────────────────
# SYSTEM PROMPT
# ─────────────────────────────────────────────

# The JSON object spelled out below is the triage output schema used
# throughout the thesis (severity, false_positive_score,
# case_should_be_created, recommended_action, ...).
SYSTEM_PROMPT = """You are a senior SOC analyst triaging security alerts.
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


# ─────────────────────────────────────────────
# OLLAMA
# ─────────────────────────────────────────────

def call_ollama(payload_json: str, model: str) -> str:
    body = {
        "model": model,
        "stream": False,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Triage this alert:\n\n{payload_json}"},
        ],
        "options": {
            # Default for the live/IRIS path; the thesis experiments run at
            # T=0.3 via triage_ablation_prompts.py — low but non-zero so that
            # replicate seeds expose real run-to-run variability.
            "temperature": 0.1,
        },
    }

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
    # Markdown fences are stripped, but malformed JSON is deliberately NOT
    # auto-repaired: parse failures are recorded as-is because output validity
    # is itself a measured outcome.
    text = raw.strip()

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
    duration_ms: int,
    iris_attempted: bool,
    iris_payload: dict | None,
    iris_result: dict | None,
) -> dict:
    return {
        "meta": {
            "alert_id": alert.get("alert_id"),
            "timestamp": alert.get("timestamp"),
            "model": model,
            "view_mode": VIEW_MODE.value,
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
    classification_id: int | None = None,
    limit: int | None = None,
    create_cases: bool = True,
):
    global DEFAULT_MODEL
    DEFAULT_MODEL = model

    input_path = Path(input_path)
    output_path = Path(output_path)

    print(f"Model:  {model}")
    print(f"Input:  {input_path}")
    print(f"Output: {output_path}")
    print(f"Mode:   {VIEW_MODE.value}")
    print(f"IRIS:   {IRIS_URL}")
    print(f"Cases:  {'enabled' if create_cases else 'disabled'}")
    print(f"Customer ID: {customer_id}")
    if classification_id is not None:
        print(f"Classification ID: {classification_id}")
    if limit:
        print(f"Limit:  {limit} alerts")
    print()

    alerts = load_alerts(input_path)
    if limit:
        alerts = alerts[:limit]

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
            raw = call_ollama(payload_json, model)
        except Exception as exc:
            print(f"OLLAMA ERROR ({exc})")
            results.append(
                build_result(
                    alert=alert,
                    payload=payload,
                    triage=None,
                    raw_response=f"CALL_ERROR: {exc}",
                    model=model,
                    duration_ms=0,
                    iris_attempted=False,
                    iris_payload=None,
                    iris_result=None,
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
            duration_ms=duration_ms,
            iris_attempted=False,
            iris_payload=None,
            iris_result=None,
        )

        if triage:
            severity = triage.get("severity", "?")
            fp_score = triage.get("false_positive_score", "?")
            action = (triage.get("recommended_action") or {}).get("type", "?")

            # The deterministic policy gate decides case creation; it can
            # override the model's own case_should_be_created flag.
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
    print(f"Results saved to {output_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Triage Wazuh alerts with Ollama and create DFIR-IRIS cases.")
    parser.add_argument("input", help="Path to alerts_normalized_full.json")
    parser.add_argument("output", help="Path to save triage results JSON")
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Ollama model name")
    parser.add_argument("--limit", type=int, default=None, help="Only triage the first N alerts")
    parser.add_argument("--mode", default="STANDARD", choices=["MINIMAL", "STANDARD", "FULL"], help="Agent view mode")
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
        classification_id=args.classification_id,
        limit=args.limit,
        create_cases=not args.no_case_create,
    )