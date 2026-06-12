"""
iris_reporter.py
----------------
Create a DFIR-IRIS case bundle from a triage result.

The integration is structured so the IRIS case is immediately useful to a SOC
analyst:
  - concise case summary in the overview
  - analyst notes with triage rationale and technical context
  - extracted IOCs
  - affected assets
  - timeline events linked to IOCs/assets for the graph
  - default analyst tasks
  - evidence metadata for the alert + triage bundle
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from dotenv import load_dotenv


load_dotenv()


IRIS_URL = os.getenv("IRIS_URL", "https://localhost:443")
IRIS_API_KEY = os.getenv("IRIS_API_KEY", "YOUR_API_KEY_HERE")
IRIS_VERIFY_TLS = os.getenv("IRIS_VERIFY_TLS", "false").lower() == "true"

DEFAULT_CLASSIFICATION_ID = 1
DEFAULT_EVIDENCE_TYPE_ID = os.getenv("IRIS_EVIDENCE_TYPE_ID")
DEFAULT_EVENT_CATEGORY_ID = os.getenv("IRIS_EVENT_CATEGORY_ID")

SEVERITY_MAP: dict[str, int] = {
    "Critical": 6,
    "High": 5,
    "Medium": 4,
    "Low": 3,
    "Informational": 2,
}

SEVERITY_COLORS: dict[str, str] = {
    "Critical": "#C0392B99",
    "High": "#E74C3C99",
    "Medium": "#F39C1299",
    "Low": "#3498DB99",
    "Informational": "#95A5A699",
}

EMAIL_RE = re.compile(r"<?([A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,})>?", re.IGNORECASE)
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _ssl_context() -> ssl.SSLContext | None:
    if IRIS_VERIFY_TLS:
        return None

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _parse_int_list(value: str | None) -> list[int]:
    if not value:
        return []

    items = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            items.append(int(part))
        except ValueError:
            continue
    return items


DEFAULT_TASK_ASSIGNEE_IDS = _parse_int_list(os.getenv("IRIS_TASK_ASSIGNEE_IDS"))


def _response_data(payload: Any) -> Any:
    if isinstance(payload, dict) and "data" in payload:
        return payload["data"]
    return payload


def _extract_id(payload: Any, *keys: str) -> int | None:
    if isinstance(payload, dict):
        for key in keys:
            value = payload.get(key)
            if isinstance(value, int):
                return value
        data = payload.get("data")
        if isinstance(data, dict):
            for key in keys:
                value = data.get(key)
                if isinstance(value, int):
                    return value
    return None


def _as_markdown_list(items: list[str]) -> str:
    if not items:
        return "- None"
    return "\n".join(f"- {item}" for item in items)


def _safe_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, default=str, ensure_ascii=True)


def _normalize_tags(*tag_groups: Any) -> str:
    tags: list[str] = []
    seen: set[str] = set()

    for group in tag_groups:
        if isinstance(group, str):
            candidates = [group]
        elif isinstance(group, list):
            candidates = group
        else:
            continue

        for raw in candidates:
            if not isinstance(raw, str):
                continue
            value = raw.strip().lower().replace(" ", "-")
            if not value:
                continue
            if value in seen:
                continue
            seen.add(value)
            tags.append(value)

    return ",".join(tags[:10])


def _strip_email(value: str | None) -> str | None:
    if not value:
        return None
    match = EMAIL_RE.search(value.strip())
    return match.group(1).lower() if match else None


def _looks_like_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _looks_like_domain(value: str | None) -> bool:
    if not value or "@" in value or "/" in value or ":" in value:
        return False
    return "." in value and " " not in value


def _hex_hash_type(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.strip()
    if not HEX_RE.fullmatch(cleaned):
        return None
    size = len(cleaned)
    if size == 32:
        return "md5"
    if size == 40:
        return "sha1"
    if size == 64:
        return "sha256"
    return None


def _parse_dt(value: str | None) -> datetime:
    if value:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            try:
                return datetime.fromisoformat(value.replace(" ", "T", 1))
            except ValueError:
                pass
    return datetime.now(timezone.utc)


def _event_datetime(value: str | None) -> tuple[str, str]:
    dt = _parse_dt(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    event_date = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
    event_tz = dt.strftime("%z")
    event_tz = f"{event_tz[:3]}:{event_tz[3:]}" if event_tz else "+00:00"
    return event_date, event_tz


def _truncate(value: str, limit: int) -> str:
    value = value.strip()
    if len(value) <= limit:
        return value
    return value[: limit - 1].rstrip() + "…"


def _clean_rule_description(value: str | None) -> str:
    if not value:
        return "Security alert"

    cleaned = " ".join(value.split())
    for prefix in ("Suricata: Alert - ", "Alert - "):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix):].strip()
            break

    return cleaned or "Security alert"


def _observed_subject(result: dict, raw_alert: dict | None) -> str | None:
    summary = result.get("alert_summary") or {}
    raw_alert = raw_alert or {}
    agent = raw_alert.get("agent") or {}
    user_activity = raw_alert.get("user_activity") or {}
    http = raw_alert.get("http") or {}

    for candidate in (
        agent.get("name"),
        user_activity.get("predecoder_hostname"),
        http.get("hostname"),
        summary.get("dest_ip"),
        summary.get("src_ip"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return None


def _derived_case_tags(result: dict, raw_alert: dict | None, *extra_groups: Any) -> str:
    summary = result.get("alert_summary") or {}
    raw_alert = raw_alert or {}
    network = raw_alert.get("network") or {}
    rule = raw_alert.get("rule") or {}

    base_tags: list[str] = ["suricata", "wazuh", "ai-triage"]
    proto = (
        summary.get("app_proto")
        or summary.get("proto")
        or network.get("app_proto")
        or network.get("proto")
    )
    if isinstance(proto, str) and proto.strip() and proto.strip().lower() != "unknown":
        base_tags.append(proto)

    groups = rule.get("groups")
    if isinstance(groups, list):
        for group in groups:
            if isinstance(group, str):
                base_tags.append(group)

    return _normalize_tags(base_tags, *extra_groups)


def _case_name(result: dict, raw_alert: dict | None) -> str:
    summary = result.get("alert_summary") or {}
    meta = result.get("meta") or {}

    rule = _clean_rule_description(summary.get("rule_description"))
    subject = _observed_subject(result, raw_alert)
    if subject:
        return _truncate(f"{rule} - {subject}", 120)

    fallback = meta.get("alert_id") or "security-alert"
    return _truncate(f"{rule} - {fallback}", 120)


def _build_case_summary(result: dict, raw_alert: dict | None) -> str:
    triage = result.get("triage") or {}
    summary = result.get("alert_summary") or {}
    meta = result.get("meta") or {}
    agent = (raw_alert or {}).get("agent") or {}

    action = triage.get("recommended_action") or {}
    case_summary = triage.get("case_summary") or triage.get("threat_narrative") or "No summary provided."
    reasoning = triage.get("reasoning") or "No analyst reasoning provided."
    scope = [
        f"Alert ID: {meta.get('alert_id', 'N/A')}",
        f"Rule: {summary.get('rule_description', 'N/A')}",
        f"Protocol: {(summary.get('app_proto') or 'unknown').upper()}",
        f"Flow: {summary.get('src_ip', 'N/A')}:{summary.get('src_port', 'N/A')} -> {summary.get('dest_ip', 'N/A')}:{summary.get('dest_port', 'N/A')}",
        f"Observed by: {agent.get('name', 'N/A')} ({agent.get('ip', 'N/A')})",
        f"Timestamp: {meta.get('timestamp', 'N/A')}",
    ]

    return "\n".join(
        [
            "## What Happened",
            case_summary,
            "",
            "## Why It Matters",
            reasoning,
            "",
            "## Scope",
            _as_markdown_list(scope),
            "",
            "## Next Step",
            f"**{action.get('type', 'Investigate')}** - {action.get('detail', 'Review the alert context and validate disposition.')}",
        ]
    )


def _build_triage_note(result: dict) -> dict[str, str]:
    triage = result.get("triage") or {}
    summary = result.get("alert_summary") or {}
    meta = result.get("meta") or {}
    action = triage.get("recommended_action") or {}

    content = f"""## AI Triage Report

| Field | Value |
|---|---|
| Severity | {triage.get('severity', 'N/A')} |
| Confidence | {triage.get('confidence', 'N/A')} |
| False Positive Score | {triage.get('false_positive_score', 'N/A')} / 100 |
| Action | {action.get('type', 'N/A')} |
| Model | {meta.get('model', 'N/A')} |
| Triaged At | {meta.get('triaged_at', 'N/A')} |
| Duration | {meta.get('duration_ms', 'N/A')} ms |

### Threat Narrative
{triage.get('threat_narrative', 'N/A')}

### Recommended Action
**{action.get('type', 'N/A')}** - {action.get('detail', 'N/A')}

### Analyst Reasoning
{triage.get('reasoning', 'N/A')}

### Alert Overview
| Field | Value |
|---|---|
| Alert ID | {meta.get('alert_id', 'N/A')} |
| Rule | {summary.get('rule_description', 'N/A')} |
| Rule Level | {summary.get('rule_level', 'N/A')} |
| IDS Signature | {summary.get('ids_signature', 'N/A')} |
| Protocol | {summary.get('app_proto', 'N/A')} |
| Source | {summary.get('src_ip', 'N/A')}:{summary.get('src_port', 'N/A')} |
| Destination | {summary.get('dest_ip', 'N/A')}:{summary.get('dest_port', 'N/A')} |
"""

    return {
        "title": f"AI Triage - {triage.get('severity', '?')} - {meta.get('alert_id', 'alert')}",
        "content": content,
    }


def _build_context_note(result: dict, raw_alert: dict | None) -> dict[str, str]:
    raw_alert = raw_alert or {}
    agent = raw_alert.get("agent") or {}
    network = raw_alert.get("network") or {}
    ids_alert = raw_alert.get("ids_alert") or {}
    protocol_sections: list[str] = []

    for section_name in ("smtp", "http", "email", "tls", "smb", "user_activity"):
        section = raw_alert.get(section_name)
        if not isinstance(section, dict) or not section:
            continue
        body = _safe_json(section)
        protocol_sections.append(f"### {section_name.upper()}\n```json\n{body}\n```")

    if not protocol_sections:
        protocol_sections.append("### Protocol Context\nNo protocol-specific enrichment fields were available.")

    content = "\n".join(
        [
            "## Observation Context",
            "",
            "### Sensor / Agent",
            f"- Name: {agent.get('name', 'N/A')}",
            f"- Agent ID: {agent.get('id', 'N/A')}",
            f"- IP: {agent.get('ip', 'N/A')}",
            "",
            "### Network",
            f"- Protocol: {network.get('proto', 'N/A')}",
            f"- App Protocol: {network.get('app_proto', 'N/A')}",
            f"- Source: {network.get('src_ip', 'N/A')}:{network.get('src_port', 'N/A')}",
            f"- Destination: {network.get('dest_ip', 'N/A')}:{network.get('dest_port', 'N/A')}",
            f"- Flow ID: {network.get('flow_id', 'N/A')}",
            f"- Flow Start: {(network.get('flow') or {}).get('start', 'N/A')}",
            "",
            "### IDS Metadata",
            f"- Signature: {ids_alert.get('signature', 'N/A')}",
            f"- Category: {ids_alert.get('category', 'N/A')}",
            f"- Action: {ids_alert.get('action', 'N/A')}",
            f"- Severity: {ids_alert.get('severity', 'N/A')}",
            "",
            *protocol_sections,
        ]
    )

    return {
        "title": "Alert Context",
        "content": content,
    }


def _collect_iocs(result: dict, raw_alert: dict | None) -> list[dict[str, Any]]:
    summary = result.get("alert_summary") or {}
    triage = result.get("triage") or {}
    raw_alert = raw_alert or {}
    tags = _derived_case_tags(result, raw_alert, ["automated"])

    items: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: str | None, description: str) -> None:
        if not value:
            return
        normalized = value.strip()
        key = (kind, normalized.lower())
        if key in seen:
            return
        seen.add(key)
        items.append(
            {
                "kind": kind,
                "value": normalized,
                "description": description,
                "tags": tags,
            }
        )

    src_ip = summary.get("src_ip")
    dest_ip = summary.get("dest_ip")
    proto = (summary.get("app_proto") or "unknown").upper()
    fp_score = triage.get("false_positive_score", 50)

    if _looks_like_ip(src_ip):
        add("ip", src_ip, f"Source IP observed in {proto} alert (FP score: {fp_score}).")
    if _looks_like_ip(dest_ip):
        add("ip", dest_ip, f"Destination IP observed in {proto} alert (FP score: {fp_score}).")

    http = raw_alert.get("http") or {}
    hostname = http.get("hostname")
    if _looks_like_domain(hostname):
        add("domain", hostname, "HTTP host observed in the alert context.")

    url_path = http.get("url")
    if hostname and url_path:
        scheme = "https" if str(summary.get("dest_port")) == "443" else "http"
        add("url", f"{scheme}://{hostname}{url_path}", "HTTP request target reconstructed from hostname and URL path.")

    email = raw_alert.get("email") or {}
    smtp = raw_alert.get("smtp") or {}
    for value, description in [
        (_strip_email(email.get("from_addr")), "Email sender extracted from alert data."),
        (_strip_email(smtp.get("mail_from")), "SMTP envelope sender extracted from alert data."),
    ]:
        add("email", value, description)

    for recipient in email.get("to_addrs") or []:
        add("email", _strip_email(recipient), "Email recipient extracted from alert data.")
    for recipient in smtp.get("rcpt_to") or []:
        add("email", _strip_email(recipient), "SMTP recipient extracted from alert data.")

    tls = raw_alert.get("tls") or {}
    for field_name, description in [
        ("ja3_hash", "JA3 client fingerprint captured in TLS metadata."),
        ("ja3s_hash", "JA3S server fingerprint captured in TLS metadata."),
        ("fingerprint", "TLS certificate fingerprint captured in alert metadata."),
    ]:
        hash_value = tls.get(field_name)
        hash_kind = _hex_hash_type(hash_value)
        if hash_kind:
            add(hash_kind, hash_value, description)

    return items


def _collect_assets(result: dict, raw_alert: dict | None) -> list[dict[str, Any]]:
    raw_alert = raw_alert or {}
    agent = raw_alert.get("agent") or {}
    user_activity = raw_alert.get("user_activity") or {}
    tags = _derived_case_tags(result, raw_alert, ["observed-asset"])

    assets: list[dict[str, Any]] = []
    seen: set[tuple[str, str | None]] = set()

    def add(name: str | None, ip: str | None, domain: str | None, description: str, info: str, type_candidates: list[str]) -> None:
        if not name and not ip and not domain:
            return
        key = ((name or "").lower(), ip or domain)
        if key in seen:
            return
        seen.add(key)
        assets.append(
            {
                "name": name or domain or ip or "Observed asset",
                "ip": ip,
                "domain": domain,
                "description": description,
                "info": info,
                "tags": tags,
                "type_candidates": type_candidates,
            }
        )

    add(
        name=agent.get("name"),
        ip=agent.get("ip"),
        domain=None,
        description="Monitored endpoint / Wazuh agent that produced or forwarded the alert context.",
        info=f"Agent ID: {agent.get('id', 'N/A')}",
        type_candidates=["Server", "Linux - Server", "Windows - Server", "Workstation", "Computer"],
    )

    hostname = user_activity.get("predecoder_hostname")
    if hostname and hostname != agent.get("name"):
        add(
            name=hostname,
            ip=agent.get("ip"),
            domain=None,
            description="Host referenced in the local activity record tied to the alert stream.",
            info=f"Program: {user_activity.get('predecoder_program', 'N/A')}",
            type_candidates=["Linux - Server", "Server", "Workstation", "Computer"],
        )

    http = raw_alert.get("http") or {}
    if _looks_like_domain(http.get("hostname")):
        add(
            name=http.get("hostname"),
            ip=None,
            domain=http.get("hostname"),
            description="Application hostname referenced in HTTP telemetry linked to this alert.",
            info=f"HTTP method: {http.get('method', 'N/A')}",
            type_candidates=["Web Server", "Server", "Linux - Server", "Windows - Server"],
        )

    return assets


def _build_tasks(result: dict) -> list[dict[str, str]]:
    triage = result.get("triage") or {}
    summary = result.get("alert_summary") or {}
    action = triage.get("recommended_action") or {}
    proto = (summary.get("app_proto") or "unknown").upper()
    tags = _derived_case_tags(result, None, ["triage-task"])

    base = [
        {
            "title": f"Validate {proto} alert context",
            "description": (
                f"Review the underlying {proto} session, confirm whether the rule "
                "matches legitimate activity, and identify the impacted asset or service."
            ),
            "tags": tags,
        },
        {
            "title": "Record disposition and next action",
            "description": (
                f"Document whether the alert is malicious, benign, or inconclusive. "
                f"Current AI recommendation: {action.get('type', 'Investigate')} - {action.get('detail', 'N/A')}"
            ),
            "tags": tags,
        },
    ]

    action_type = action.get("type")
    if action_type == "Immediate":
        base.insert(
            1,
            {
                "title": "Start containment / escalation",
                "description": "Escalate to the incident owner, validate containment scope, and confirm that urgent response actions are initiated.",
                "tags": tags,
            },
        )
    elif action_type == "Monitor":
        base.insert(
            1,
            {
                "title": "Watch for recurrence",
                "description": "Track related alerts over the next review window and determine whether tuning or escalation is required.",
                "tags": tags,
            },
        )
    elif action_type == "Close":
        base.insert(
            1,
            {
                "title": "Tune false-positive handling",
                "description": "Capture the false-positive rationale and review whether the detection content should be tuned or suppressed.",
                "tags": tags,
            },
        )
    else:
        base.insert(
            1,
            {
                "title": "Enrich related indicators",
                "description": "Check the source, destination, and protocol-specific indicators against internal history and available threat intel.",
                "tags": tags,
            },
        )

    return base[:3]


def _build_events(result: dict, raw_alert: dict | None) -> list[dict[str, Any]]:
    triage = result.get("triage") or {}
    summary = result.get("alert_summary") or {}
    meta = result.get("meta") or {}
    raw_alert = raw_alert or {}

    alert_ts = raw_alert.get("event_timestamp") or meta.get("timestamp")
    triaged_at = meta.get("triaged_at")
    alert_date, alert_tz = _event_datetime(alert_ts)
    triage_date, triage_tz = _event_datetime(triaged_at)
    severity = triage.get("severity", "Medium")
    tags = _derived_case_tags(result, raw_alert, ["timeline"])

    proto = (summary.get("app_proto") or "unknown").upper()
    flow = f"{summary.get('src_ip', 'N/A')}:{summary.get('src_port', 'N/A')} -> {summary.get('dest_ip', 'N/A')}:{summary.get('dest_port', 'N/A')}"

    return [
        {
            "title": f"Alert observed: {summary.get('rule_description', 'Security alert')}",
            "description": (
                f"{proto} alert observed on flow {flow}. Signature: "
                f"{summary.get('ids_signature', 'N/A')}."
            ),
            "date": alert_date,
            "tz": alert_tz,
            "source": "Wazuh / Suricata",
            "raw": _safe_json(
                {
                    "alert_id": meta.get("alert_id"),
                    "timestamp": alert_ts,
                    "rule": summary.get("rule_description"),
                    "signature": summary.get("ids_signature"),
                    "flow": flow,
                }
            ),
            "tags": tags,
            "in_summary": True,
            "in_graph": True,
            "sync_iocs_assets": True,
            "color": SEVERITY_COLORS.get(severity, SEVERITY_COLORS["Medium"]),
        },
        {
            "title": f"AI triage completed: {severity}",
            "description": (
                f"AI triage assessed this alert as {severity} with action "
                f"{(triage.get('recommended_action') or {}).get('type', 'Investigate')}."
            ),
            "date": triage_date,
            "tz": triage_tz,
            "source": "AI triage pipeline",
            "raw": _safe_json(
                {
                    "severity": triage.get("severity"),
                    "confidence": triage.get("confidence"),
                    "false_positive_score": triage.get("false_positive_score"),
                    "recommended_action": triage.get("recommended_action"),
                    "reasoning": triage.get("reasoning"),
                }
            ),
            "tags": tags,
            "in_summary": False,
            "in_graph": True,
            "sync_iocs_assets": True,
            "color": "#2C3E5099",
        },
    ]


def _build_evidence(result: dict, raw_alert: dict | None) -> dict[str, Any]:
    meta = result.get("meta") or {}
    alert_id = meta.get("alert_id", "unknown-alert")
    created_at = meta.get("triaged_at") or meta.get("timestamp")

    payload = {
        "alert": raw_alert or result.get("alert_summary") or {},
        "triage": result.get("triage") or {},
        "payload_sent": result.get("payload_sent") or {},
        "meta": meta,
    }
    content = _safe_json(payload)
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest().upper()

    return {
        "filename": f"alert-{alert_id}-triage.json",
        "content": content,
        "file_hash": digest,
        "file_size": len(content.encode("utf-8")),
        "file_description": "Structured alert + AI triage snapshot used to create this IRIS case.",
        "start_date": _parse_dt(created_at).strftime("%Y-%m-%dT%H:%M:%S"),
        "end_date": _parse_dt(created_at).strftime("%Y-%m-%dT%H:%M:%S"),
        "type_id": int(DEFAULT_EVIDENCE_TYPE_ID) if DEFAULT_EVIDENCE_TYPE_ID else None,
    }


def _build_case_plan(
    result: dict,
    raw_alert: dict | None,
    customer_id: int,
    classification_id: int | None,
) -> dict[str, Any]:
    triage = result.get("triage") or {}
    case_tags = _derived_case_tags(result, raw_alert)

    return {
        "case": {
            "case_soc_id": str((result.get("meta") or {}).get("alert_id", "")),
            "case_customer": customer_id,
            "case_name": _case_name(result, raw_alert),
            "case_description": _build_case_summary(result, raw_alert),
            "classification_id": classification_id,
            "case_tags": case_tags,
            "severity_name": triage.get("severity", "Medium"),
            "severity_id": SEVERITY_MAP.get(triage.get("severity", "Medium")),
        },
        "notes": [
            _build_triage_note(result),
            _build_context_note(result, raw_alert),
        ],
        "iocs": _collect_iocs(result, raw_alert),
        "assets": _collect_assets(result, raw_alert),
        "tasks": _build_tasks(result),
        "events": _build_events(result, raw_alert),
        "evidence": _build_evidence(result, raw_alert),
    }


def _plan_preview(plan: dict[str, Any]) -> dict[str, Any]:
    return {
        "case": plan["case"],
        "notes": [note["title"] for note in plan["notes"]],
        "iocs": [{"kind": item["kind"], "value": item["value"]} for item in plan["iocs"]],
        "assets": [{"name": item["name"], "ip": item["ip"], "domain": item["domain"]} for item in plan["assets"]],
        "tasks": [task["title"] for task in plan["tasks"]],
        "events": [event["title"] for event in plan["events"]],
        "evidence": {"filename": plan["evidence"]["filename"], "file_hash": plan["evidence"]["file_hash"]},
    }


class IRISClient:
    def __init__(self, base_url: str, api_key: str) -> None:
        if not api_key or api_key == "YOUR_API_KEY_HERE":
            raise RuntimeError("IRIS_API_KEY is empty")

        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.context = _ssl_context()
        self._lookup_cache: dict[tuple[int, tuple[str, ...]], list[dict[str, Any]]] = {}
        self._note_directories: dict[int, int] = {}

    def _request_json(
        self,
        method: str,
        endpoint: str,
        *,
        body: dict[str, Any] | None = None,
        query: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{endpoint}"
        if query:
            separator = "&" if "?" in url else "?"
            url = f"{url}{separator}{urllib.parse.urlencode(query, doseq=True)}"

        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {self.api_key}"}
        if data is not None:
            headers["Content-Type"] = "application/json"

        request = urllib.request.Request(url, data=data, headers=headers, method=method)

        try:
            with urllib.request.urlopen(request, timeout=60, context=self.context) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            body_text = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"IRIS HTTP {exc.code} on {endpoint}: {body_text}") from exc
        except Exception as exc:
            raise RuntimeError(f"IRIS request failed ({endpoint}): {exc}") from exc

    def get(self, endpoint: str, *, query: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._request_json("GET", endpoint, query=query)

    def post(
        self,
        endpoint: str,
        body: dict[str, Any],
        *,
        query: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._request_json("POST", endpoint, body=body, query=query)

    def put(
        self,
        endpoint: str,
        body: dict[str, Any],
        *,
        query: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._request_json("PUT", endpoint, body=body, query=query)

    def create_case(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        request_payload = {
            "case_soc_id": payload["case_soc_id"],
            "case_customer": payload["case_customer"],
            "case_name": payload["case_name"],
            "case_description": payload["case_description"],
        }
        if payload.get("classification_id") is not None:
            request_payload["classification_id"] = payload["classification_id"]
        if payload.get("case_tags"):
            request_payload["case_tags"] = payload["case_tags"]

        response = self.post("/manage/cases/add", request_payload)
        case_id = _extract_id(response, "case_id", "id", "cid")
        if case_id is None:
            raise RuntimeError(f"Unable to extract case_id from IRIS response: {response}")
        return case_id, response

    def update_case(self, case_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        update_payload: dict[str, Any] = {}

        if payload.get("case_customer") is not None:
            update_payload["case_customer"] = payload["case_customer"]
        if payload.get("classification_id") is not None:
            update_payload["classification_id"] = payload["classification_id"]
        if payload.get("case_tags"):
            update_payload["case_tags"] = payload["case_tags"]

        severity_name = payload.get("severity_name")
        if severity_name:
            severity_id = _lookup_severity_id(self, case_id, str(severity_name))
            if severity_id is not None:
                update_payload["severity_id"] = severity_id
            elif payload.get("severity_id") is not None:
                update_payload["severity_id"] = payload["severity_id"]
        elif payload.get("severity_id") is not None:
            update_payload["severity_id"] = payload["severity_id"]

        if not update_payload:
            return {}

        return self.post(f"/manage/cases/update/{case_id}", update_payload)

    def _lookup_rows(self, case_id: int, endpoints: tuple[str, ...]) -> list[dict[str, Any]]:
        cache_key = (case_id, endpoints)
        if cache_key in self._lookup_cache:
            return self._lookup_cache[cache_key]

        last_error: Exception | None = None
        for endpoint in endpoints:
            try:
                response = self.get(endpoint, query={"cid": case_id})
                data = _response_data(response)
                if isinstance(data, list):
                    rows = [row for row in data if isinstance(row, dict)]
                    self._lookup_cache[cache_key] = rows
                    return rows
            except Exception as exc:
                last_error = exc
                continue

        if last_error is not None:
            raise last_error
        return []

    def lookup_named_id(
        self,
        case_id: int,
        *,
        endpoints: tuple[str, ...],
        preferred_names: tuple[str, ...],
        name_keys: tuple[str, ...],
        id_keys: tuple[str, ...] = ("id",),
    ) -> int | None:
        rows = self._lookup_rows(case_id, endpoints)
        lowered = [name.casefold() for name in preferred_names]

        def row_name(row: dict[str, Any]) -> str:
            for key in name_keys:
                value = row.get(key)
                if isinstance(value, str):
                    return value
            return ""

        for preferred in lowered:
            for row in rows:
                candidate = row_name(row).casefold()
                if candidate == preferred:
                    for id_key in id_keys:
                        value = row.get(id_key)
                        if isinstance(value, int):
                            return value

        for preferred in lowered:
            for row in rows:
                candidate = row_name(row).casefold()
                if preferred in candidate:
                    for id_key in id_keys:
                        value = row.get(id_key)
                        if isinstance(value, int):
                            return value
        return None

    def ensure_note_directory(self, case_id: int) -> int:
        cached = self._note_directories.get(case_id)
        if cached is not None:
            return cached

        response = self.post(
            "/case/notes/directories/add",
            {
                "name": "AI Triage",
                "cid": case_id,
            },
        )
        directory_id = _extract_id(response, "id", "directory_id", "group_id")
        if directory_id is None:
            raise RuntimeError(f"Unable to extract notes group id from IRIS response: {response}")
        self._note_directories[case_id] = directory_id
        return directory_id

    def add_note(self, case_id: int, title: str, content: str) -> int | None:
        directory_id = self.ensure_note_directory(case_id)
        response = self.post(
            "/case/notes/add",
            {
                "note_title": title,
                "note_content": content,
                "directory_id": directory_id,
            },
            query={"cid": case_id},
        )
        return _extract_id(response, "note_id", "id")

    def add_ioc(self, case_id: int, payload: dict[str, Any]) -> int | None:
        response = self.post("/case/ioc/add", payload, query={"cid": case_id})
        return _extract_id(response, "ioc_id", "id")

    def add_asset(self, case_id: int, payload: dict[str, Any]) -> int | None:
        response = self.post("/case/assets/add", payload, query={"cid": case_id})
        return _extract_id(response, "asset_id", "id")

    def add_task(self, case_id: int, payload: dict[str, Any]) -> int | None:
        response = self.post("/case/tasks/add", payload, query={"cid": case_id})
        return _extract_id(response, "id", "task_id")

    def add_event(self, case_id: int, payload: dict[str, Any]) -> int | None:
        response = self.post("/case/timeline/events/add", payload, query={"cid": case_id})
        return _extract_id(response, "event_id", "id")

    def add_evidence(self, case_id: int, payload: dict[str, Any]) -> int | None:
        response = self.post("/case/evidences/add", payload, query={"cid": case_id})
        return _extract_id(response, "id", "evidence_id")


def _ioc_type_candidates(kind: str) -> tuple[str, ...]:
    mapping = {
        "ip": ("ip", "ipv4", "ipv6"),
        "domain": ("domain", "hostname", "fqdn"),
        "email": ("email", "e-mail"),
        "url": ("url", "uri"),
        "md5": ("md5",),
        "sha1": ("sha1", "sha-1"),
        "sha256": ("sha256", "sha-256"),
    }
    return mapping.get(kind, (kind,))


def _lookup_ioc_type_id(client: IRISClient, case_id: int, kind: str) -> int | None:
    return client.lookup_named_id(
        case_id,
        endpoints=("/manage/ioc-type/list", "/manage/ioc-types/list"),
        preferred_names=_ioc_type_candidates(kind),
        name_keys=("type_name", "name", "ioc_type"),
        id_keys=("type_id", "id", "ioc_type_id"),
    )


def _lookup_asset_type_id(client: IRISClient, case_id: int, candidates: list[str]) -> int | None:
    return client.lookup_named_id(
        case_id,
        endpoints=("/manage/asset-type/list",),
        preferred_names=tuple(candidates),
        name_keys=("asset_name", "name"),
        id_keys=("asset_id", "id"),
    )


def _lookup_analysis_status_id(client: IRISClient, case_id: int) -> int | None:
    return client.lookup_named_id(
        case_id,
        endpoints=("/manage/analysis-status/list",),
        preferred_names=("Unspecified", "To be done", "Started"),
        name_keys=("name", "status_name"),
    )


def _lookup_task_status_id(client: IRISClient, case_id: int) -> int | None:
    return client.lookup_named_id(
        case_id,
        endpoints=("/manage/task-status/list",),
        preferred_names=("To do", "To be done", "Open"),
        name_keys=("status_name", "name"),
    )


def _lookup_tlp_id(client: IRISClient, case_id: int, preferred: str) -> int | None:
    return client.lookup_named_id(
        case_id,
        endpoints=("/manage/tlp/list",),
        preferred_names=(preferred,),
        name_keys=("tlp_name", "name"),
        id_keys=("tlp_id", "id"),
    )


def _lookup_severity_id(client: IRISClient, case_id: int, preferred: str) -> int | None:
    response = client.get("/manage/severities/list")
    data = _response_data(response)
    if not isinstance(data, list):
        return None

    preferred_name = preferred.casefold()
    for item in data:
        if not isinstance(item, dict):
            continue
        name = str(item.get("severity_name") or item.get("name") or "").casefold()
        if name != preferred_name:
            continue
        severity_id = item.get("severity_id") or item.get("id")
        if isinstance(severity_id, int):
            return severity_id
    return None


def _lookup_event_category_id(client: IRISClient, case_id: int) -> int | None:
    if DEFAULT_EVENT_CATEGORY_ID:
        try:
            return int(DEFAULT_EVENT_CATEGORY_ID)
        except ValueError:
            pass

    return client.lookup_named_id(
        case_id,
        endpoints=(
            "/manage/event-category/list",
            "/manage/events-categories/list",
            "/manage/event-categories/list",
        ),
        preferred_names=("Alert", "Investigation", "Other", "Command and Control"),
        name_keys=("category_name", "name"),
        id_keys=("id", "category_id", "event_category_id"),
    )


def report_to_iris(
    result: dict,
    *,
    raw_alert: dict | None = None,
    customer_id: int = 1,
    classification_id: int | None = DEFAULT_CLASSIFICATION_ID,
) -> dict[str, Any]:
    triage = result.get("triage")
    if not triage:
        return {
            "case_id": None,
            "case_url": None,
            "status": "skipped",
            "error": "No parsed triage data - parse_ok was False",
            "errors": [],
            "planned": None,
            "created": {},
        }

    plan = _build_case_plan(result, raw_alert, customer_id, classification_id)
    preview = _plan_preview(plan)

    try:
        client = IRISClient(IRIS_URL, IRIS_API_KEY)
        case_id, _ = client.create_case(plan["case"])

        created: dict[str, Any] = {
            "notes": [],
            "iocs": [],
            "assets": [],
            "tasks": [],
            "events": [],
            "evidence": None,
        }
        errors: list[dict[str, str]] = []

        try:
            client.update_case(case_id, plan["case"])
        except Exception as exc:
            errors.append({"stage": "case-update", "message": str(exc)})

        for note in plan["notes"]:
            try:
                note_id = client.add_note(case_id, note["title"], note["content"])
                created["notes"].append({"id": note_id, "title": note["title"]})
            except Exception as exc:
                errors.append({"stage": "note", "message": str(exc), "title": note["title"]})

        amber_tlp_id = _lookup_tlp_id(client, case_id, "amber") or 2
        red_tlp_id = _lookup_tlp_id(client, case_id, "red") or 1
        fp_score = triage.get("false_positive_score", 50)
        ioc_tlp_id = red_tlp_id if isinstance(fp_score, int) and fp_score < 30 else amber_tlp_id

        for item in plan["iocs"]:
            try:
                ioc_type_id = _lookup_ioc_type_id(client, case_id, item["kind"])
                if ioc_type_id is None:
                    raise RuntimeError(f"No IRIS IOC type matched '{item['kind']}'")
                ioc_id = client.add_ioc(
                    case_id,
                    {
                        "ioc_value": item["value"],
                        "ioc_type_id": ioc_type_id,
                        "ioc_tlp_id": ioc_tlp_id,
                        "ioc_description": item["description"],
                        "ioc_misp": None,
                        "ioc_tags": item["tags"],
                    },
                )
                created["iocs"].append({"id": ioc_id, "kind": item["kind"], "value": item["value"]})
            except Exception as exc:
                errors.append({"stage": "ioc", "message": str(exc), "value": item["value"]})

        analysis_status_id = _lookup_analysis_status_id(client, case_id)
        linked_ioc_ids = [ioc["id"] for ioc in created["iocs"] if isinstance(ioc.get("id"), int)]
        asset_ids: list[int] = []
        for item in plan["assets"]:
            try:
                asset_type_id = _lookup_asset_type_id(client, case_id, item["type_candidates"])
                if asset_type_id is None:
                    raise RuntimeError(f"No IRIS asset type matched candidates {item['type_candidates']}")
                asset_payload = {
                    "asset_type_id": asset_type_id,
                    "asset_name": item["name"],
                    "asset_description": item["description"],
                    "asset_info": item["info"],
                    "asset_tags": item["tags"],
                }
                if item.get("ip"):
                    asset_payload["asset_ip"] = item["ip"]
                if item.get("domain"):
                    asset_payload["asset_domain"] = item["domain"]
                if analysis_status_id is not None:
                    asset_payload["analysis_status_id"] = analysis_status_id
                if linked_ioc_ids:
                    asset_payload["ioc_links"] = linked_ioc_ids
                asset_id = client.add_asset(case_id, asset_payload)
                if isinstance(asset_id, int):
                    asset_ids.append(asset_id)
                created["assets"].append({"id": asset_id, "name": item["name"]})
            except Exception as exc:
                errors.append({"stage": "asset", "message": str(exc), "name": item["name"]})

        task_status_id = _lookup_task_status_id(client, case_id) or 1
        task_assignees = DEFAULT_TASK_ASSIGNEE_IDS
        for item in plan["tasks"]:
            try:
                task_id = client.add_task(
                    case_id,
                    {
                        "task_title": item["title"],
                        "task_description": item["description"],
                        "task_tags": item["tags"],
                        "task_status_id": task_status_id,
                        "task_assignees_id": task_assignees,
                    },
                )
                created["tasks"].append({"id": task_id, "title": item["title"]})
            except Exception as exc:
                errors.append({"stage": "task", "message": str(exc), "title": item["title"]})

        evidence = plan["evidence"]
        try:
            evidence_payload = {
                "filename": evidence["filename"],
                "file_size": evidence["file_size"],
                "file_hash": evidence["file_hash"],
                "file_description": evidence["file_description"],
                "start_date": evidence["start_date"],
                "end_date": evidence["end_date"],
            }
            if evidence.get("type_id") is not None:
                evidence_payload["type_id"] = evidence["type_id"]
            evidence_id = client.add_evidence(case_id, evidence_payload)
            created["evidence"] = {"id": evidence_id, "filename": evidence["filename"]}
        except Exception as exc:
            errors.append({"stage": "evidence", "message": str(exc), "filename": evidence["filename"]})

        event_category_id = _lookup_event_category_id(client, case_id)
        if event_category_id is None:
            errors.append(
                {
                    "stage": "event",
                    "message": "No IRIS event category could be resolved. Set IRIS_EVENT_CATEGORY_ID to enable timeline creation.",
                }
            )
        else:
            for item in plan["events"]:
                try:
                    event_id = client.add_event(
                        case_id,
                        {
                            "event_title": item["title"],
                            "event_category_id": event_category_id,
                            "event_date": item["date"],
                            "event_tz": item["tz"],
                            "event_assets": asset_ids,
                            "event_iocs": linked_ioc_ids,
                            "event_raw": item["raw"],
                            "event_source": item["source"],
                            "event_in_summary": item["in_summary"],
                            "event_in_graph": item["in_graph"],
                            "event_sync_iocs_assets": item["sync_iocs_assets"],
                            "event_tags": item["tags"],
                            "event_color": item["color"],
                            "event_content": item["description"],
                        },
                    )
                    created["events"].append({"id": event_id, "title": item["title"]})
                except Exception as exc:
                    errors.append({"stage": "event", "message": str(exc), "title": item["title"]})

        case_url = f"{IRIS_URL.rstrip('/')}/case?cid={case_id}"
        status = "success" if not errors else "partial"
        message = None if not errors else "; ".join(f"{item['stage']}: {item['message']}" for item in errors[:3])
        print(f"    ↳ IRIS case #{case_id} created → {case_url}")

        return {
            "case_id": case_id,
            "case_url": case_url,
            "status": status,
            "error": message,
            "errors": errors,
            "planned": preview,
            "created": created,
        }

    except Exception as exc:
        print(f"    ↳ IRIS ERROR: {exc}")
        return {
            "case_id": None,
            "case_url": None,
            "status": "error",
            "error": str(exc),
            "errors": [{"stage": "case", "message": str(exc)}],
            "planned": preview,
            "created": {},
        }


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python iris_reporter.py triage_results.json")
        raise SystemExit(1)

    with open(sys.argv[1], encoding="utf-8") as handle:
        results = json.load(handle)

    print(f"Reporting {len(results)} triage results to IRIS at {IRIS_URL}\n")
    for idx, result in enumerate(results, start=1):
        alert_id = (result.get("meta") or {}).get("alert_id", f"row-{idx}")
        severity = (result.get("triage") or {}).get("severity", "?")
        print(f"[{idx}/{len(results)}] {alert_id} ({severity})", end=" ")
        report_to_iris(result)
