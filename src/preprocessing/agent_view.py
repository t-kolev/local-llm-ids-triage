"""
Agent View Layer

Loads normalized alerts from the saved JSON and trims each one
down to a clean payload ready for the triage agent.

Pipeline (run from the repository root):
    python src/preprocessing/alert_schema.py data/wazuh_alerts.csv data/alerts_normalized_full.json   # run once
    python src/preprocessing/agent_view.py data/alerts_normalized_full.json                            # build payloads

Usage in code:
    from src.preprocessing.agent_view import load_alerts, build_agent_payload, payload_to_json, ViewConfig
    from src.preprocessing.batch_stats import compute_batch_stats

    alerts = load_alerts("alerts_normalized.json")
    stats = compute_batch_stats(alerts)             # once, before the loop
    for alert in alerts:
        json_str = payload_to_json(
            build_agent_payload(alert, ViewConfig.STANDARD, batch_stats=stats)
        )
        # -> pass json_str to your triage agent
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

# Repo root on sys.path so `src.*` imports resolve when run as a plain script.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.preprocessing.network_topology import build_topology_block
from src.preprocessing.port_semantics import build_port_hints
from src.preprocessing.batch_stats import BatchStats, compute_batch_stats


# ─────────────────────────────────────────────
# LOAD
# ─────────────────────────────────────────────
def load_alerts(path: str | Path) -> list[dict]:
    """Load the normalized alerts JSON saved by alert_schema.py."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────
@dataclass
class SectionConfig:
    include_identity: bool = True
    identity_fields: list[str] = field(default_factory=lambda: [
        "alert_id", "timestamp", "location",
    ])

    include_agent: bool = True
    agent_fields: list[str] = field(default_factory=lambda: [
        "name", "ip",
    ])

    include_rule: bool = True
    rule_fields: list[str] = field(default_factory=lambda: [
        "id", "level", "description", "groups", "fired_times",
    ])

    include_network: bool = True
    network_fields: list[str] = field(default_factory=lambda: [
        "event_type", "proto", "app_proto",
        "src_ip", "src_port", "dest_ip", "dest_port",
    ])

    include_flow: bool = False
    flow_fields: list[str] = field(default_factory=lambda: [
        "pkts_toserver", "pkts_toclient",
        "bytes_toserver", "bytes_toclient",
    ])

    # ── Enrichment toggles (FULL only) ─────────
    include_topology: bool = False
    topology_fields: list[str] = field(default_factory=lambda: [
        "src_role", "dst_role", "direction",
    ])

    include_port_hints: bool = False
    port_hint_fields: list[str] = field(default_factory=lambda: [
        "src_service", "dst_service",
    ])

    include_frequency: bool = False
    frequency_fields: list[str] = field(default_factory=lambda: [
        "signature_fired_count", "src_ip_alert_count",
        "dst_ip_alert_count", "batch_size",
    ])
    # ───────────────────────────────────────────

    include_ids_alert: bool = True
    ids_alert_fields: list[str] = field(default_factory=lambda: [
        "signature", "signature_id", "severity",
        "action", "category", "signature_severity", "confidence",
    ])

    include_http: bool = True
    http_fields: list[str] = field(default_factory=lambda: [
        "hostname", "url", "method", "status",
        "user_agent", "length", "anomaly_count",
    ])

    include_smtp: bool = True
    smtp_fields: list[str] = field(default_factory=lambda: [
        "helo", "mail_from", "rcpt_to", "anomaly_count",
    ])

    include_email: bool = True
    email_fields: list[str] = field(default_factory=lambda: [
        "from_addr", "to_addrs", "status", "attachments",
    ])

    include_tls: bool = True
    tls_fields: list[str] = field(default_factory=lambda: [
        "version", "subject", "issuer_dn",
        "ja3_hash", "ja3s_hash", "fingerprint",
        "not_after", "anomaly_count",
    ])

    include_smb: bool = True
    smb_fields: list[str] = field(default_factory=lambda: [
        "dialect", "command", "filename", "status", "client_dialects",
    ])

    include_user_activity: bool = True
    user_activity_fields: list[str] = field(default_factory=lambda: [
        "src_user", "dst_user", "command", "pwd", "predecoder_program",
    ])

    include_mitre: bool = True
    mitre_fields: list[str] = field(default_factory=lambda: [
        "tactics", "techniques", "technique_names",
    ])

    include_compliance: bool = False
    compliance_fields: list[str] = field(default_factory=lambda: [
        "pci_dss", "hipaa", "nist_800_53", "gdpr",
    ])


# ─────────────────────────────────────────────
# PRESETS
# ─────────────────────────────────────────────
# The three context levels compared in the thesis view-mode ablation.
class ViewConfig(Enum):
    MINIMAL  = "minimal"   # bare alert fields only
    STANDARD = "standard"  # adds the protocol/payload context already in the alert
    FULL     = "full"      # adds deterministic environmental context (topology, ports, frequency)


def _minimal_config() -> SectionConfig:
    """Bare-minimum view: raw alert fields only, no protocol context, no enrichment."""
    return SectionConfig(
        identity_fields=["alert_id", "timestamp"],
        agent_fields=["name"],
        rule_fields=["level", "description", "groups"],
        network_fields=["proto", "app_proto", "src_ip", "src_port", "dest_ip", "dest_port"],
        include_flow=False,
        ids_alert_fields=["signature", "severity", "action", "category"],
        include_http=False, include_smtp=False, include_email=False,
        include_tls=False, include_smb=False,
        include_user_activity=False, include_mitre=False, include_compliance=False,
    )


def _standard_config() -> SectionConfig:
    """Default operational view: alert plus protocol context already present in the alert."""
    return SectionConfig()


def _full_config() -> SectionConfig:
    """
    Enrichment view: STANDARD plus environmental context that is NOT part of the
    raw alert — topology roles, port semantics, and batch-level frequency counts —
    together with extended alert fields and flow / compliance information.
    """
    cfg = SectionConfig()
    cfg.include_flow = True
    cfg.include_compliance = True

    # Enrichment fields (sourced from outside the alert itself)
    cfg.include_topology = True
    cfg.include_port_hints = True
    cfg.include_frequency = True

    cfg.rule_fields = [
        "id", "level", "description", "groups", "fired_times", "send_mail",
    ]
    cfg.ids_alert_fields = [
        "signature", "signature_id", "rev", "severity", "action",
        "category", "signature_severity", "confidence", "tag",
        "created_at", "updated_at",
    ]
    cfg.tls_fields = [
        "version", "subject", "issuer_dn", "serial", "not_before", "not_after",
        "fingerprint", "ja3_string", "ja3_hash", "ja3s_string", "ja3s_hash", "anomaly_count",
    ]
    cfg.network_fields = [
        "event_type", "proto", "app_proto", "app_proto_ts", "app_proto_tc",
        "src_ip", "src_port", "dest_ip", "dest_port", "flow_id", "pcap_cnt",
    ]
    return cfg


# ─────────────────────────────────────────────
# PROJECTION HELPERS
# ─────────────────────────────────────────────
def _project(obj: dict | None, fields: list[str]) -> dict:
    """Extract only the specified fields from a dict, dropping None and empty lists."""
    if not obj:
        return {}
    result = {}
    for f in fields:
        val = obj.get(f)
        if val is None:
            continue
        if isinstance(val, list) and len(val) == 0:
            continue
        result[f] = val
    return result


def _project_flow(flow: dict | None, fields: list[str]) -> dict | None:
    if not flow:
        return None
    projected = _project(flow, fields)
    ts = projected.get("bytes_toserver")
    tc = projected.get("bytes_toclient")
    if ts is not None and tc and tc > 0:
        projected["bytes_ratio_ts_tc"] = round(ts / tc, 2)
    return projected or None


# ─────────────────────────────────────────────
# MAIN BUILDER
# ─────────────────────────────────────────────
def build_agent_payload(
    alert: dict,
    config: ViewConfig = ViewConfig.STANDARD,
    batch_stats: BatchStats | None = None,
) -> dict:
    """
    Build the compact payload that will be sent to the triage agent.

    `batch_stats` is required when `config == ViewConfig.FULL` (or when
    `include_frequency` is otherwise enabled). For MINIMAL and STANDARD
    it is ignored.
    """
    if config == ViewConfig.MINIMAL:
        cfg = _minimal_config()
    elif config == ViewConfig.FULL:
        cfg = _full_config()
    else:
        cfg = _standard_config()

    payload: dict = {}

    if cfg.include_identity:
        for f in cfg.identity_fields:
            val = alert.get(f)
            if val is not None:
                payload[f] = val

    if cfg.include_agent:
        agent = _project(alert.get("agent"), cfg.agent_fields)
        if agent:
            payload["agent"] = agent

    if cfg.include_rule:
        rule = _project(alert.get("rule"), cfg.rule_fields)
        if rule:
            payload["rule"] = rule

    if cfg.include_network:
        network = _project(alert.get("network"), cfg.network_fields)

        if cfg.include_flow:
            flow = _project_flow(
                (alert.get("network") or {}).get("flow"),
                cfg.flow_fields,
            )
            if flow:
                network["flow"] = flow

        if cfg.include_topology:
            topology = build_topology_block(
                (alert.get("network") or {}).get("src_ip"),
                (alert.get("network") or {}).get("dest_ip"),
            )
            topology = {k: v for k, v in topology.items() if k in cfg.topology_fields}
            if topology:
                network["topology"] = topology

        if cfg.include_port_hints:
            port_hints = build_port_hints(
                (alert.get("network") or {}).get("src_port"),
                (alert.get("network") or {}).get("dest_port"),
            )
            port_hints = {k: v for k, v in port_hints.items() if k in cfg.port_hint_fields}
            if port_hints:
                network["port_hints"] = port_hints

        if network:
            payload["network"] = network

    if cfg.include_ids_alert:
        ids = _project(alert.get("ids_alert"), cfg.ids_alert_fields)
        if ids:
            payload["ids_alert"] = ids

    protocol_found = False
    if cfg.include_http:
        http = _project(alert.get("http"), cfg.http_fields)
        if http:
            payload["http"] = http
            protocol_found = True
    if cfg.include_smtp:
        smtp = _project(alert.get("smtp"), cfg.smtp_fields)
        if smtp:
            payload["smtp"] = smtp
            protocol_found = True
    if cfg.include_email:
        email = _project(alert.get("email"), cfg.email_fields)
        if email:
            payload["email"] = email
            protocol_found = True
    if cfg.include_tls:
        tls = _project(alert.get("tls"), cfg.tls_fields)
        if tls:
            payload["tls"] = tls
            protocol_found = True
    if cfg.include_smb:
        smb = _project(alert.get("smb"), cfg.smb_fields)
        if smb:
            payload["smb"] = smb
            protocol_found = True

    if not protocol_found and alert.get("full_log"):
        payload["full_log"] = alert["full_log"]

    if cfg.include_user_activity:
        ua = _project(alert.get("user_activity"), cfg.user_activity_fields)
        if ua:
            payload["user_activity"] = ua

    if cfg.include_mitre:
        mitre = _project(alert.get("mitre"), cfg.mitre_fields)
        if mitre:
            payload["mitre"] = mitre

    if cfg.include_compliance:
        compliance = _project(alert.get("compliance"), cfg.compliance_fields)
        if compliance:
            payload["compliance"] = compliance

    if cfg.include_frequency and batch_stats is not None:
        freq = batch_stats.lookup(alert)
        freq = {k: v for k, v in freq.items() if k in cfg.frequency_fields}
        if freq:
            payload["frequency_context"] = freq

    return payload


def payload_to_json(payload: dict, indent: int = 2) -> str:
    return json.dumps(payload, default=str, indent=indent)


# ─────────────────────────────────────────────
# DEMO
# ─────────────────────────────────────────────
if __name__ == "__main__":
    import sys

    json_path = sys.argv[1] if len(sys.argv) > 1 else "alerts_normalized.json"
    mode_arg = sys.argv[2].upper() if len(sys.argv) > 2 else "STANDARD"
    mode = ViewConfig[mode_arg]

    alerts = load_alerts(json_path)
    print(f"Loaded {len(alerts)} alerts\n")

    # Frequency context only matters when FULL is in play.
    stats = compute_batch_stats(alerts) if mode == ViewConfig.FULL else None

    sample = alerts[0]
    payload = build_agent_payload(sample, mode, batch_stats=stats)
    print(f"── {mode.name} payload ──")
    print(payload_to_json(payload))
