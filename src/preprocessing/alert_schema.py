"""
Wazuh Alert Normalizer
Parses Wazuh CSV exports (from Kibana/OpenSearch) into a clean, typed schema.
"""

from __future__ import annotations
import csv
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
from pathlib import Path


# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────

def _str(val: str) -> Optional[str]:
    v = val.strip() if val else ""
    return v if v else None

def _int(val: str) -> Optional[int]:
    try:
        return int(float(val.strip()))
    except (ValueError, AttributeError):
        return None

def _bool(val: str) -> bool:
    return val.strip().lower() in ("true", "1", "yes")

def _dt(val: str) -> Optional[datetime]:
    if not val or not val.strip():
        return None
    v = val.strip()
    for fmt in [
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%b %d, %Y @ %H:%M:%S.%f",
        "%b %d, %Y @ %H:%M:%S",
    ]:
        try:
            return datetime.strptime(v, fmt)
        except ValueError:
            continue
    return None

def _list(val: str) -> list[str]:
    if not val or not val.strip():
        return []
    v = val.strip()
    try:
        parsed = json.loads(v)
        if isinstance(parsed, list):
            return [str(x) for x in parsed]
    except (json.JSONDecodeError, ValueError):
        pass
    return [x.strip() for x in v.split(",") if x.strip()]


# ─────────────────────────────────────────────
# SUB-SCHEMAS
# ─────────────────────────────────────────────

@dataclass
class Agent:
    id: str
    name: str
    ip: Optional[str]

@dataclass
class FlowStats:
    start: Optional[datetime]
    pkts_toserver: Optional[int]
    pkts_toclient: Optional[int]
    bytes_toserver: Optional[int]
    bytes_toclient: Optional[int]

@dataclass
class NetworkEvent:
    event_type: Optional[str]       # alert / flow / http / dns / etc.
    proto: Optional[str]            # TCP / UDP / ICMP
    app_proto: Optional[str]        # http / smtp / ftp / smb / tls / imap
    app_proto_ts: Optional[str]
    app_proto_tc: Optional[str]
    src_ip: Optional[str]
    src_port: Optional[int]
    dest_ip: Optional[str]
    dest_port: Optional[int]
    flow_id: Optional[str]
    flow: Optional[FlowStats]
    pcap_cnt: Optional[int]

@dataclass
class IDSAlert:
    signature: Optional[str]
    signature_id: Optional[int]
    rev: Optional[int]
    gid: Optional[int]
    severity: Optional[int]         # Suricata 1–4 (1=critical, 4=info)
    action: Optional[str]           # allowed / blocked
    category: Optional[str]
    confidence: Optional[str]
    signature_severity: Optional[str]
    tag: Optional[str]
    created_at: Optional[str]
    updated_at: Optional[str]

@dataclass
class WazuhRule:
    id: Optional[str]
    level: Optional[int]            # 1–15
    description: Optional[str]
    groups: list[str]
    fired_times: Optional[int]
    send_mail: bool
    decoder_name: Optional[str]
    decoder_parent: Optional[str]
    decoder_fts_comment: Optional[str]

@dataclass
class HTTPContext:
    hostname: Optional[str]
    url: Optional[str]
    method: Optional[str]
    protocol: Optional[str]
    status: Optional[int]
    length: Optional[int]
    user_agent: Optional[str]
    content_type: Optional[str]
    http_port: Optional[int]
    anomaly_count: Optional[int]
    files: Optional[str]

@dataclass
class SMTPContext:
    helo: Optional[str]
    mail_from: Optional[str]
    rcpt_to: list[str]
    anomaly_count: Optional[int]

@dataclass
class EmailContext:
    from_addr: Optional[str]
    to_addrs: list[str]
    status: Optional[str]
    attachments: Optional[str]

@dataclass
class TLSContext:
    version: Optional[str]
    subject: Optional[str]
    issuer_dn: Optional[str]
    serial: Optional[str]
    not_before: Optional[str]
    not_after: Optional[str]
    fingerprint: Optional[str]
    ja3_string: Optional[str]
    ja3_hash: Optional[str]
    ja3s_string: Optional[str]
    ja3s_hash: Optional[str]
    anomaly_count: Optional[int]

@dataclass
class SMBContext:
    dialect: Optional[str]
    command: Optional[str]
    filename: Optional[str]
    status: Optional[str]
    status_code: Optional[str]
    tree_id: Optional[str]
    session_id: Optional[str]
    server_guid: Optional[str]
    client_dialects: list[str]
    fuid: Optional[str]
    smb_id: Optional[str]

@dataclass
class UserActivity:
    src_user: Optional[str]
    dst_user: Optional[str]
    tty: Optional[str]
    pwd: Optional[str]
    command: Optional[str]
    predecoder_hostname: Optional[str]
    predecoder_program: Optional[str]
    predecoder_timestamp: Optional[str]

@dataclass
class MitreContext:
    tactics: list[str]
    techniques: list[str]
    technique_names: list[str]

@dataclass
class ComplianceMappings:
    pci_dss: list[str] = field(default_factory=list)
    hipaa: list[str] = field(default_factory=list)
    nist_800_53: list[str] = field(default_factory=list)
    gdpr: list[str] = field(default_factory=list)
    tsc: list[str] = field(default_factory=list)
    gpg13: list[str] = field(default_factory=list)
    flowbits: list[str] = field(default_factory=list)


# ─────────────────────────────────────────────
# ROOT SCHEMA
# ─────────────────────────────────────────────

# This is the canonical normalised alert structure that
# agent_view.py projects into the MINIMAL/STANDARD/FULL payloads.
@dataclass
class NormalizedAlert:
    alert_id: Optional[str]
    wazuh_doc_id: Optional[str]
    wazuh_index: Optional[str]
    timestamp: Optional[datetime]       # _source.@timestamp (ingest, UTC)
    event_timestamp: Optional[datetime] # _source.data.timestamp (Suricata time)
    location: Optional[str]
    input_type: Optional[str]
    full_log: Optional[str]

    agent: Agent
    manager_name: Optional[str]
    rule: WazuhRule
    network: NetworkEvent

    ids_alert: Optional[IDSAlert]

    http: Optional[HTTPContext]
    smtp: Optional[SMTPContext]
    email: Optional[EmailContext]
    tls: Optional[TLSContext]
    smb: Optional[SMBContext]

    user_activity: Optional[UserActivity]
    mitre: Optional[MitreContext]
    compliance: ComplianceMappings


# ─────────────────────────────────────────────
# COLUMN MAP  (logical_key -> csv_header)
# ─────────────────────────────────────────────

# The Wazuh CSV export flattens the nested EVE/Wazuh document into dotted
# column names; this map is the inverse used to reconstruct the nested
# schema.
C = {
    "index": "_index", "doc_id": "_id",
    "alert_id": "_source.id",
    "timestamp": "_source.@timestamp",
    "event_ts": "_source.data.timestamp",
    "location": "_source.location",
    "input_type": "_source.input.type",
    "full_log": "_source.full_log",

    "agent_id": "_source.agent.id",
    "agent_name": "_source.agent.name",
    "agent_ip": "_source.agent.ip",
    "manager_name": "_source.manager.name",

    "rule_id": "_source.rule.id",
    "rule_level": "_source.rule.level",
    "rule_desc": "_source.rule.description",
    "rule_groups": "_source.rule.groups",
    "rule_firedtimes": "_source.rule.firedtimes",
    "rule_mail": "_source.rule.mail",
    "decoder_name": "_source.decoder.name",
    "decoder_parent": "_source.decoder.parent",
    "decoder_fts": "_source.decoder.ftscomment",

    "event_type": "_source.data.event_type",
    "proto": "_source.data.proto",
    "app_proto": "_source.data.app_proto",
    "app_proto_ts": "_source.data.app_proto_ts",
    "app_proto_tc": "_source.data.app_proto_tc",
    "src_ip": "_source.data.src_ip",
    "src_port": "_source.data.src_port",
    "dest_ip": "_source.data.dest_ip",
    "dest_port": "_source.data.dest_port",
    "flow_id": "_source.data.flow_id",
    "pcap_cnt": "_source.data.pcap_cnt",
    "flow_start": "_source.data.flow.start",
    "flow_pkts_ts": "_source.data.flow.pkts_toserver",
    "flow_pkts_tc": "_source.data.flow.pkts_toclient",
    "flow_bytes_ts": "_source.data.flow.bytes_toserver",
    "flow_bytes_tc": "_source.data.flow.bytes_toclient",

    "ids_sig": "_source.data.alert.signature",
    "ids_sig_id": "_source.data.alert.signature_id",
    "ids_rev": "_source.data.alert.rev",
    "ids_gid": "_source.data.alert.gid",
    "ids_severity": "_source.data.alert.severity",
    "ids_action": "_source.data.alert.action",
    "ids_category": "_source.data.alert.category",
    "ids_confidence": "_source.data.alert.metadata.confidence",
    "ids_sig_sev": "_source.data.alert.metadata.signature_severity",
    "ids_tag": "_source.data.alert.metadata.tag",
    "ids_created_at": "_source.data.alert.metadata.created_at",
    "ids_updated_at": "_source.data.alert.metadata.updated_at",

    "http_host": "_source.data.http.hostname",
    "http_url": "_source.data.http.url",
    "http_method": "_source.data.http.http_method",
    "http_proto": "_source.data.http.protocol",
    "http_status": "_source.data.http.status",
    "http_length": "_source.data.http.length",
    "http_ua": "_source.data.http.http_user_agent",
    "http_ctype": "_source.data.http.http_content_type",
    "http_port": "_source.data.http.http_port",
    "http_anomaly": "_source.data.metadata.flowints.http.anomaly.count",
    "http_files": "_source.data.files",

    "smtp_helo": "_source.data.smtp.helo",
    "smtp_from": "_source.data.smtp.mail_from",
    "smtp_rcpt": "_source.data.smtp.rcpt_to",
    "smtp_anomaly": "_source.data.metadata.flowints.smtp.anomaly.count",

    "email_from": "_source.data.email.from",
    "email_to": "_source.data.email.to",
    "email_status": "_source.data.email.status",
    "email_attach": "_source.data.email.attachment",

    "tls_version": "_source.data.tls.version",
    "tls_subject": "_source.data.tls.subject",
    "tls_issuer": "_source.data.tls.issuerdn",
    "tls_serial": "_source.data.tls.serial",
    "tls_notbefore": "_source.data.tls.notbefore",
    "tls_notafter": "_source.data.tls.notafter",
    "tls_fingerprint": "_source.data.tls.fingerprint",
    "tls_ja3_str": "_source.data.tls.ja3.string",
    "tls_ja3_hash": "_source.data.tls.ja3.hash",
    "tls_ja3s_str": "_source.data.tls.ja3s.string",
    "tls_ja3s_hash": "_source.data.tls.ja3s.hash",
    "tls_anomaly": "_source.data.metadata.flowints.tls.anomaly.count",

    "smb_dialect": "_source.data.smb.dialect",
    "smb_command": "_source.data.smb.command",
    "smb_filename": "_source.data.smb.filename",
    "smb_status": "_source.data.smb.status",
    "smb_status_code": "_source.data.smb.status_code",
    "smb_tree_id": "_source.data.smb.tree_id",
    "smb_session_id": "_source.data.smb.session_id",
    "smb_server_guid": "_source.data.smb.server_guid",
    "smb_dialects": "_source.data.smb.client_dialects",
    "smb_fuid": "_source.data.smb.fuid",
    "smb_id": "_source.data.smb.id",

    "src_user": "_source.data.srcuser",
    "dst_user": "_source.data.dstuser",
    "tty": "_source.data.tty",
    "pwd": "_source.data.pwd",
    "command": "_source.data.command",
    "pre_hostname": "_source.predecoder.hostname",
    "pre_program": "_source.predecoder.program_name",
    "pre_ts": "_source.predecoder.timestamp",

    "mitre_tactic": "_source.rule.mitre.tactic",
    "mitre_id": "_source.rule.mitre.id",
    "mitre_technique": "_source.rule.mitre.technique",

    "pci_dss": "_source.rule.pci_dss",
    "hipaa": "_source.rule.hipaa",
    "nist": "_source.rule.nist_800_53",
    "gdpr": "_source.rule.gdpr",
    "tsc": "_source.rule.tsc",
    "gpg13": "_source.rule.gpg13",
    "flowbits": "_source.data.metadata.flowbits",
}


# ─────────────────────────────────────────────
# PARSER
# ─────────────────────────────────────────────

def _has_data(row: dict, *keys: str) -> bool:
    return any(_str(row.get(C[k], "")) for k in keys)

def parse_row(row: dict) -> NormalizedAlert:
    g = lambda key: row.get(C[key], "")

    flow = None
    if _has_data(row, "flow_start", "flow_pkts_ts", "flow_bytes_ts"):
        flow = FlowStats(
            start=_dt(g("flow_start")),
            pkts_toserver=_int(g("flow_pkts_ts")),
            pkts_toclient=_int(g("flow_pkts_tc")),
            bytes_toserver=_int(g("flow_bytes_ts")),
            bytes_toclient=_int(g("flow_bytes_tc")),
        )

    ids_alert = None
    if _has_data(row, "ids_sig", "ids_sig_id"):
        ids_alert = IDSAlert(
            signature=_str(g("ids_sig")),
            signature_id=_int(g("ids_sig_id")),
            rev=_int(g("ids_rev")),
            gid=_int(g("ids_gid")),
            severity=_int(g("ids_severity")),
            action=_str(g("ids_action")),
            category=_str(g("ids_category")),
            confidence=_str(g("ids_confidence")),
            signature_severity=_str(g("ids_sig_sev")),
            tag=_str(g("ids_tag")),
            created_at=_str(g("ids_created_at")),
            updated_at=_str(g("ids_updated_at")),
        )

    http = None
    if _has_data(row, "http_host", "http_url", "http_method"):
        http = HTTPContext(
            hostname=_str(g("http_host")),
            url=_str(g("http_url")),
            method=_str(g("http_method")),
            protocol=_str(g("http_proto")),
            status=_int(g("http_status")),
            length=_int(g("http_length")),
            user_agent=_str(g("http_ua")),
            content_type=_str(g("http_ctype")),
            http_port=_int(g("http_port")),
            anomaly_count=_int(g("http_anomaly")),
            files=_str(g("http_files")),
        )

    smtp = None
    if _has_data(row, "smtp_helo", "smtp_from", "smtp_rcpt"):
        smtp = SMTPContext(
            helo=_str(g("smtp_helo")),
            mail_from=_str(g("smtp_from")),
            rcpt_to=_list(g("smtp_rcpt")),
            anomaly_count=_int(g("smtp_anomaly")),
        )

    email = None
    if _has_data(row, "email_from", "email_to"):
        email = EmailContext(
            from_addr=_str(g("email_from")),
            to_addrs=_list(g("email_to")),
            status=_str(g("email_status")),
            attachments=_str(g("email_attach")),
        )

    tls = None
    if _has_data(row, "tls_version", "tls_subject", "tls_ja3_hash"):
        tls = TLSContext(
            version=_str(g("tls_version")),
            subject=_str(g("tls_subject")),
            issuer_dn=_str(g("tls_issuer")),
            serial=_str(g("tls_serial")),
            not_before=_str(g("tls_notbefore")),
            not_after=_str(g("tls_notafter")),
            fingerprint=_str(g("tls_fingerprint")),
            ja3_string=_str(g("tls_ja3_str")),
            ja3_hash=_str(g("tls_ja3_hash")),
            ja3s_string=_str(g("tls_ja3s_str")),
            ja3s_hash=_str(g("tls_ja3s_hash")),
            anomaly_count=_int(g("tls_anomaly")),
        )

    smb = None
    if _has_data(row, "smb_dialect", "smb_command", "smb_filename"):
        smb = SMBContext(
            dialect=_str(g("smb_dialect")),
            command=_str(g("smb_command")),
            filename=_str(g("smb_filename")),
            status=_str(g("smb_status")),
            status_code=_str(g("smb_status_code")),
            tree_id=_str(g("smb_tree_id")),
            session_id=_str(g("smb_session_id")),
            server_guid=_str(g("smb_server_guid")),
            client_dialects=_list(g("smb_dialects")),
            fuid=_str(g("smb_fuid")),
            smb_id=_str(g("smb_id")),
        )

    user_activity = None
    if _has_data(row, "src_user", "dst_user", "command", "pre_program"):
        user_activity = UserActivity(
            src_user=_str(g("src_user")),
            dst_user=_str(g("dst_user")),
            tty=_str(g("tty")),
            pwd=_str(g("pwd")),
            command=_str(g("command")),
            predecoder_hostname=_str(g("pre_hostname")),
            predecoder_program=_str(g("pre_program")),
            predecoder_timestamp=_str(g("pre_ts")),
        )

    mitre = None
    if _has_data(row, "mitre_tactic", "mitre_id"):
        mitre = MitreContext(
            tactics=_list(g("mitre_tactic")),
            techniques=_list(g("mitre_id")),
            technique_names=_list(g("mitre_technique")),
        )

    return NormalizedAlert(
        alert_id=_str(g("alert_id")),
        wazuh_doc_id=_str(g("doc_id")),
        wazuh_index=_str(g("index")),
        timestamp=_dt(g("timestamp")),
        event_timestamp=_dt(g("event_ts")),
        location=_str(g("location")),
        input_type=_str(g("input_type")),
        full_log=_str(g("full_log")),
        agent=Agent(id=_str(g("agent_id")) or "", name=_str(g("agent_name")) or "", ip=_str(g("agent_ip"))),
        manager_name=_str(g("manager_name")),
        rule=WazuhRule(
            id=_str(g("rule_id")), level=_int(g("rule_level")),
            description=_str(g("rule_desc")), groups=_list(g("rule_groups")),
            fired_times=_int(g("rule_firedtimes")), send_mail=_bool(g("rule_mail")),
            decoder_name=_str(g("decoder_name")), decoder_parent=_str(g("decoder_parent")),
            decoder_fts_comment=_str(g("decoder_fts")),
        ),
        network=NetworkEvent(
            event_type=_str(g("event_type")), proto=_str(g("proto")),
            app_proto=_str(g("app_proto")), app_proto_ts=_str(g("app_proto_ts")),
            app_proto_tc=_str(g("app_proto_tc")), src_ip=_str(g("src_ip")),
            src_port=_int(g("src_port")), dest_ip=_str(g("dest_ip")),
            dest_port=_int(g("dest_port")), flow_id=_str(g("flow_id")),
            flow=flow, pcap_cnt=_int(g("pcap_cnt")),
        ),
        ids_alert=ids_alert,
        http=http, smtp=smtp, email=email, tls=tls, smb=smb,
        user_activity=user_activity, mitre=mitre,
        compliance=ComplianceMappings(
            pci_dss=_list(g("pci_dss")), hipaa=_list(g("hipaa")),
            nist_800_53=_list(g("nist")), gdpr=_list(g("gdpr")),
            tsc=_list(g("tsc")), gpg13=_list(g("gpg13")),
            flowbits=_list(g("flowbits")),
        ),
    )


# ─────────────────────────────────────────────
# PUBLIC API
# ─────────────────────────────────────────────

def parse_csv(path: str | Path) -> list[NormalizedAlert]:
    """Parse a Wazuh CSV export into NormalizedAlert objects."""
    alerts = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        for i, row in enumerate(reader):
            try:
                alerts.append(parse_row(row))
            except Exception as exc:
                print(f"[WARN] Skipping row {i}: {exc}")
    return alerts

def parse_csv_to_dicts(path: str | Path) -> list[dict]:
    """Same as parse_csv() but returns plain dicts (JSON-serializable)."""
    from dataclasses import asdict
    return [asdict(a) for a in parse_csv(path)]


# ─────────────────────────────────────────────
# QUICK DEMO:  python src/preprocessing/alert_schema.py data/wazuh_alerts.csv
# ─────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    import json
    from dataclasses import asdict

    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print("Usage: python src/preprocessing/alert_schema.py <input.csv> [output.json]")
        sys.exit(0 if len(sys.argv) >= 2 else 1)

    csv_path = sys.argv[1]
    json_path = sys.argv[2] if len(sys.argv) > 2 else "alerts_normalized.json"

    print(f"Parsing {csv_path}...")
    alerts = parse_csv(csv_path)
    print(f"Parsed {len(alerts)} alerts")

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump([asdict(a) for a in alerts], f, default=str, indent=2)

    print(f"Saved to {json_path}")