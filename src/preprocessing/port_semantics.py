"""
Port Semantics Enrichment

Maps destination ports to coarse service hints. The model has this
knowledge from pretraining, but making it explicit in the payload
removes the dependency on the model performing the lookup correctly
and gives the analyst a visible audit trail of how the port was
interpreted.

Ports above 49151 are labelled as "ephemeral" rather than guessed at,
since ephemeral-port traffic is normally client-side and the service
context lives on the other end of the connection.
"""
from __future__ import annotations

# Common service ports — kept small and conservative on purpose.
# Adding niche ports risks introducing implicit assumptions about the
# environment that aren't true for every deployment.
PORT_SERVICE_MAP: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    123: "ntp",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "smtps",
    587: "smtp-submission",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    5900: "vnc",
    8080: "http-alt",
    8443: "https-alt",
}

EPHEMERAL_PORT_START = 49152


def classify_port(port: int | None) -> str | None:
    """
    Return a service hint for a port, or None if no useful hint can be given.
    """
    if port is None:
        return None
    try:
        port = int(port)
    except (TypeError, ValueError):
        return None
    if port in PORT_SERVICE_MAP:
        return PORT_SERVICE_MAP[port]
    if port >= EPHEMERAL_PORT_START:
        return "ephemeral"
    return None


def build_port_hints(src_port: int | None, dst_port: int | None) -> dict:
    """
    Build the port-semantics enrichment block for a single alert.
    Only includes keys for which a hint was successfully assigned.
    """
    block = {}
    src_hint = classify_port(src_port)
    dst_hint = classify_port(dst_port)
    if src_hint is not None:
        block["src_service"] = src_hint
    if dst_hint is not None:
        block["dst_service"] = dst_hint
    return block
