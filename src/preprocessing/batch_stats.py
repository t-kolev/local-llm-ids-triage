"""
Batch Frequency Enrichment

Computes alert-frequency statistics across the entire batch of alerts
that will be processed. This is the kind of context a SOC analyst always
has — "how often has this signature fired today?" — but it requires
seeing all alerts at once, not just the current one.

Usage:
    stats = compute_batch_stats(alerts)
    enrichment = stats.lookup(alert)
    # → {"signature_fired_count": 47, "src_ip_alert_count": 12, ...}
"""
from __future__ import annotations
from collections import Counter
from dataclasses import dataclass


@dataclass
class BatchStats:
    """Pre-computed frequency counts for a batch of alerts."""
    signature_counts: Counter
    src_ip_counts: Counter
    dest_ip_counts: Counter
    total_alerts: int

    def lookup(self, alert: dict) -> dict:
        """Return the frequency-enrichment block for a single alert."""
        sig_id = (alert.get("ids_alert") or {}).get("signature_id")
        src_ip = (alert.get("network") or {}).get("src_ip")
        dst_ip = (alert.get("network") or {}).get("dest_ip")

        block = {}
        if sig_id is not None:
            block["signature_fired_count"] = self.signature_counts.get(sig_id, 0)
        if src_ip:
            block["src_ip_alert_count"] = self.src_ip_counts.get(src_ip, 0)
        if dst_ip:
            block["dst_ip_alert_count"] = self.dest_ip_counts.get(dst_ip, 0)
        block["batch_size"] = self.total_alerts
        return block


def compute_batch_stats(alerts: list[dict]) -> BatchStats:
    """Single pass over the batch to build the frequency counters."""
    sig_counts: Counter = Counter()
    src_counts: Counter = Counter()
    dst_counts: Counter = Counter()

    for alert in alerts:
        sig_id = (alert.get("ids_alert") or {}).get("signature_id")
        if sig_id is not None:
            sig_counts[sig_id] += 1

        src_ip = (alert.get("network") or {}).get("src_ip")
        if src_ip:
            src_counts[src_ip] += 1

        dst_ip = (alert.get("network") or {}).get("dest_ip")
        if dst_ip:
            dst_counts[dst_ip] += 1

    return BatchStats(
        signature_counts=sig_counts,
        src_ip_counts=src_counts,
        dest_ip_counts=dst_counts,
        total_alerts=len(alerts),
    )
