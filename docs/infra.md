# Alert-generation infrastructure (reference)

## Purpose of this document

This document describes the Suricata + Wazuh + tcpreplay stack that was used
to generate `data/wazuh_alerts.csv`. It is reference
documentation: reproducing the CSV from the raw pcap files requires
rebuilding this setup, but a reader who only wants to reproduce the
evaluation results does not need any of it — the pre-generated CSV committed
in this repository (and mirrored on TUB Cloud) is the canonical pipeline
input.

## Infrastructure overview

The collection stack is shown in thesis Figure 4.2 ("Alert generation and
collection pipeline"). UNSW-NB15 packet captures are replayed with
`tcpreplay` on a dedicated analysis virtual machine, where Suricata inspects
the traffic and writes alerts in EVE JSON format. A Wazuh agent running in a
Docker container on the analysis VM forwards these alerts to the Wazuh
manager (the second half of the stack), which enriches them with agent
identifiers, rule metadata, and timestamps, and stores them in its indexer.
Wazuh thus serves both as the alert store and as the source of a more uniform
record format than the raw Suricata output; the triage pipeline itself never
talks to Suricata directly.

## Components and versions

| Component | Version used | Role |
|---|---|---|
| Suricata | 6.0.1 | Detection engine inspecting the replayed traffic; EVE JSON output |
| Emerging Threats ruleset | 2025-11-17 | All `.rules` files in `/etc/suricata/rules`; no custom or tuned rules |
| tcpreplay | [VERSION] | Replays the UNSW-NB15 pcap files into the monitored interface |
| Wazuh agent (Docker) | 4.14.1 | Tails Suricata's EVE output and ships it to the manager |
| Wazuh manager + indexer | 4.14.1 | Central collection, enrichment, storage, and dashboard |
| DFIR-IRIS | 2.4.24 | Case-management backend (separate host/container; see iris.md) |

Deliberate design choice: the ruleset was not tuned for
UNSW-NB15 traffic. The generated alerts are treated as the output of a fixed
IDS configuration so that the evaluation measures the downstream triage
pipeline, not rule engineering.

## Replay procedure

The UNSW-NB15 pcap files (available on TUB Cloud: [TUB_CLOUD_LINK]) were
replayed with `tcpreplay` on the analysis VM into the interface Suricata
monitors. Every rule match produces an EVE JSON alert; anomalies, metadata,
and protocol-specific records are emitted alongside. No traffic
modification or rate manipulation beyond tcpreplay's replay of the original
captures was applied.

## Exporting alerts from Wazuh

1. In the Wazuh dashboard, filter the collected events to the Suricata
   alerts of the replay window.
2. Export the result table as CSV. The export used for the thesis contains
   7,492 alerts with 114 columns.
3. Save the file as `data/wazuh_alerts.csv` in this repository.

The CSV export flattens the nested EVE/Wazuh document structure: nested
fields become dotted column names (`_source.data.alert.signature`), some
nested values are serialised to strings, and all numerics arrive as text.
`src/preprocessing/alert_schema.py` corrects for this: it reconstructs the
logical groups (network 5-tuple, HTTP transaction, TLS handshake, …) into
nested objects, coerces values to their natural types, and drops empty
values so that absence of a field is explicit.

## Note on reproducibility

Exact alert counts may differ if a new replay is performed, because replay
timing and engine load can shift which packets trigger which rules. The
thesis therefore used a single fixed export of 7,492 alerts as the canonical
input, and the curated 77-alert evaluation set was drawn from it. Reproducing the thesis results means starting from this fixed CSV,
not from a fresh replay.
