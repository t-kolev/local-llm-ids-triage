# Architecture Reference

Technical reference for the AI SOC-triage pipeline: module roles, data flow,
view modes, the case-creation policy, the LLM contract, and the UNSW-NB15
dataset. For a step-by-step run guide see [`../RUNNING.md`](../RUNNING.md).

> **Code layout:** all modules referenced below live in [`../src/`](../src/);
> input data in [`../data/`](../data/); committed results in
> [`../results/`](../results/). Commands are run from the repository root
> (e.g. `python src/preprocessing/alert_schema.py ...`).

## Project Overview

This is an AI-powered SOC triage pipeline for a Master's thesis. It ingests Wazuh/Suricata security alerts, triages them with an LLM (via Ollama or a cloud endpoint), and creates cases in DFIR-IRIS.

## Pipeline Steps and Commands

### Step 1: Normalize a Wazuh CSV export
```bash
python alert_schema.py wazuh_alerts.csv alerts_normalized_full.json
```

### Step 2: Run triage (with IRIS case creation)
```bash
python triage_agent_iris.py alerts_normalized_full.json triage_results.json \
  --model gpt-oss:20b-cloud \
  --customer-id 1 \
  --mode STANDARD \
  --limit 50
```

Key flags:
- `--mode`: `MINIMAL` | `STANDARD` | `FULL` — controls how much alert context is sent to the LLM
- `--no-case-create`: dry-run triage without writing to IRIS
- `--limit N`: process only the first N alerts

### Step 3: Create IRIS cases from a pre-triaged JSON file
```bash
python create_iris_cases_from_triaged_json.py triage_results.json \
  --customer-id 1
```

### Step 4: Evaluate triage against NUSW-NB15 ground truth
```bash
python evaluate_triage_against_gt.py \
  --alerts-csv wazuh_alerts.csv \
  --triage-json triage_results.json \
  --gt-csv NUSW-NB15_GT.csv
```

### Preview agent payloads (debugging)
```bash
python agent_view.py alerts_normalized_full.json STANDARD
```

## Environment Configuration

Copy `.env` and set:
```
OLLAMA_URL=http://localhost:11434/api/chat   # or cloud endpoint
OLLAMA_MODEL=gpt-oss:20b-cloud
IRIS_URL=https://localhost:443
IRIS_API_KEY=<your key>
IRIS_VERIFY_TLS=false
```

Optional IRIS IDs (used by `iris_reporter.py`):
```
IRIS_EVIDENCE_TYPE_ID=
IRIS_EVENT_CATEGORY_ID=
```

## Architecture

### Data flow
```
wazuh_alerts.csv
    └─► alert_schema.py          → alerts_normalized_full.json
            └─► agent_view.py    → per-alert JSON payload (trimmed by ViewConfig mode)
                    └─► triage_agent_iris.py
                            ├─► call_ollama()            → LLM triage JSON
                            ├─► case_creation_policy.py  → gate: should case be created?
                            └─► iris_reporter.py          → DFIR-IRIS case bundle
```

### Key modules

| File | Role |
|------|------|
| `alert_schema.py` | Parses flat Wazuh CSV into typed `NormalizedAlert` dataclasses, serializes to JSON |
| `agent_view.py` | Loads normalized JSON; `build_agent_payload()` projects each alert to a compact dict based on `ViewConfig` (MINIMAL/STANDARD/FULL) |
| `triage_agent_iris.py` | Main entrypoint: calls Ollama, parses triage JSON response, conditionally creates IRIS cases |
| `case_creation_policy.py` | `should_create_case(triage)` — pure policy logic decoupled from LLM output |
| `iris_reporter.py` | `report_to_iris()` — builds a rich IRIS case bundle (notes, IOCs, assets, timeline, evidence) |
| `create_iris_cases_from_triaged_json.py` | Re-runs IRIS case creation from an existing triage results JSON (no LLM call) |
| `evaluate_triage_against_gt.py` | Evaluates triage decisions against NUSW-NB15 ground truth CSV |

### ViewConfig modes (agent_view.py)
- **MINIMAL**: only essential fields (alert_id, rule level/description, network 5-tuple, IDS signature)
- **STANDARD**: adds HTTP/SMTP/email/TLS/SMB/user_activity/MITRE contexts
- **FULL**: enrichment view — STANDARD plus flow stats, compliance mappings, and extended IDS/TLS fields, **and** three categories of environmental context sourced from outside the raw alert: topology roles (`network.topology`), port-based service hints (`network.port_hints`), and batch-level alert frequency (`frequency_context`). Requires `batch_stats` to be passed to `build_agent_payload()`.

### Case creation policy (case_creation_policy.py)
- **Critical/High**: always create
- **Medium**: create if action is Immediate/Investigate and FP score < 80; otherwise defer to model's `case_should_be_created`
- **Low + Monitor**: create; **Low + Close**: skip
- **Informational**: never create

### LLM contract
The system prompt in `triage_agent_iris.py` requires the model to return strict JSON with: `severity`, `false_positive_score` (0–100), `case_should_be_created`, `case_title`, `case_summary`, `threat_narrative`, `recommended_action` (`type` + `detail`), `case_tags`, `confidence`, `reasoning`.

### Triage result JSON schema
Each entry in the output array contains:
- `meta`: alert_id, model, view_mode, duration_ms, parse_ok, iris_attempted
- `alert_summary`: key network/rule fields
- `payload_sent`: the exact JSON sent to the LLM
- `triage`: parsed LLM response
- `raw_response`: set only on parse failure
- `iris_payload` / `iris_result`: IRIS case creation outcome

## UNSW-NB15 Dataset — Lab Infrastructure

The ground truth CSV (`NUSW-NB15_GT.csv`) comes from the UNSW-NB15 dataset created at the Australian Centre for Cyber Security (ACCS), UNSW Canberra.

### Testbed topology
- Three virtual servers: Server 1 and Server 3 generate normal traffic; Server 2 generates attack traffic
- Two routers interconnecting servers and client networks
  - Router 1 (10.40.85.1 / 10.40.182.1) — tcpdump runs here for packet capture
  - Router 2 (10.40.184.1 / 10.40.183.1)
- A firewall configured in transparent passthrough mode (passes all traffic for analysis)
- Virtual interfaces on servers: 10.40.85.30 and 10.40.184.30

### IP subnet roles (verified from NUSW-NB15_GT.csv)

All three subnets are internal testbed nodes — no real internet traffic exists in the dataset.
Roles were determined by cross-referencing `Source IP` and `Destination IP` across all 174,347 GT attack records:

| Subnet | Role | Detail |
|---|---|---|
| `175.45.176.0/24` | Attack sources | All 174,347 GT attacks originate from these 4 hosts |
| `149.171.126.0/24` | Victim / server hosts | All attacks are destined here (10 hosts) |
| `59.166.0.0/24` | Normal traffic clients | Absent from GT entirely — benign traffic only |
| `10.0.2.15` | Wazuh/Suricata sensor | The monitoring agent; not a traffic participant |

The alerts in `wazuh_alerts.csv` are a **subset from a single PCAP** of the full multi-day experiment. The full dataset has ~2.5 million records; this subset contains 7,492 alerts.

### Traffic generation
- **Normal traffic**: generated by Server 1 and Server 3 simulating real user activity
- **Attack traffic**: generated using **IXIA PerfectStorm**, a commercial traffic generation platform loaded with CVE-based attack behaviors
  - Run 1: 16 hours at 1 attack/second
  - Run 2: 15 hours at 10 attacks/second
  - Total: ~31 hours, ~100 GB raw PCAP

### Attack categories (9 types)
Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, Reconnaissance, Shellcode, Worms

### Capture and feature extraction
- **Capture**: tcpdump on Router 1 → raw PCAP files
- **Flow features**: extracted with **Argus** (network flow stats) and **Bro-IDS / Zeek** (protocol analysis)
- **Custom features**: 12 algorithms written in C# to derive the final **49-feature schema** plus binary label (normal/attack) and attack category

### Dataset split used in this project
- Training set: 175,341 records
- Testing set: 82,332 records

### Key references
- Moustafa, N. & Slay, J. (2015). *UNSW-NB15: a comprehensive data set for network intrusion detection systems*. MilCIS 2015. IEEE.
- Moustafa, N. & Slay, J. (2016). *The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 dataset and the comparison with the KDD99 dataset*. Information Security Journal: A Global Perspective, 25(1–3).

---

### Archived/older scripts
Moved to `archive/` (not part of the final pipeline; see `archive/README.md`):
- `triage_agent.py`: earlier version without IRIS integration
- `triage_with_iris_old.py`: superseded by current `triage_agent_iris.py`
- `triage_alerts_no_cluster.py` / `triage_from_alert_cards.py`: experimental variants
- `extract_alert_cards.py` / `probe_iris_datastore.py`: helper / debug utilities

`Triaged/`: saved result snapshots from various model runs (git-ignored).
