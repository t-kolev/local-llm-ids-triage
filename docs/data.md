# Data files

Every data file involved in the thesis experiments: what it is, where it
comes from, and whether it belongs in git.

## Input files

### `data/wazuh_alerts.csv`

The canonical raw input of the entire pipeline: a CSV export of the Suricata
alerts collected by Wazuh while UNSW-NB15 pcap traffic was replayed through
the sensor stack (setup in [infra.md](infra.md)). Each row is one
Wazuh alert document; the nested JSON structure of the original documents is
flattened into 114 dotted column names (`_source.id`,
`_source.data.src_ip`, `_source.rule.level`, …), which
`src/preprocessing/alert_schema.py` reconstructs. Every experiment in the
thesis starts from this fixed file — the sensor infrastructure is never
needed to reproduce results.

- **Source:** generated once on the thesis infrastructure; committed in this
  repository (also on TUB Cloud: [TUB_CLOUD_LINK]).
- **Format:** CSV, 114 columns, 7,492 alert records plus one header line, ~6 MB.

### `data/NUSW-NB15_GT.csv`

The UNSW-NB15 ground-truth event table (Moustafa & Slay, 2015) used to assign
reference labels. Each row is one labelled attack event with
its time window, 5-tuple, and attack taxonomy.

- **Source:** the official UNSW-NB15 distribution
  (research.unsw.edu.au/projects/unsw-nb15-dataset); mirrored on TUB Cloud:
  [TUB_CLOUD_LINK]. Not committed (86 MB, third-party data).
- **Location:** must be placed at `data/NUSW-NB15_GT.csv`.
- **Format:** CSV, 11 columns (`Start time`, `Last time`, `Attack category`,
  `Attack subcategory`, `Protocol`, `Source IP`, `Source Port`,
  `Destination IP`, `Destination Port`, `Attack Name`, `Attack Reference`),
  188,914 lines, ~86 MB.

### `data/alerts_curated_eval.json`

The 77-alert curated evaluation set on which all replicated experiments run
(see the thesis evaluation chapter): 77 alerts from 23 unique Suricata signatures, 13 of them
ground-truth positive. Committed; treated as a fixed input.

### `data/fewshot_candidate_pool.json` and `data/signature_specificity.json`

Supporting inputs for, respectively, the few-shot prompt arm of the prompt
ablation (built by `src/triage/select_fewshot_candidates.py`) and the
stratified analysis by signature specificity (consumed by
`src/evaluation/stratified_analysis.py`). Both committed.

## The pcap files

The pcap files are the original UNSW-NB15 network captures. They were
replayed with tcpreplay through the Suricata sensor to generate the alerts
— they are **not** read by any code in this repository. They
are large and available only via TUB Cloud: [TUB_CLOUD_LINK]. A reader who
wants to regenerate `wazuh_alerts.csv` from scratch must rebuild the sensor
stack following [infra.md](infra.md); everyone else should use the
pre-generated CSV.

## Generated files

None of the files in this section should be committed when you regenerate
them — they are either git-ignored or already archived in the repository as
the immutable record of the thesis runs.

| File | Created by | Contents |
|---|---|---|
| `data/alerts_normalized_full.json` | Step 6, `src/preprocessing/alert_schema.py` | All 7,492 alerts as typed, nested records. A copy is committed for convenience; regenerating it must produce an equivalent file |
| `Triaged/**/triage_*.json` | Steps 8–10, the triage scripts | One result record per alert (schema in [pipeline.md](pipeline.md)), including the exact payload sent and the parse status. Git-ignored — raw thesis runs are on TUB Cloud |
| `triage_vs_gt_details.csv`, `triage_vs_gt_missed_gt.csv`, `triage_vs_gt_summary.json` | Step 8/9, `src/evaluation/evaluate_triage_against_gt.py` defaults | Per-alert confusion labels, unmatched ground-truth rows, and the metrics summary for one run. Git-ignored |
| `results/eval/**/seedN_*.{json,csv,log}` | `run_evaluator_batch.sh` / `src/evaluation/aggregate_ablation_5_5.py` | Archived per-replicate evaluation summaries of the actual thesis runs. Committed deliberately so the thesis tables can be rebuilt without a GPU — do not overwrite when reproducing |
| `results/tables/*.{csv,tex}` | `src/evaluation/aggregate_metrics.py`, `src/evaluation/stratified_analysis.py` | The aggregated thesis tables. Committed for the same reason |

## Note on the reference labels

Reference labels are assigned by matching each alert back to the ground-truth
table, not by trusting the IDS: under the default
`flow_primary` procedure, an alert is labelled positive when its flow matches
a ground-truth attack row on protocol and the full 5-tuple (either direction)
and the flow start falls inside the attack's time window ± 10 s. A "positive"
model decision means the recommended action is escalatory (Investigate /
Immediate / Contain / Escalate — Monitor and Close count as negative).
Because only 13 of the 77 evaluation alerts are ground-truth
positive, precision is structurally biased against escalation: a model that
escalates everything reaches perfect recall but precision 13/77 ≈ 0.169,
while a model that closes everything reaches 0.831 accuracy with zero recall.
This is why the thesis reports the full confusion matrix and stratified
results rather than any single headline number.
