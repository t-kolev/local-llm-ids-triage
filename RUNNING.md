# RUNNING GUIDE — AI-Powered SOC Alert Triage (Master's Thesis)

> **Audience: a complete beginner.** This document assumes you have *never*
> seen this project and explains everything from "clone the repo" to
> "reproduce the tables in the thesis." Read it top to bottom the first time.
>
> **Convention:** every command below is run **from the repository root**
> (the folder containing `src/`, `data/`, `results/`). Code lives in `src/`,
> inputs in `data/`, outputs in `results/`.

---

## 0. What this project does (the 30-second version)

It takes raw security alerts from a Wazuh/Suricata sensor, asks a Large
Language Model (LLM) to **triage** each alert the way a SOC (Security
Operations Center) analyst would — assign a severity, decide if it is a false
positive, decide whether a case should be opened, and write a short narrative —
and then optionally opens a real case in **DFIR-IRIS**.

The thesis then **measures how good the LLM is** by comparing its decisions
against the known ground truth of the public **UNSW-NB15** dataset.

```
 data/wazuh_alerts.csv              (raw alerts exported from Wazuh)
        │  src/preprocessing/alert_schema.py
        ▼
 data/alerts_normalized_full.json   (clean, structured alerts)
        │  src/preprocessing/agent_view.py   (trims each alert to MINIMAL / STANDARD / FULL detail)
        ▼
 LLM payload  ──►  src/triage/triage_agent_iris.py  /  src/triage/triage_ablation_prompts.py
        │              ├─► Ollama (the LLM)              → triage decision (JSON)
        │              ├─► src/iris/case_creation_policy.py   → should we open a case?
        │              └─► src/iris/iris_reporter.py          → DFIR-IRIS case (optional)
        ▼
 triage_results.json                (the model's decisions)
        │  src/evaluation/evaluate_triage_against_gt.py  (+ data/NUSW-NB15_GT.csv ground truth)
        ▼
 results/eval/.../seedN_summary.json   (precision / recall / F1 per run)
        │  src/evaluation/aggregate_metrics.py
        ▼
 results/tables/thesis_table_rq3.{csv,tex} + thesis_table_rq2_enriched.{csv,tex}   (the tables in the thesis)
```

---

## 1. Prerequisites

| You need | Why | Required for |
|---|---|---|
| **Python 3.13** (3.12+ required) | runs all the scripts | everything |
| **Ollama** ([ollama.com](https://ollama.com)) | serves the local LLMs | running triage yourself |
| ~16–40 GB GPU VRAM | the bigger models (qwen3:14b/32b) need a GPU | running large models |
| **`data/NUSW-NB15_GT.csv`** (~86 MB) | ground-truth labels for evaluation | the evaluation step only |
| **DFIR-IRIS** instance | case-management target | *optional* — only if creating real cases |
| **SLURM + Singularity** | HPC cluster batch jobs | *optional* — only to reproduce the cluster experiments |

> **You do NOT need a GPU, Ollama, or the cluster to reproduce the thesis
> tables.** The per-run evaluation summaries are committed under `results/eval/`,
> so you can jump straight to
> [Section 6](#6-shortcut-regenerate-the-thesis-tables-no-gpu-needed).

### 1.1 The ground-truth file (`data/NUSW-NB15_GT.csv`)

This 86 MB file is **not committed** (it is a redistribution-restricted public
dataset and too large to version). Download the UNSW-NB15 ground-truth CSV from
the official source and place it at `data/NUSW-NB15_GT.csv`:

- UNSW-NB15 dataset: https://research.unsw.edu.au/projects/unsw-nb15-dataset
  (use the GT / labelled flow file; see
  [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) → "UNSW-NB15 Dataset" for
  exactly what columns are expected).

Without this file the **triage** step still works; only the **evaluation** step
needs it.

---

## 2. One-time setup

```bash
# 1. Get the code
git clone https://github.com/t-kolev/Thesis_clean.git
cd Thesis_clean
git checkout final-submission          # this branch = the final submission

# 2. Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate               # Windows: venv\Scripts\activate

# 3. Install Python dependencies
pip install --upgrade pip
pip install -r requirements.txt

# 4. Create your secrets file from the template
cp .env.example .env
#    then open .env and fill in values (see Section 2.1)
```

### 2.1 Configure `.env`

`.env` holds secrets and **is never committed**. The template `.env.example`
documents every variable. For pure local reproduction (no IRIS), the defaults
are fine — you only need a running Ollama at `OLLAMA_URL`:

```
OLLAMA_URL=http://localhost:11434/api/chat
OLLAMA_MODEL=qwen3:14b
OLLAMA_API_KEY=            # blank for a local server
IRIS_URL=                  # leave blank unless creating real IRIS cases
IRIS_API_KEY=
IRIS_VERIFY_TLS=false
```

### 2.2 Install Ollama and pull a model

```bash
# Install Ollama from https://ollama.com, then start the server:
ollama serve            # leave running in its own terminal

# In another terminal, pull a model used in the thesis:
ollama pull qwen3:14b   # others: qwen3:4b, qwen3:32b, gemma4:e4b, gpt-oss:20b
```

---

## 3. Run the pipeline end-to-end (single machine)

This is the simplest way to see the whole thing work on your own laptop/server.
Run everything from the repository root.

> **Shortcut:** `./triage_alerts.sh <alerts.csv>` wraps Steps 1 and 3 into one
> command (triage only, no IRIS cases) — handy for triaging your own alert
> export. The steps below show the individual stages.

### Step 1 — Normalize the raw alerts

Turns the flat Wazuh CSV into structured JSON.

```bash
python src/preprocessing/alert_schema.py data/wazuh_alerts.csv data/alerts_normalized_full.json
```

`data/wazuh_alerts.csv` ships with the repo, so this works out of the box.

### Step 2 — (Optional) Preview what the LLM will see

Before spending model time, look at the exact payload for each detail level:

```bash
python src/preprocessing/agent_view.py data/alerts_normalized_full.json STANDARD   # or MINIMAL / FULL
```

### Step 3 — Run triage

The main driver calls the LLM for every alert, applies the case-creation
policy, and (unless told otherwise) creates IRIS cases.

```bash
# Safe "dry run" — triage only, NO IRIS cases, first 50 alerts:
python src/triage/triage_agent_iris.py data/alerts_normalized_full.json triage_results.json \
  --model qwen3:14b \
  --mode STANDARD \
  --no-case-create \
  --limit 50
```

Key flags:
- `--mode MINIMAL|STANDARD|FULL` — how much context the LLM gets (see
  [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) → "ViewConfig modes").
- `--no-case-create` — triage only; do **not** write to IRIS. **Use this for
  reproduction.**
- `--limit N` — only the first N alerts (great for a quick test).
- `--customer-id 1` — IRIS customer id (only matters if creating cases).

The output `triage_results.json` is an array; each entry has `meta`,
`alert_summary`, `payload_sent`, `triage` (the model's decision), and — if cases
were created — `iris_payload`/`iris_result`.

### Step 4 — (Optional) Create IRIS cases from existing triage output

If you triaged with `--no-case-create` and later want the cases:

```bash
python src/iris/create_iris_cases_from_triaged_json.py triage_results.json --customer-id 1
```

### Step 5 — Evaluate against ground truth

Needs `data/NUSW-NB15_GT.csv` (see
[Section 1.1](#11-the-ground-truth-file-datanusw-nb15_gtcsv)).

```bash
python src/evaluation/evaluate_triage_against_gt.py \
  --alerts-csv   data/wazuh_alerts.csv \
  --triage-json  triage_results.json \
  --gt-csv       data/NUSW-NB15_GT.csv \
  --positive-mode action \
  --match-mode   flow_primary \
  --summary-json my_summary.json \
  --details-csv  my_details.csv \
  --missed-gt-csv my_missed.csv
```

- `--match-mode flow_primary` is the **primary** metric used in the thesis.
  The alternatives `strict_alert` and `host_pair_episode` are sensitivity
  bounds — see [`docs/EVAL_GT_MATCHING_LOG.md`](docs/EVAL_GT_MATCHING_LOG.md).
- `my_summary.json` now contains TP/FP/FN/TN, precision, recall, F1, accuracy.

---

## 4. The thesis experiments (what the numbers in the thesis come from)

The thesis runs the pipeline as a controlled experiment matrix. Each "stage"
is one research question. The SLURM batch scripts that ran them on the HPC
cluster are in [`slurm/`](slurm/).

| Stage | Research Q | What varies | Matrix | Script |
|---|---|---|---|---|
| **Stage 2** | RQ3 — which model? | the model (5 of them) | 5 models × 3 seeds | `slurm/stage2_run.sbatch` |
| **Stage 4** | RQ2 — how much context? | view mode, all models | 5 models × 3 views × 3 seeds = 45 | `slurm/stage4_run.sbatch` |
| **Stage 5** | prompt design | prompt arm A/B/C | 1 model × 3 arms × 3 seeds | `slurm/stage5_run.sbatch` |

All stages hold everything else fixed (prompt v2 except Stage 5, temperature
0.3, `--no-case-create`, eval set = `data/alerts_curated_eval.json`, 3 seeds)
and write raw outputs to `Triaged/<stage>/...` (git-ignored local output).

### 4.1 Running a stage on the cluster

The cluster jobs run Ollama **inside a Singularity container** (`ollama.sif`)
with models cached in `ollama_models/`. Both live one directory **above** the
repo (in `~/Master_Arbeit/`), because they are large runtime artifacts, not
code. The sbatch scripts already point there and `cd` into the repo before
calling `python3 src/...`.

```bash
# from ~/Master_Arbeit (the parent of this repo):
sbatch Thesis_clean/slurm/stage2_run.sbatch          # default: the 2 new models
sbatch --array=0-4 Thesis_clean/slurm/stage2_run.sbatch   # full 5-model rerun
sbatch Thesis_clean/slurm/stage4_run.sbatch          # full 45-run grid
sbatch Thesis_clean/slurm/stage5_run.sbatch          # prompt ablation
```

Each array task: starts Ollama → pulls its model → runs 3 seeds → records a
VRAM snapshot. Read the header comment block at the top of each `.sbatch` for
the exact array-index → (model, view) mapping.

> ⚠️ These scripts are tuned for a specific SLURM cluster (partition
> `gpu_short`, A100 GPUs, `module load singularity`). On a different cluster
> you will need to adjust the `#SBATCH` lines and the module name. They are
> included for transparency/reproducibility, not as turnkey scripts for an
> arbitrary machine.

### 4.2 Turning raw outputs into evaluation summaries

After a stage finishes, `Triaged/<stage>/...` holds raw triage JSON. Score all
of it against ground truth in one go:

```bash
./run_evaluator_batch.sh
```

This walks every Stage 2/3/4 cell, runs `src/evaluation/evaluate_triage_against_gt.py` on
each seed, and writes `results/eval/<stage>/<cell>/seedN_summary.json`
(+ details/missed CSVs). It also regenerates the Krippendorff-alpha agreement
CSVs (`results/tables/stage{2,3,4}_alpha.csv`) via `src/evaluation/alpha_analysis.py`.

For the Stage 5 prompt ablation, use its dedicated aggregator instead (it also
computes parse-validity and reliability):

```bash
python src/evaluation/aggregate_ablation_5_5.py     # Triaged/stage5 -> results/eval/stage5
```

---

## 5. From summaries to the thesis tables

```bash
# RQ2 + RQ3 tables (Stage 2 + Stage 4) — reads results/eval + alpha CSVs:
python src/evaluation/aggregate_metrics.py
#   -> results/tables/thesis_table_rq3.csv / .tex            (model comparison, RQ3)
#   -> results/tables/thesis_table_rq2_enriched.csv / .tex   (view-mode comparison, RQ2; needs results/eval/stage4)

# Stratified analysis (signature-specificity split — a key thesis finding):
python src/evaluation/stratified_analysis.py
#   -> results/tables/stratified_results.csv

# Inter-replicate agreement (Krippendorff α).
# From raw triage outputs:
python src/evaluation/alpha_analysis.py --root Triaged/stage2 --out results/tables/stage2_alpha.csv
# Or, without the bulky raw outputs, straight from the committed evaluator
# details CSVs (identical scores — this is how stage4_alpha.csv is built):
python src/evaluation/alpha_analysis.py --details-root results/eval/stage4 --out results/tables/stage4_alpha.csv
```

---

## 6. SHORTCUT: regenerate the thesis tables (no GPU needed)

Because the **per-run evaluation summaries are committed** under
`results/eval/`, you can rebuild the thesis tables on any laptop, with no model,
no GPU, and no ground-truth file:

```bash
source venv/bin/activate            # after the Section 2 setup
./reproduce_results.sh
```

The script runs `src/evaluation/aggregate_metrics.py` (committed
`results/eval/*.json` → `results/tables/thesis_table_*`) and
`src/evaluation/stratified_analysis.py` (→ `results/tables/stratified_results.csv`),
then verifies every rebuilt table is byte-identical to the committed version.

This is the fastest way for an examiner to verify that the committed results
produce the numbers reported in the thesis.

---

## 7. Repository layout

```
Thesis_clean/
├── README.md              ← start here (overview + quickstart)
├── RUNNING.md             ← this file (full beginner guide)
├── LICENSE
├── requirements.txt  .env.example  .gitignore
├── run_evaluator_batch.sh ← batch-evaluate all cluster outputs
│
├── src/                   ← all pipeline + analysis code
│   ├── alert_schema.py            Wazuh CSV → normalized JSON
│   ├── agent_view.py              project each alert to MINIMAL/STANDARD/FULL
│   ├── triage_agent_iris.py       MAIN triage driver (LLM + policy + IRIS)
│   ├── triage_ablation_prompts.py experiment driver used by the SLURM stages
│   ├── case_creation_policy.py    "should a case be created?" logic
│   ├── iris_reporter.py           builds the DFIR-IRIS case bundle
│   ├── create_iris_cases_from_triaged_json.py
│   ├── evaluate_triage_against_gt.py   score triage vs. UNSW-NB15 GT
│   ├── network_topology.py  port_semantics.py  batch_stats.py   (FULL-mode enrichment)
│   ├── aggregate_metrics.py       RQ2/RQ3 tables
│   ├── aggregate_ablation_5_5.py  prompt-ablation table
│   ├── stratified_analysis.py     per-stratum F1 (signature specificity)
│   ├── alpha_analysis.py          Krippendorff inter-replicate agreement
│   └── build_ablation_5_5_prompts.py  select_fewshot_candidates.py  show_fewshot_picks.py
│
├── data/                  ← inputs
│   ├── wazuh_alerts.csv               raw alerts (7,492 rows from one PCAP)
│   ├── alerts_normalized_full.json    normalized alerts
│   ├── alerts_curated_eval.json       curated 77-alert evaluation set
│   ├── signature_specificity.json     high/low specificity strata
│   ├── fewshot_candidate_pool.json    few-shot exemplar candidate pool
│   └── NUSW-NB15_GT.csv               ground truth (download separately — Section 1.1)
│
├── prompts/               ← prompt-ablation material
│   ├── ablation_5_5_prompts.json
│   └── fewshot_5_5/
│
├── results/               ← all outputs (committed)
│   ├── eval/              per-run evaluation summaries (the reproducible results)
│   └── tables/            thesis_table_*.{csv,tex}, stratified_results.csv, *_alpha.csv
│
├── slurm/                 ← HPC batch scripts (Stage 2 / 4 / 5)
└── docs/                  ← ARCHITECTURE.md, CHANGELOG.md, design logs
```

**Docs to read for depth (`docs/`):**
- `ARCHITECTURE.md` — architecture, module table, view modes, dataset description.
- `CHANGELOG.md` — every code change, newest first.
- `REFACTOR_LOG.md`, `EVAL_GT_MATCHING_LOG.md` — design notes for the two
  biggest changes.

---

## 8. Troubleshooting

| Symptom | Fix |
|---|---|
| `ConnectionRefused` / triage hangs | Ollama isn't running. `ollama serve` and check `OLLAMA_URL` in `.env`. |
| `model not found` | `ollama pull <model>` first (e.g. `qwen3:14b`). |
| Evaluation errors about missing GT | Put the file at `data/NUSW-NB15_GT.csv` (Section 1.1). |
| `ModuleNotFoundError: agent_view` | Run scripts from the **repo root** as `python src/<script>.py` (so `src/` is on the path). |
| `aggregate_metrics.py`: "No Stage 2 summaries found" | You need `results/eval/stage2/...` — committed on this branch; make sure you're on `final-submission`. |
| IRIS TLS errors | Set `IRIS_VERIFY_TLS=false` for a self-signed lab instance, or just use `--no-case-create`. |
| Thinking models emit non-JSON | The ablation driver passes `--no-think` for clean JSON; do the same. |

---

*For the scientific framing (research questions, dataset provenance, the
topology-leakage caveat on FULL mode), see
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and the thesis itself.*
