# Design and Evaluation of a Local LLM Pipeline for IDS Alert Triage

> **Start here.** This README explains what the repository contains and how to
> obtain or verify the thesis results, from "just read the committed tables"
> to a full re-run (see the reproduction tiers below). For a step-by-step
> walkthrough written for someone who has never seen the project, follow
> [`RUNNING.md`](RUNNING.md) instead.

## What this repository contains

This repository contains the complete code and data for a Master's thesis
pipeline that triages Wazuh/Suricata IDS alerts with a locally hosted LLM
(served via Ollama): each alert is normalised, projected to a configurable
context view, triaged by the model into a structured JSON verdict, passed
through a deterministic case-creation policy, and optionally escalated into a
DFIR-IRIS case. The system design is described in the thesis chapter "System Design and
Architecture" and the evaluation against UNSW-NB15 ground truth in its
evaluation chapter. Four component documents live in `docs/`:
[`docs/pipeline.md`](docs/pipeline.md) (architecture and code map),
[`docs/data.md`](docs/data.md) (every data file), [`docs/iris.md`](docs/iris.md)
(DFIR-IRIS setup), and [`docs/infra.md`](docs/infra.md) (the original
alert-generation infrastructure).

## Repository layout

```
.
├── src/                            # all pipeline and analysis code, grouped by pipeline stage
│   ├── preprocessing/                  # alert normalisation and payload construction
│   │   ├── alert_schema.py                 # normalise the Wazuh CSV export
│   │   ├── agent_view.py                   # MINIMAL/STANDARD/FULL payload views
│   │   ├── network_topology.py             # FULL-view enrichment: host roles, direction
│   │   ├── port_semantics.py               # FULL-view enrichment: port/service hints
│   │   └── batch_stats.py                  # FULL-view enrichment: batch frequency counts
│   ├── triage/                         # LLM triage runners and prompt tooling
│   │   ├── triage_agent_iris.py            # live triage loop: Ollama -> policy -> IRIS
│   │   ├── triage_ablation_prompts.py      # experiment triage runner (prompt versions, seeds)
│   │   ├── build_ablation_5_5_prompts.py   # builds the auditable prompt-arm registry
│   │   ├── select_fewshot_candidates.py    # few-shot exemplar pool selection
│   │   └── show_fewshot_picks.py           # inspect the selected exemplars
│   ├── evaluation/                     # scoring against ground truth, thesis tables
│   │   ├── evaluate_triage_against_gt.py   # score one run against ground truth
│   │   ├── aggregate_metrics.py            # build the cross-model / view-mode tables
│   │   ├── aggregate_ablation_5_5.py       # build the prompt-ablation table
│   │   ├── alpha_analysis.py               # Krippendorff's alpha across seeds
│   │   ├── stratified_analysis.py          # results by signature specificity
│   │   └── case_volume_analysis.py         # case-load the policy gate would open per model
│   └── iris/                           # DFIR-IRIS case creation
│       ├── case_creation_policy.py         # deterministic case-creation gate
│       ├── iris_reporter.py                # DFIR-IRIS case-bundle builder
│       └── create_iris_cases_from_triaged_json.py  # import existing results into IRIS
├── data/
│   ├── wazuh_alerts.csv                # canonical raw alert export, 7,492 alerts (committed)
│   ├── alerts_normalized_full.json     # normalised alerts (committed; regenerable, Step 6)
│   ├── alerts_curated_eval.json        # the 77-alert evaluation set (committed)
│   ├── fewshot_candidate_pool.json     # candidate pool for the few-shot prompt arm
│   ├── signature_specificity.json      # signature-specificity labels
│   └── NUSW-NB15_GT.csv                # ground truth, 86 MB (→ TUB Cloud: https://tubcloud.tu-berlin.de/s/sNjnxNJk3a85ZPA)
├── prompts/                        # prompt-arm registry + few-shot exemplars
├── results/
│   ├── eval/                           # archived per-run evaluation summaries (thesis record)
│   └── tables/                         # aggregated thesis tables (CSV + LaTeX)
├── slurm/                          # SLURM scripts of the original cluster runs
├── docs/                           # pipeline.md, data.md, iris.md, infra.md + design logs
├── run_evaluator_batch.sh          # batch-evaluate all triage outputs into results/eval/
├── reproduce_results.sh            # rebuild + verify the thesis tables (no GPU; Tier 1 below)
├── triage_alerts.sh                # triage your own Wazuh alerts CSV in one command
├── requirements.txt
├── .env.example                    # template for the local .env
└── README.md
```

Raw pcap files and the bulky raw triage outputs are not in the repository
(→ TUB Cloud: https://tubcloud.tu-berlin.de/s/sNjnxNJk3a85ZPA).

## Getting the thesis results without re-running the pipeline

The full pipeline needs a GPU node, Ollama, and hours of model inference. None
of that is required just to obtain or verify the thesis numbers — pick the
tier that matches how deep you want to go:

**Tier 0 — just read them.** The final tables are committed in
`results/tables/`:

- `thesis_table_rq3.*` — Experiment 1, cross-model comparison (Stage 2, RQ3).
- `thesis_table_rq2_enriched.*` — Experiment 2, enriched view-mode ablation
  (Stage 4, RQ2; qwen3:4b excluded — it returned no parseable verdicts in any
  Stage 4 cell).
- `stratified_results.csv` — signature-specificity stratification of RQ3.
- `case_volume.csv` — case load the deterministic policy gate would open per model.
- `stage2_alpha.csv`, `stage4_alpha.csv` — inter-replicate (Krippendorff α)
  agreement for Stage 2 and Stage 4.

The Stage 5 prompt-ablation table (Experiment 3) is committed alongside its
per-seed evaluation summaries at
[`results/eval/stage5/ablation_5_5_summary.csv`](results/eval/stage5/ablation_5_5_summary.csv)
(with `ablation_5_5_alpha.csv` for the agreement scores).

**Tier 1 — rebuild and verify the tables (no GPU, no model, no GT file).**
The per-run evaluation summaries are committed under `results/eval/`, and the
aggregation is deterministic, so one command rebuilds every table and checks
it is byte-identical to the committed version:

```bash
./reproduce_results.sh     # needs only Step 1 below (Python + requirements.txt)
```

**Tier 2 — re-score the raw LLM outputs.** Download
`Triaged_thesis_runs.tar.gz` and `data/NUSW-NB15_GT.csv` from TUB Cloud
(https://tubcloud.tu-berlin.de/s/sNjnxNJk3a85ZPA), check them against the published checksums, extract the
archive at the repository root, and re-run the evaluator over every raw triage
JSON:

```bash
sha256sum -c SHA256SUMS    # both files must print OK
tar -xzf Triaged_thesis_runs.tar.gz
./run_evaluator_batch.sh   # regenerates results/eval/ from the raw outputs
```

```
5b7ef85010aff02cc4a4c172b2946cbaf8708fab4bcfbd03aa667162915bc3e7  Triaged_thesis_runs.tar.gz
6d27542cb6457db599e0a78274ac141fec0296531f00ac5569551a276c5ab1a8  data/NUSW-NB15_GT.csv
```

**Tier 3 — re-run the triage itself** (GPU + Ollama): follow the numbered
steps below; the original cluster runs are in `slurm/` and documented in
[`RUNNING.md`](RUNNING.md).

## Quick-start: reproducing the thesis results

> **If you only want to verify the evaluation results, you need:
> `data/wazuh_alerts.csv`, `data/NUSW-NB15_GT.csv`, Python 3.12+, and Ollama.
> DFIR-IRIS is not required for Steps 1–10.** (Shortcut: see
> ["Getting the thesis results without re-running the pipeline"](#getting-the-thesis-results-without-re-running-the-pipeline)
> above — `./reproduce_results.sh` rebuilds and verifies the thesis tables
> with no model, GPU, or ground-truth file at all.)

All commands run from the repository root.

### Step 1 — Install Python dependencies

Creates an isolated environment with the packages the pipeline needs
(evaluation and aggregation use pandas/numpy; see `requirements.txt`).

Check your Python version first — it must be 3.12 or newer. On macOS the
system Python is too old; install a current one with Homebrew
(`brew install python`) or pyenv.

```bash
python3 --version    # must print 3.12 or higher
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Success looks like: `pip` finishes with "Successfully installed numpy- pandas-
python-dotenv- krippendorff-…" and `python -c "import pandas"` prints nothing.

If this fails: on macOS the most common cause is missing build tools — run
`xcode-select --install` and retry.

### Step 2 — Install and start Ollama

Ollama is the local model server the pipeline talks to; every
triage request goes to its `/api/chat` endpoint.

```bash
brew install ollama     # macOS
ollama serve            # keep this terminal open (or: brew services start ollama)
```

Linux (Ubuntu/Debian): install with the official script from ollama.com:
`curl -fsSL https://ollama.com/install.sh | sh`, then `ollama serve` if it is
not already running as a service.

Success looks like: `curl http://localhost:11434` returns "Ollama is running".

If this fails: another process may already own port 11434, or `ollama serve`
is not running — check with `curl http://localhost:11434`.

### Step 3 — Pull the required models

Downloads the five open-weight models evaluated in the thesis (see the
"Overview of the evaluated models" table there). The tags below are exactly the tags used
on the cluster (see `slurm/stage2_run.sbatch`):

```bash
ollama pull qwen3:4b      # 2.5 GB on disk
ollama pull qwen3:14b     # 9.3 GB
ollama pull qwen3:32b     # 20.2 GB
ollama pull gemma4:e4b    # 9.6 GB
ollama pull gpt-oss:20b   # 13.8 GB
```

The 14B/32B/20B models are several GB each; allow time to download. The thesis
experiments ran on the TU Berlin GPU cluster; on a CPU-only machine
the same results are reproducible but each run takes much longer — expect tens
of minutes to hours per model for the 77-alert set, depending on model size.

**Start with the smallest model.** Whatever machine you have, pull `qwen3:4b`
first and run one experiment (Step 8) end to end with just that tag — it is the
fastest way to confirm the whole pipeline works (Ollama → triage → evaluator)
before committing hours to the larger models. How far you go beyond that depends
on your hardware:

| Your machine | Practical recommendation |
|---|---|
| Laptop / CPU-only, ≤16 GB RAM | `qwen3:4b` (and maybe `gemma4:e4b`) to validate the pipeline; the larger models will run but each can take hours |
| Workstation with a recent GPU (≥16 GB VRAM) | `qwen3:4b` / `qwen3:14b` / `gpt-oss:20b` are comfortable; `qwen3:32b` needs ~24 GB VRAM |
| **TU Berlin GPU cluster (recommended for the full matrix)** | run all five models, including `qwen3:32b`, via the SLURM scripts — see ["Running on a GPU cluster (SLURM)"](#running-on-a-gpu-cluster-slurm) below |

If you have access to the TU Berlin HPC (or any A100-class cluster), that is the
recommended way to reproduce the **full** five-model results; the larger models
are slow or impractical on a personal machine.

Success looks like: `ollama list` shows all five tags.

If this fails: verify Ollama is running (Step 2) and that you have enough free
disk space (~56 GB for all five models).

### Step 4 — Configure environment

The pipeline reads its endpoints and keys from `.env` (loaded via
python-dotenv); this keeps secrets out of the repository.

```bash
cp .env.example .env
```

Open `.env` and confirm:

```
OLLAMA_URL=http://localhost:11434/api/chat
OLLAMA_MODEL=qwen3:14b        # any tag from Step 3; CLI --model overrides it
```

Leave the `IRIS_*` variables as placeholders unless you are doing Step 11
(see [`docs/iris.md`](docs/iris.md)).

Success looks like: `python -c "from dotenv import dotenv_values; print(dotenv_values('.env')['OLLAMA_URL'])"`
prints the URL.

If this fails: check for trailing spaces or stray quotes in the `.env` values.

### Step 5 — Obtain the data files

Two files are required: `data/wazuh_alerts.csv` (committed in this repository)
and `data/NUSW-NB15_GT.csv` (86 MB, too large to commit). Download the ground
truth from TUB Cloud (https://tubcloud.tu-berlin.de/s/sNjnxNJk3a85ZPA) or from the official UNSW-NB15 page,
and place it at `data/NUSW-NB15_GT.csv`.

Background: `wazuh_alerts.csv` was generated by replaying UNSW-NB15 pcap
traffic through the Suricata/Wazuh stack (setup
reference: [`docs/infra.md`](docs/infra.md)). The pcap files that produced it
are also on TUB Cloud. The CSV is the canonical fixed input to all pipeline
experiments — reproducing the evaluation never requires the sensor
infrastructure.

Success looks like: `data/wazuh_alerts.csv` holds 7,492 alert records (~6 MB;
Step 6 verifies the exact count) and `wc -l data/NUSW-NB15_GT.csv` prints
188,914 lines (header + 188,913 events, ~86 MB).

If this fails: a zero-byte or truncated download is the usual cause —
re-download and compare the file size (~86 MB for the ground truth).

### Step 6 — Normalise the alert CSV

Rebuilds the flattened Wazuh CSV export into typed, nested alert records —
the input format every later stage consumes.

```bash
python src/preprocessing/alert_schema.py data/wazuh_alerts.csv data/alerts_normalized_full.json
```

Success looks like: the script prints "Parsed 7492 alerts" and recreates
`data/alerts_normalized_full.json` (~17 MB).

If this fails: check that `data/wazuh_alerts.csv` exists and is not empty
(`wc -l data/wazuh_alerts.csv`).

### Step 7 — Preview a single alert payload (optional sanity check)

Prints the JSON payload that would be sent to the model for the first alert in
STANDARD view — useful for verifying normalisation worked and for seeing the
three grounding levels side by side.

```bash
python src/preprocessing/agent_view.py data/alerts_normalized_full.json STANDARD
```

Run again with `MINIMAL` or `FULL` to compare the three view modes (the FULL
payload gains `topology`, `port_hints`, and `frequency_context` blocks).

Success looks like: "Loaded 7492 alerts" followed by a pretty-printed JSON
payload.

### Step 8 — Experiment 1: Cross-model comparison

Runs the five models under the fixed thesis configuration — prompt v2,
STANDARD view, temperature T=0.3 — on the 77-alert curated evaluation set
(`data/alerts_curated_eval.json`), then scores each run against the
ground truth. The experiment runner is `src/triage/triage_ablation_prompts.py`
(`triage_agent_iris.py` is the live single-run variant without seed control).

```bash
mkdir -p Triaged/local
for MODEL in qwen3:4b qwen3:14b qwen3:32b gemma4:e4b gpt-oss:20b; do
  SAFE=${MODEL//:/_}
  python src/triage/triage_ablation_prompts.py data/alerts_curated_eval.json \
    Triaged/local/triage_${SAFE}.json \
    --model "$MODEL" --prompt-version v2 --mode STANDARD \
    --temperature 0.3 --seed 1 --customer-id 1 --no-case-create
  python src/evaluation/evaluate_triage_against_gt.py \
    --alerts-csv data/wazuh_alerts.csv \
    --triage-json Triaged/local/triage_${SAFE}.json \
    --gt-csv data/NUSW-NB15_GT.csv \
    --summary-json Triaged/local/summary_${SAFE}.json
done
```

Success looks like: per alert, a line such as
`[12/77] 1768… — Suricata: Alert - ET SCAN … High | FP:20 | Investigate | NO CASE | 3500ms`,
then the evaluator prints the confusion matrix and
`Precision=… Recall=… F1=… Accuracy=…`. Parse failures are visible as
`PARSE FAILED` lines and as `"parse_ok": false` records in the output JSON.
Compare the metrics against the cross-model tables in the thesis.

Note on reproducibility: T=0.3 is deliberately non-zero, so a single
seed reproduces the directional findings while exact values vary slightly; the
thesis reports the mean over seeds 1–3. For the full replication, repeat each
run with `--seed 2` and `--seed 3` (that is exactly what
`slurm/stage2_run.sbatch` did on the cluster).

If this fails: verify the model tag was pulled (`ollama list`) and that
`OLLAMA_URL` in `.env` points at the running Ollama instance.

### Step 9 — Experiment 2: View-mode ablation

Measures the effect of grounding level by re-running triage with each of the
three views. The thesis crossed all five models with all three modes
(`slurm/stage4_run.sbatch`); the loop below shows one model — substitute any
tag from Step 3. (qwen3:4b ran but is dropped from the published Stage 4 table
— it returned no parseable verdicts in any cell; see
`thesis_table_rq2_enriched`.)

```bash
MODEL=qwen3:14b; SAFE=${MODEL//:/_}
for MODE in MINIMAL STANDARD FULL; do
  python src/triage/triage_ablation_prompts.py data/alerts_curated_eval.json \
    Triaged/local/triage_${SAFE}_${MODE}.json \
    --model "$MODEL" --prompt-version v2 --mode "$MODE" \
    --temperature 0.3 --seed 1 --customer-id 1 --no-case-create
  python src/evaluation/evaluate_triage_against_gt.py \
    --alerts-csv data/wazuh_alerts.csv \
    --triage-json Triaged/local/triage_${SAFE}_${MODE}.json \
    --gt-csv data/NUSW-NB15_GT.csv \
    --summary-json Triaged/local/summary_${SAFE}_${MODE}.json
done
```

Success looks like: three triage runs and three metric blocks; compare across
MINIMAL/STANDARD/FULL against the view-mode tables in the thesis.

If this fails: same checks as Step 8.

### Step 10 — Experiment 3: Prompt ablation

Compares three system-prompt arms on `gemma4:e4b` — A = v1 baseline,
B = reason-first, C = few-shot — with model "thinking" disabled. The arm is
selected with `--prompt-version A|B|C`; the prompt texts are loaded from the
committed, auditable registry `prompts/ablation_5_5_prompts.json` (built by
`src/triage/build_ablation_5_5_prompts.py`; arm SHAs are recorded in each result's
meta block).

```bash
for ARM in A B C; do
  mkdir -p Triaged/stage5/$ARM
  for SEED in 1 2 3; do
    python src/triage/triage_ablation_prompts.py data/alerts_curated_eval.json \
      Triaged/stage5/$ARM/triage_gemma4_e4b_${ARM}_STANDARD_seed${SEED}.json \
      --model gemma4:e4b --prompt-version "$ARM" --arm "$ARM" --mode STANDARD \
      --temperature 0.3 --seed "$SEED" --no-think --customer-id 1 --no-case-create
  done
done
python src/evaluation/aggregate_ablation_5_5.py   # evaluates every arm/seed and writes
                                       # results/eval/stage5/ablation_5_5_summary.csv
```

Success looks like: nine triage runs, then an aggregation table with one row
per arm. Compare against the prompt-ablation table in the thesis. (The output
paths above match what `aggregate_ablation_5_5.py` expects under its default
`--root Triaged/stage5`.)

If this fails: the registry must exist at `prompts/ablation_5_5_prompts.json`
(it is committed); a `KeyError`/choices error on `--prompt-version` means the
registry was not found or was modified.

### Optional analysis — Case-volume / policy-gate load

Reports, per model, how many DFIR-IRIS cases the deterministic case-creation
gate (`src/iris/case_creation_policy.py`) would open across the cross-model
runs, how many land on ground-truth-positive alerts, and the severity mix of
the cases opened for unconfirmed alerts. No model inference is involved — it is
a deterministic function of the already-logged triage verdicts, so it needs no
GPU. It does need the raw cross-model triage outputs under `Triaged/stage2/`
(from the Tier 2 archive `Triaged_thesis_runs.tar.gz`) and a per-seed details
CSV, which is committed under `results/eval/` (regenerated by
`run_evaluator_batch.sh`).

```bash
python src/evaluation/case_volume_analysis.py \
  --triage-root Triaged/stage2 \
  --gt-details results/eval/stage2/gemma4_e4b/seed1_details.csv \
  --out results/tables/case_volume.csv
```

All three flags default to exactly the values above, so a bare
`python src/evaluation/case_volume_analysis.py` works once the Tier 2 archive
has been extracted.

Success looks like: one row per model written to `results/tables/case_volume.csv`
(cases opened per run, share on ground-truth positives, and severity
breakdown). Compare against the case-volume discussion in the thesis.

If this fails: `FileNotFoundError` on `Triaged/stage2/...` means the Tier 2
archive has not been extracted; the `--gt-details` CSV must exist (run
`run_evaluator_batch.sh`, or use any committed `seed1_details.csv` under
`results/eval/stage2/`).

### Step 11 — DFIR-IRIS case creation (optional, requires Docker)

See [`docs/iris.md`](docs/iris.md) for full setup. Short version: DFIR-IRIS is
not bundled with this repository — you start it from the official
`dfir-iris/iris-web` Docker Compose project:

```bash
git clone https://github.com/dfir-iris/iris-web.git && cd iris-web
cp .env.model .env
docker compose pull && docker compose up -d
# wait ~60 s, open https://localhost:443, retrieve the API key (see docs/iris.md)
# then set IRIS_URL, IRIS_API_KEY, IRIS_VERIFY_TLS in this repo's .env
```

Then either re-run any triage command **without** `--no-case-create`, or load
an existing result file into IRIS without re-running the model:

```bash
python src/iris/create_iris_cases_from_triaged_json.py Triaged/local/triage_qwen3_14b.json \
  --customer-id 1
```

## Running on a GPU cluster (SLURM)

The full five-model matrix — and especially `qwen3:32b` — is slow or
impractical on a personal machine, so the thesis runs were done on the TU Berlin
HPC cluster (SLURM scheduler, A100 GPUs, Ollama served from a Singularity
container). The exact batch scripts used are committed under `slurm/`, one per
experiment:

| Script | Experiment | Matrix |
|---|---|---|
| `slurm/stage2_run.sbatch` | Experiment 1 — cross-model (RQ3) | 5 models × 3 seeds, fixed prompt v2 / STANDARD / T=0.3 |
| `slurm/stage4_run.sbatch` | Experiment 2 — view-mode ablation (RQ2) | 5 models × 3 views × 3 seeds |
| `slurm/stage5_run.sbatch` | Experiment 3 — prompt ablation | gemma4:e4b × 3 arms × 3 seeds |

Each script is a self-contained job: it starts Ollama inside the Singularity
container, waits until the `/api/tags` endpoint answers, `ollama pull`s the
model for that array task, then runs the three seed replicates sequentially and
writes the raw triage JSON under `Triaged/<stage>/`.

**How a model is selected.** `stage2_run.sbatch` is a SLURM *job array* — the
array index picks the model:

```text
0 qwen3:4b   1 qwen3:14b   2 gemma4:e4b   3 qwen3:32b   4 gpt-oss:20b
```

```bash
sbatch slurm/stage2_run.sbatch                 # default #SBATCH --array=3-4 → only qwen3:32b + gpt-oss:20b
sbatch --array=0-4 slurm/stage2_run.sbatch     # the full five-model matrix
sbatch --array=0   slurm/stage2_run.sbatch     # a single model (smoke test on the cluster)
```

**Before you submit — adapt these to your account** (the committed scripts hold
the original author's paths). In each `.sbatch` edit:

- the `#SBATCH --output=` / `--error=` log paths,
- the `BASE_DIR` / `PROJECT_DIR` variables near the top (they point at
  `$HOME/Master_Arbeit/...`),
- the partition / GPU request (`#SBATCH --partition=gpu_short`,
  `--gres=gpu:a100:1`) to match your cluster's queues,
- and make sure the Ollama Singularity image (`ollama.sif`) and a writable
  `ollama_models` directory exist at the paths the script expects (the compute
  node needs internet for `ollama pull`, or the models must be pre-pulled once on
  a login/transfer node).

After the jobs finish, copy `Triaged/` back to your workstation (or stay on the
cluster) and run the same evaluation/aggregation steps as the local path —
`./run_evaluator_batch.sh` then `./reproduce_results.sh` (Tier 2 → Tier 1) — to
turn the raw outputs into the thesis tables. The evaluation and aggregation are
CPU-only and need no GPU.

> If you do **not** have cluster access, you can still reproduce everything on a
> single machine: use `qwen3:4b` for a fast end-to-end check, add the mid-size
> models if your GPU/RAM allows, and rely on Tier 0/1 (committed results) for the
> numbers you cannot regenerate locally.

## Triaging your own alerts

To run the triage agent on your own alert export instead of the thesis data,
use the one-command wrapper (needs Steps 1–3 above: Python env + a running
Ollama with the model pulled):

```bash
./triage_alerts.sh my_alerts.csv                       # qwen3:4b, STANDARD view
./triage_alerts.sh my_alerts.csv -m qwen3:14b -v FULL  # pick model and view
./triage_alerts.sh my_alerts.csv -n 10                 # only the first 10 alerts
```

The CSV must have the same columns as `data/wazuh_alerts.csv` (a standard
Wazuh alert export — see [`docs/data.md`](docs/data.md)). The script
normalises the CSV (Step 6) and runs the triage loop (triage only, no IRIS
cases); results land in `Triaged/local/`.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `PARSE FAILED` lines / `"parse_ok": false` in results | The model emitted non-JSON or truncated output; small models do this occasionally and the pipeline deliberately records rather than repairs it by design | Expected in small numbers — the schema-failure rate is itself a thesis metric. If every alert fails, check the model tag and re-pull the model |
| `urllib.error.URLError: Connection refused` on triage | Ollama is not running, or `OLLAMA_URL` points to the wrong host/port | Start `ollama serve`; confirm `curl http://localhost:11434` answers; check `.env` |
| `ssl.SSLCertVerificationError` when creating IRIS cases | The local IRIS instance uses a self-signed certificate | Set `IRIS_VERIFY_TLS=false` in `.env` (local use only — see docs/iris.md) |
| `Parsed 0 alerts` or `KeyError: '_source.id'` in Step 6 | `wazuh_alerts.csv` is empty, truncated, or not the canonical export | Re-download from TUB Cloud; Step 6 must report "Parsed 7492 alerts" |
| `SyntaxError` at startup (union type hints `int \| None`, or `f-string expression part cannot include a backslash` in `aggregate_metrics.py`) | Python older than 3.12 | Install Python 3.12+ (macOS: `brew install python`), recreate the venv |
| Evaluator prints all-zero metrics | Ground-truth file missing or wrong path | Confirm `data/NUSW-NB15_GT.csv` exists; pass `--gt-csv` explicitly |
