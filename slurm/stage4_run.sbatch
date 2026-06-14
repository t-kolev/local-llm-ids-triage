#!/bin/bash
#SBATCH --job-name=stage4_viewablation
#SBATCH --partition=gpu_short
#SBATCH --gres=gpu:a100:1
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=04:00:00
#SBATCH --output=/home/users/t/tsvetan_k/Master_Arbeit/logs/stage4_%A_%a.log
#SBATCH --error=/home/users/t/tsvetan_k/Master_Arbeit/logs/stage4_%A_%a.err
#SBATCH --array=0-14
# =================================================================
# Stage 4 — Enriched view-mode ablation across ALL FIVE models (answers RQ2).
# Fresh, fully comparable grid: 5 models x 3 views x 3 replicates = 45 runs.
# Uses the refactored agent_view (FULL = topology + port-hints + batch
# frequency enrichment). This is the canonical view-mode ablation reported in
# the thesis (Table thesis_table_rq2_enriched).
#
# Array index = model_idx*3 + view_idx :
#   models: 0 qwen3:4b  1 qwen3:14b  2 gemma4:e4b  3 qwen3:32b  4 gpt-oss:20b
#   views : 0 MINIMAL   1 STANDARD   2 FULL
#   e.g. task 0 = qwen3:4b/MINIMAL ... task 14 = gpt-oss:20b/FULL
#
# Submit ALL 45 runs:        sbatch stage4_run.sbatch
# Submit one cell (e.g. 14): sbatch --array=14 stage4_run.sbatch
#
# NOTE: qwen3:32b and gpt-oss:20b are pulled at job start (needs
# internet on the gpu_short node, per chosen setup).
# =================================================================

set -e

echo "=== Job started: $(date) ==="
echo "Host: $(hostname)"
echo "Job ID: $SLURM_JOB_ID  Array task: $SLURM_ARRAY_TASK_ID"
nvidia-smi
echo ""

BASE_DIR="$HOME/Master_Arbeit"
PROJECT_DIR="$BASE_DIR/Thesis_clean"
LOG_DIR="$BASE_DIR/logs"
TRIAGE_DIR="$PROJECT_DIR/Triaged/stage4"
OLLAMA_SIF="$BASE_DIR/ollama.sif"
OLLAMA_MODELS="$BASE_DIR/ollama_models"

mkdir -p "$LOG_DIR" "$TRIAGE_DIR" "$OLLAMA_MODELS"

# --- pick (model, view) for this array task ----------------------
# Index order is FIXED for reproducibility; do not reorder.
MODELS=("qwen3:4b" "qwen3:14b" "gemma4:e4b" "qwen3:32b" "gpt-oss:20b")
MODES=("MINIMAL" "STANDARD" "FULL")
MODEL="${MODELS[$((SLURM_ARRAY_TASK_ID / 3))]}"
MODE="${MODES[$((SLURM_ARRAY_TASK_ID % 3))]}"
SAFE_MODEL=$(echo "$MODEL" | tr ':' '_')

OUT_SUBDIR="$TRIAGE_DIR/${MODE}/${SAFE_MODEL}"
mkdir -p "$OUT_SUBDIR"

# --- fixed configuration -----------------------------------------
PROMPT="v2"
TEMPERATURE="0.3"
INPUT="data/alerts_curated_eval.json"
# Thinking disabled uniformly across all 5 models for a fair view-ablation
# (consistent with the stage-5 prompt ablation; yields clean JSON from the thinking models). To
# match the older Stage-3 qwen runs instead, set THINK_FLAG="".
THINK_FLAG="--no-think"

echo "Model:       $MODEL"
echo "View:        $MODE"
echo "Prompt:      $PROMPT"
echo "Temperature: $TEMPERATURE"
echo "Think flag:  ${THINK_FLAG:-<thinking on>}"
echo "Output dir:  $OUT_SUBDIR"
echo ""

# --- environment -------------------------------------------------
cd "$BASE_DIR"
module load singularity
source venv/bin/activate
export OLLAMA_URL="http://localhost:11434/api/chat"
export OLLAMA_MODELS="$OLLAMA_MODELS"

# --- start Ollama ------------------------------------------------
echo "=== Starting Ollama ==="
singularity exec --nv \
  --bind "$OLLAMA_MODELS:/root/.ollama/models" \
  "$OLLAMA_SIF" ollama serve \
  > "$LOG_DIR/ollama_stage4_${SLURM_JOB_ID}_${SLURM_ARRAY_TASK_ID}.log" 2>&1 &
OLLAMA_PID=$!

for i in {1..60}; do
  if curl -s http://localhost:11434/api/tags > /dev/null 2>&1; then
    echo "Ollama ready after ${i}s"; break
  fi
  if [ "$i" -eq 60 ]; then
    echo "ERROR: Ollama did not become ready"; kill "$OLLAMA_PID" 2>/dev/null || true; exit 1
  fi
  sleep 1
done

# --- ensure model available (pulls qwen3:32b / gpt-oss:20b if missing) ---
echo ""
echo "=== Ensuring model is available: $MODEL ==="
singularity exec --nv \
  --bind "$OLLAMA_MODELS:/root/.ollama/models" \
  "$OLLAMA_SIF" ollama pull "$MODEL"

# --- 3 sequential replicates -------------------------------------
cd "$PROJECT_DIR"
for SEED in 1 2 3; do
  OUTPUT="$OUT_SUBDIR/triage_${SAFE_MODEL}_${PROMPT}_${MODE}_seed${SEED}_${SLURM_JOB_ID}.json"
  echo ""
  echo "=== ${MODEL} / ${MODE}  Replicate seed=${SEED} ==="
  echo "Output: $OUTPUT"

  time python3 src/triage/triage_ablation_prompts.py "$INPUT" "$OUTPUT" \
    --model "$MODEL" \
    --prompt-version "$PROMPT" \
    --mode "$MODE" \
    --temperature "$TEMPERATURE" \
    --seed "$SEED" \
    $THINK_FLAG \
    --customer-id 1 \
    --no-case-create

  nvidia-smi --query-gpu=memory.used,memory.total --format=csv,noheader \
    > "$OUT_SUBDIR/vram_seed${SEED}_${SLURM_JOB_ID}.txt"
done

echo ""
echo "=== Job finished: $(date) ==="
kill "$OLLAMA_PID" 2>/dev/null || true
