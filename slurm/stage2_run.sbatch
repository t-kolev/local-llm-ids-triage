#!/bin/bash
#SBATCH --job-name=stage2_ablation
#SBATCH --partition=gpu_short
#SBATCH --gres=gpu:a100:1
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=03:00:00
#SBATCH --output=/home/users/t/tsvetan_k/Master_Arbeit/logs/stage2_%A_%a.log
#SBATCH --error=/home/users/t/tsvetan_k/Master_Arbeit/logs/stage2_%A_%a.err
#SBATCH --array=3-4
# =================================================================
# Stage 2 — Model ablation (answers RQ3)
# Matrix = 5 models x 3 replicates. Fixed config: prompt v2, mode
# STANDARD, temperature 0.3. Parallelised across the array (1 model
# per array task); 3 seeds run sequentially inside each task.
#
# Array index -> model:
#   0 qwen3:4b     1 qwen3:14b     2 gemma4:e4b   (ORIGINAL — already run)
#   3 qwen3:32b    4 gpt-oss:20b                  (NEW)
#
# Default array=3-4 runs ONLY the two new models (additive, no
# re-run / overwrite of the originals).
#   - add new models : sbatch stage2_run.sbatch
#   - full 5-model rerun : sbatch --array=0-4 stage2_run.sbatch
#
# NOTE: qwen3:32b and gpt-oss:20b must be present in $OLLAMA_MODELS
# (the "ollama pull" step below needs internet on the compute node;
#  otherwise pre-pull them once on a node that has it).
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
TRIAGE_DIR="$PROJECT_DIR/Triaged/stage2"
OLLAMA_SIF="$BASE_DIR/ollama.sif"
OLLAMA_MODELS="$BASE_DIR/ollama_models"

mkdir -p "$LOG_DIR" "$TRIAGE_DIR" "$OLLAMA_MODELS"

# --- pick model for this array task ------------------------------
# Index order is FIXED for reproducibility: never reorder existing
# entries (0-2); append new models at the end.
MODELS=("qwen3:4b" "qwen3:14b" "gemma4:e4b" "qwen3:32b" "gpt-oss:20b")
MODEL="${MODELS[$SLURM_ARRAY_TASK_ID]}"
SAFE_MODEL=$(echo "$MODEL" | tr ':' '_')

OUT_SUBDIR="$TRIAGE_DIR/${SAFE_MODEL}"
mkdir -p "$OUT_SUBDIR"

# --- fixed configuration -----------------------------------------
PROMPT="v2"
MODE="STANDARD"
TEMPERATURE="0.3"
INPUT="data/alerts_curated_eval.json"

echo "Model:       $MODEL"
echo "Prompt:      $PROMPT"
echo "Mode:        $MODE"
echo "Temperature: $TEMPERATURE"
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
  > "$LOG_DIR/ollama_stage2_${SLURM_JOB_ID}.log" 2>&1 &
OLLAMA_PID=$!

for i in {1..60}; do
  if curl -s http://localhost:11434/api/tags > /dev/null 2>&1; then
    echo "Ollama ready after ${i}s"
    break
  fi
  if [ "$i" -eq 60 ]; then
    echo "ERROR: Ollama did not become ready"
    kill "$OLLAMA_PID" 2>/dev/null || true
    exit 1
  fi
  sleep 1
done

# --- pull model --------------------------------------------------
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
  echo "=== Replicate seed=${SEED} ==="
  echo "Output: $OUTPUT"

  time python3 src/triage/triage_ablation_prompts.py "$INPUT" "$OUTPUT" \
    --model "$MODEL" \
    --prompt-version "$PROMPT" \
    --mode "$MODE" \
    --temperature "$TEMPERATURE" \
    --seed "$SEED" \
    --customer-id 1 \
    --classification-id 1 \
    --no-case-create

  # capture VRAM snapshot at end of each replicate
  nvidia-smi --query-gpu=memory.used,memory.total --format=csv,noheader \
    > "$OUT_SUBDIR/vram_seed${SEED}_${SLURM_JOB_ID}.txt"
done

echo ""
echo "=== Job finished: $(date) ==="
kill "$OLLAMA_PID" 2>/dev/null || true
