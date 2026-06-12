#!/bin/bash
#SBATCH --job-name=stage3_views
#SBATCH --partition=gpu_short
#SBATCH --gres=gpu:a100:1
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=04:00:00
#SBATCH --output=/home/users/t/tsvetan_k/Master_Arbeit/logs/stage3_%A_%a.log
#SBATCH --error=/home/users/t/tsvetan_k/Master_Arbeit/logs/stage3_%A_%a.err
#SBATCH --array=0-2
# =================================================================
# Stage 3 — View-mode ablation on Stage 2 winner (answers RQ2)
# 3 views x 3 replicates = 9 runs, parallelised across the array.
#
# EDIT the MODEL line below after Stage 2 completes if the winner
# is not qwen3:14b.
# Submit with: sbatch stage3_run.sbatch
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
TRIAGE_DIR="$PROJECT_DIR/Triaged/stage3"
OLLAMA_SIF="$BASE_DIR/ollama.sif"
OLLAMA_MODELS="$BASE_DIR/ollama_models"

mkdir -p "$LOG_DIR" "$TRIAGE_DIR" "$OLLAMA_MODELS"

# --- winner model (EDIT after Stage 2 if needed) -----------------
MODEL="qwen3:14b"
SAFE_MODEL=$(echo "$MODEL" | tr ':' '_')

# --- pick view for this array task -------------------------------
MODES=("MINIMAL" "STANDARD" "FULL")
MODE="${MODES[$SLURM_ARRAY_TASK_ID]}"

OUT_SUBDIR="$TRIAGE_DIR/${MODE}"
mkdir -p "$OUT_SUBDIR"

# --- fixed configuration -----------------------------------------
PROMPT="v2"
TEMPERATURE="0.3"
INPUT="data/alerts_curated_eval.json"

echo "Model:       $MODEL"
echo "Prompt:      $PROMPT"
echo "Mode:        $MODE"
echo "Temperature: $TEMPERATURE"
echo "Output dir:  $OUT_SUBDIR"
echo ""

cd "$BASE_DIR"
module load singularity
source venv/bin/activate
export OLLAMA_URL="http://localhost:11434/api/chat"
export OLLAMA_MODELS="$OLLAMA_MODELS"

echo "=== Starting Ollama ==="
singularity exec --nv \
  --bind "$OLLAMA_MODELS:/root/.ollama/models" \
  "$OLLAMA_SIF" ollama serve \
  > "$LOG_DIR/ollama_stage3_${SLURM_JOB_ID}.log" 2>&1 &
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

echo ""
echo "=== Ensuring model is available: $MODEL ==="
singularity exec --nv \
  --bind "$OLLAMA_MODELS:/root/.ollama/models" \
  "$OLLAMA_SIF" ollama pull "$MODEL"

cd "$PROJECT_DIR"
for SEED in 1 2 3; do
  OUTPUT="$OUT_SUBDIR/triage_${SAFE_MODEL}_${PROMPT}_${MODE}_seed${SEED}_${SLURM_JOB_ID}.json"
  echo ""
  echo "=== Replicate seed=${SEED} mode=${MODE} ==="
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

  nvidia-smi --query-gpu=memory.used,memory.total --format=csv,noheader \
    > "$OUT_SUBDIR/vram_seed${SEED}_${SLURM_JOB_ID}.txt"
done

echo ""
echo "=== Job finished: $(date) ==="
kill "$OLLAMA_PID" 2>/dev/null || true
