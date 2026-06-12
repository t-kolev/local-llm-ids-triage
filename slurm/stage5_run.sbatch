#!/bin/bash
#SBATCH --job-name=stage5_promptablation
#SBATCH --partition=gpu_short
#SBATCH --gres=gpu:a100:1
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=03:00:00
#SBATCH --output=/home/users/t/tsvetan_k/Master_Arbeit/logs/stage5_%A_%a.log
#SBATCH --error=/home/users/t/tsvetan_k/Master_Arbeit/logs/stage5_%A_%a.err
#SBATCH --array=0-2
# =================================================================
# Stage 5 — Prompt-technique ablation
# ONE model (gemma4:e4b) x 3 prompt arms x 3 replicates = 9 runs.
# Array parallelises across the 3 arms; seeds run sequentially.
# Fixed config (matches the stage-2/3 regime): mode STANDARD, temperature 0.3,
# seeds 1/2/3, eval set = alerts_curated_eval.json (77 alerts),
# think disabled, no IRIS case creation. ONLY the system prompt varies.
# Submit with: sbatch stage5_run.sbatch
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
TRIAGE_DIR="$PROJECT_DIR/Triaged/stage5"
OLLAMA_SIF="$BASE_DIR/ollama.sif"
OLLAMA_MODELS="$BASE_DIR/ollama_models"

mkdir -p "$LOG_DIR" "$TRIAGE_DIR" "$OLLAMA_MODELS"

# --- pick arm for this array task --------------------------------
ARMS=("A" "B" "C")
ARM="${ARMS[$SLURM_ARRAY_TASK_ID]}"

# --- fixed configuration -----------------------------------------
MODEL="gemma4:e4b"
SAFE_MODEL=$(echo "$MODEL" | tr ':' '_')
MODE="STANDARD"
TEMPERATURE="0.3"
INPUT="data/alerts_curated_eval.json"

OUT_SUBDIR="$TRIAGE_DIR/${ARM}"
mkdir -p "$OUT_SUBDIR"

echo "Arm:         $ARM"
echo "Model:       $MODEL"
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
  > "$LOG_DIR/ollama_stage5_${SLURM_JOB_ID}_${SLURM_ARRAY_TASK_ID}.log" 2>&1 &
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

# --- ensure model available --------------------------------------
echo ""
echo "=== Ensuring model is available: $MODEL ==="
singularity exec --nv \
  --bind "$OLLAMA_MODELS:/root/.ollama/models" \
  "$OLLAMA_SIF" ollama pull "$MODEL"

# --- 3 sequential replicates -------------------------------------
cd "$PROJECT_DIR"
for SEED in 1 2 3; do
  OUTPUT="$OUT_SUBDIR/triage_${SAFE_MODEL}_${ARM}_${MODE}_seed${SEED}_${SLURM_JOB_ID}.json"
  echo ""
  echo "=== Arm ${ARM}  Replicate seed=${SEED} ==="
  echo "Output: $OUTPUT"

  time python3 src/triage/triage_ablation_prompts.py "$INPUT" "$OUTPUT" \
    --model "$MODEL" \
    --prompt-version "$ARM" \
    --arm "$ARM" \
    --mode "$MODE" \
    --temperature "$TEMPERATURE" \
    --seed "$SEED" \
    --no-think \
    --customer-id 1 \
    --no-case-create

  nvidia-smi --query-gpu=memory.used,memory.total --format=csv,noheader \
    > "$OUT_SUBDIR/vram_seed${SEED}_${SLURM_JOB_ID}.txt"
done

echo ""
echo "=== Job finished: $(date) ==="
kill "$OLLAMA_PID" 2>/dev/null || true
