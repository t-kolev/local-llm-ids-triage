#!/usr/bin/env bash
# =================================================================
# Run evaluate_triage_against_gt.py on every surviving cell of
# Stage 2 + Stage 3 (excluding AUTO and excluding the broken
# MINIMAL/qwen3_4b cell). Writes per-replicate summary JSONs into
# Eval/<stage>/<cell>/<seedN>_summary.json
# =================================================================

set -e

# run from wherever the script lives (the repository root)
cd "$(dirname "$0")"

ALERTS_CSV="data/wazuh_alerts.csv"
GT_CSV="data/NUSW-NB15_GT.csv"
EVAL_ROOT="results/eval"
EVALUATOR="src/evaluation/evaluate_triage_against_gt.py"

mkdir -p "$EVAL_ROOT"

# Function: evaluate one triage JSON, write summary to a target path
eval_one () {
    local triage="$1"
    local out_summary="$2"
    local out_details="${out_summary%_summary.json}_details.csv"
    local out_missed="${out_summary%_summary.json}_missed.csv"

    mkdir -p "$(dirname "$out_summary")"

    python3 "$EVALUATOR" \
        --alerts-csv      "$ALERTS_CSV" \
        --triage-json     "$triage" \
        --gt-csv          "$GT_CSV" \
        --positive-mode   action \
        --details-csv     "$out_details" \
        --missed-gt-csv   "$out_missed" \
        --summary-json    "$out_summary" \
        > "${out_summary%_summary.json}_stdout.log"
}

echo "=== Stage 2 (RQ3) — qwen3:4b, qwen3:14b, gemma4:e4b under AUTO+v2 ==="
for triage in Triaged/stage2/*/triage_*.json; do
    cell=$(basename "$(dirname "$triage")")
    fname=$(basename "$triage" .json)
    # parse seed from filename: ...seed1_jobid.json
    seed=$(echo "$fname" | grep -oE 'seed[0-9]+' | head -1)
    out="$EVAL_ROOT/stage2/$cell/${seed}_summary.json"
    echo "  $cell / $seed"
    eval_one "$triage" "$out"
done

echo ""
echo "=== Stage 3 (RQ2) — MINIMAL/STANDARD/FULL × qwen3:14b, qwen3:4b ==="
# Skip: AUTO entirely (= STANDARD on this eval set), and MINIMAL/qwen3_4b (broken)
for view in MINIMAL STANDARD FULL; do
    for model_dir in Triaged/stage3/$view/qwen3_14b Triaged/stage3/$view/qwen3_4b; do
        [ -d "$model_dir" ] || continue
        model=$(basename "$model_dir")
        # Skip the known-broken cell
        if [ "$view" = "MINIMAL" ] && [ "$model" = "qwen3_4b" ]; then
            echo "  $view / $model — SKIPPED (Ollama-layer failure)"
            continue
        fi
        for triage in "$model_dir"/triage_*.json; do
            [ -e "$triage" ] || continue
            fname=$(basename "$triage" .json)
            seed=$(echo "$fname" | grep -oE 'seed[0-9]+' | head -1)
            out="$EVAL_ROOT/stage3/$view/$model/${seed}_summary.json"
            echo "  $view / $model / $seed"
            eval_one "$triage" "$out"
        done
    done
done

echo ""
echo "=== Stage 4 (RQ2 enriched) — MINIMAL/STANDARD/FULL × all 5 models ==="
# Fresh full grid; auto-discover every view/model present (no skips).
for view_dir in Triaged/stage4/*; do
    [ -d "$view_dir" ] || continue
    view=$(basename "$view_dir")
    for model_dir in "$view_dir"/*; do
        [ -d "$model_dir" ] || continue
        model=$(basename "$model_dir")
        for triage in "$model_dir"/triage_*.json; do
            [ -e "$triage" ] || continue
            fname=$(basename "$triage" .json)
            seed=$(echo "$fname" | grep -oE 'seed[0-9]+' | head -1)
            out="$EVAL_ROOT/stage4/$view/$model/${seed}_summary.json"
            echo "  $view / $model / $seed"
            eval_one "$triage" "$out"
        done
    done
done

echo ""
echo "=== Inter-replicate agreement (Krippendorff alpha) ==="
# Regenerate alpha CSVs so they include any newly added models/cells.
[ -d Triaged/stage2 ] && python3 src/evaluation/alpha_analysis.py --root Triaged/stage2 --out results/tables/stage2_alpha.csv || true
[ -d Triaged/stage3 ] && python3 src/evaluation/alpha_analysis.py --root Triaged/stage3 --out results/tables/stage3_alpha.csv || true
[ -d Triaged/stage4 ] && python3 src/evaluation/alpha_analysis.py --root Triaged/stage4 --out results/tables/stage4_alpha.csv || true

echo ""
echo "=== Done. Summaries written under $EVAL_ROOT/ ==="
find "$EVAL_ROOT" -name "*_summary.json" | sort