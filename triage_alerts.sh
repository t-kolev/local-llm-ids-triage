#!/usr/bin/env bash
# =================================================================
# Triage your own alerts: take a Wazuh alerts CSV export, normalise
# it, and run the LLM triage agent over it in one command.
#
#   ./triage_alerts.sh <alerts.csv> [options]
#
# Options:
#   -o <file>   output JSON         (default: Triaged/local/triage_<csv-name>_<model>.json)
#   -m <model>  Ollama model tag    (default: $OLLAMA_MODEL or qwen3:4b)
#   -v <view>   MINIMAL|STANDARD|FULL  (default: STANDARD — the thesis configuration)
#   -n <N>      triage only the first N alerts
#
# Requirements:
#   * the CSV must have the same columns as data/wazuh_alerts.csv
#     (a standard Wazuh alert export; see docs/data.md)
#   * Ollama must be running with the model pulled
#     (ollama serve; ollama pull <model> — README Steps 2-3)
#   * Python env from requirements.txt (README Step 1)
#
# Triage only — no DFIR-IRIS cases are created (the live loop with
# case creation is src/triage/triage_agent_iris.py, see RUNNING.md Section 4).
# =================================================================

set -e

# run from wherever the script lives (the repository root)
cd "$(dirname "$0")"

usage() { sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }

[ $# -ge 1 ] || usage
CSV="$1"; shift
[ -f "$CSV" ] || { echo "ERROR: input CSV not found: $CSV" >&2; exit 1; }

MODEL="${OLLAMA_MODEL:-qwen3:4b}"
VIEW="STANDARD"
OUT=""
LIMIT=""

while getopts "o:m:v:n:" opt; do
    case "$opt" in
        o) OUT="$OPTARG" ;;
        m) MODEL="$OPTARG" ;;
        v) VIEW="$OPTARG" ;;
        n) LIMIT="$OPTARG" ;;
        *) usage ;;
    esac
done

name=$(basename "$CSV" .csv)
model_slug=$(echo "$MODEL" | tr ':/' '__')
[ -n "$OUT" ] || OUT="Triaged/local/triage_${name}_${model_slug}.json"
NORMALIZED="${OUT%.json}_normalized.json"
mkdir -p "$(dirname "$OUT")"

echo "=== Step 1/2: normalise $CSV ==="
python3 src/preprocessing/alert_schema.py "$CSV" "$NORMALIZED"

echo ""
echo "=== Step 2/2: triage with $MODEL ($VIEW view) ==="
python3 src/triage/triage_agent_iris.py "$NORMALIZED" "$OUT" \
    --model "$MODEL" \
    --mode "$VIEW" \
    --customer-id 1 \
    --no-case-create \
    ${LIMIT:+--limit "$LIMIT"}

echo ""
echo "=== Done ==="
echo "Normalised alerts: $NORMALIZED"
echo "Triage results:    $OUT"
echo ""
echo "To score the results against the UNSW-NB15 ground truth (needs data/NUSW-NB15_GT.csv):"
echo "  python3 src/evaluation/evaluate_triage_against_gt.py --alerts-csv $CSV --triage-json $OUT"
