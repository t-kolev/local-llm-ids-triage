#!/usr/bin/env bash
# =================================================================
# Rebuild every thesis table from the committed per-run evaluation
# summaries (results/eval/**) and verify the result is identical to
# the committed tables in results/tables/.
#
# Needs only Python + the requirements.txt packages — no GPU, no
# model, no SLURM, no ground-truth file. Works from a plain source
# download (git is not required).
#
# This is "Tier 1" of the reproduction ladder in README.md.
# Re-scoring the raw LLM outputs (Tier 2) or re-running the triage
# itself (full pipeline) is described in README.md / RUNNING.md.
#
# Rebuilt here:
#   results/tables/thesis_table_rq3.{csv,tex}    (src/evaluation/aggregate_metrics.py)
#   results/tables/thesis_table_rq2.{csv,tex}    (src/evaluation/aggregate_metrics.py)
#   results/tables/stratified_results.csv        (src/evaluation/stratified_analysis.py)
# Not rebuilt (need the raw Triaged/ outputs — Tier 2):
#   results/tables/stage2_alpha.csv, stage3_alpha.csv
# =================================================================

set -e

# run from wherever the script lives (the repository root)
cd "$(dirname "$0")"

REBUILT="thesis_table_rq3.csv thesis_table_rq3.tex
         thesis_table_rq2.csv thesis_table_rq2.tex
         stratified_results.csv"

# 1. Keep a reference copy of the committed tables.
REF=$(mktemp -d)
trap 'rm -rf "$REF"' EXIT
cp results/tables/* "$REF"/

# 2. Rebuild the tables in place from results/eval/**.
echo "=== Rebuilding thesis tables from committed results/eval/ ==="
python3 src/evaluation/aggregate_metrics.py
python3 src/evaluation/stratified_analysis.py > /dev/null
echo ""

# 3. Compare each rebuilt table against the committed version.
echo "=== Comparing rebuilt tables against the committed ones ==="
status=0
for f in $REBUILT; do
    if diff -q "results/tables/$f" "$REF/$f" > /dev/null 2>&1; then
        echo "  OK       $f"
    else
        echo "  DIFFERS  $f"
        status=1
    fi
done

echo ""
if [ "$status" -eq 0 ]; then
    echo "SUCCESS: all rebuilt tables are identical to the committed thesis tables."
else
    echo "FAILURE: at least one rebuilt table differs from the committed version." >&2
    echo "         (diff against the reference copies in $REF before this shell exits)" >&2
    trap - EXIT   # keep $REF around for inspection
fi
exit "$status"
