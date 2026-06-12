# Log — Multi-mode GT matching in `evaluate_triage_against_gt.py`

**Recorded:** 2026-06-01 (documenting an earlier change; verified against the current file)
**Scope:** `evaluate_triage_against_gt.py` only. No triage code, no triage result files, no action-mapping or metric logic changed.

---

## 1. Why

The evaluator previously matched Suricata alerts to UNSW-NB15 GT with a single
procedure: strict per-alert 5-tuple + ±2 s time window. We added **three**
matching procedures so the thesis can report results side-by-side as a
sensitivity analysis in the thesis, rather than depending on one arbitrary matching
choice. The convention follows Sarhan et al. (2021, NF-UNSW-NB15) and
CIC-UNSW-NB15 re-labellings.

`flow_primary` is the **primary** reported metric; the other two are bounds.

| Mode | Unit | Key | Time predicate | Default tol |
|---|---|---|---|---|
| `strict_alert` | per alert | proto + full 5-tuple (bidirectional) | alert.ts in GT [start,end] ±tol | 2 s |
| `flow_primary` | per flow (collapsed by `flow_id`) | proto + full 5-tuple (bidirectional) | flow.start in GT [start,end] ±tol | 10 s |
| `host_pair_episode` | per flow | proto + (src_host, dst_host), **ports ignored** | flow.start in GT [start,end] ±tol | 60 s |

The ±10 s for `flow_primary` is justified by tcpreplay timing drift
(appneta/tcpreplay issues #418/#419): ±2 s is too tight for replay variance,
±60 s is the loose sensitivity bound.

---

## 2. What changed (verified present in the current file)

1. **`--match-mode {strict_alert, flow_primary, host_pair_episode}`**, default
   `flow_primary` (argparse ~L85–93).
2. **`--tolerance-seconds <int>`** override; per-mode defaults `{strict:2, flow:10, host_pair:60}`
   via `_DEFAULT_TOL` (~L45–47, L97–102, applied L465). Replaced the old
   `--time-tolerance-seconds`. The old `exact|bidirectional` direction flag is gone.
3. **`load_alerts()`** now also reads `flow_id` (`_source.data.flow_id`) and
   `flow.start` (`_source.data.flow.start` → `flow_start_raw`) — needed by the flow modes (L193–194).
4. **Three new functions** lifted from the `eval_all_modes.py` reference probe:
   - `_build_flow_table()` (L369) — one representative row per `flow_id` (earliest `flow_start`).
   - `_build_gt_df()` (L390) — GT row dicts → DataFrame with UTC `start_dt`/`end_dt`.
   - `_match_flows_to_gt(flows, gt, match_ports, tol_s)` (L401) — returns the set of
     `flow_id`s matching any GT row. `match_ports=True` → full 5-tuple (flow_primary);
     `match_ports=False` → host-pair only (host_pair_episode). Both directions checked
     (forward + reverse).
5. **`main()` dispatcher** (L488–512):
   - `strict_alert` → existing per-alert matcher (`time_tolerance_seconds`).
   - `flow_primary` / `host_pair_episode` → build flow + GT DataFrames, compute
     `gt_positive_flow_ids`, then label each alert by `flow_id` membership
     (`match_ports = (mode == "flow_primary")`).
6. **Summary JSON `inputs` block** now records `match_mode` and `tolerance_seconds` (L644–645).

Everything downstream (action→binary mapping, confusion matrix, precision/recall/F1,
output schema) is unchanged.

### Type-coercion pitfalls handled
- `_source.id` read as `str` (float storage loses precision; must match string `meta.alert_id`).
- Ports: alert side string, GT side int → both coerced to `Int64`.
- Proto: alert uppercase+whitespace, GT lowercase → lowercase + strip both sides.
- `flow.start` (ISO8601 w/ tz) and GT `Start time`/`Last time` (epoch seconds) → both to UTC datetime.
- `flow_id` (e.g. `"1277477403124510.000000"`) kept as string throughout.

---

## 3. Verification run (2026-06-01, all 31 triage files, all 3 modes)

GT positives matched per mode: `strict_alert` 134 alerts · `flow_primary` 128 flows ·
`host_pair_episode` 170 flows (+36 vs strict). Every run totals 77 alerts (eval set size).

Confirmed findings:
- **`strict_alert` ≡ `flow_primary`: identical TP/FP/FN/TN in every row.** Cause: the
  77-alert set is dominated by single-alert flows, so flow-collapsing changes no labels.
  → Report `flow_primary`; note `strict_alert` is equivalent. (State as a structural
  property of the curated subset, not a validation of either method.)
- **Model F1 ranking gemma4_e4b > qwen3_14b > qwen3_4b holds under all three modes** (AUTO view):
  flow 0.447>0.326>0.307; host_pair 0.512>0.408>0.304; strict 0.447>0.326>0.307.
- **qwen3_4b host_pair quirk confirmed:** AUTO seed 1 FN rises 10→14 while TP stays 3
  (looser window matches more GT rows to flows the model called negative). Recall 0.231→0.176.

### Correction to the earlier summary
- The claim "+5–9 pp precision across all models" for `host_pair_episode` is true for
  gemma (+7.1 pp) and qwen3_14b (+6.2 pp), but **qwen3_4b is noisier**: AUTO +4.6 pp
  (below 5), STANDARD +5.4, FULL +9.2. Phrase as "≈5–9 pp, qwen3_4b 4.6–9.2 pp".

### Caveats surfaced by the run (not matching-related, but relevant before final tables)
- The **FULL** rows in this run are the **pre-enrichment FULL** (extended alert fields only).
  qwen3_14b FULL ≈ STANDARD (0.316 vs 0.326) — the weak finding the enrichment refactor
  (see `REFACTOR_LOG.md`) is meant to address. **All FULL rows must be
  re-run after the enrichment FULL is finalized.** MINIMAL/STANDARD/AUTO stay valid.
- Seed/coverage gaps: qwen3_4b FULL has only 2 seeds (seed 3 missing); qwen3_4b AUTO has
  5 (stage2+stage3 merged); gemma4_e4b only ran AUTO (no MINIMAL/STANDARD/FULL).

---

## 3a. Wording caveats for the thesis matching-procedure text (don't oversell the analysis)

The change is good defensive practice, but the writeup must be precise about what
it does and does not show:

1. **It's effectively *two* procedures, not three, on this set.** Since
   `strict_alert ≡ flow_primary` (identical counts), only `host_pair_episode`
   is a genuinely distinct partition. Frame it as: *"we report two matching
   procedures and additionally show the per-alert and per-flow variants are
   invariant to flow-collapsing on this set"* — not "validated across three
   independent methods."

2. **`host_pair_episode` is NOT an upper bound — it's a relaxed-attribution
   check that can move counts both ways.** Ignoring ports + a 60 s window
   mechanically matches more GT rows, which can raise *or* lower several counts
   at once. Proof: qwen3_4b FN rose 10→14 and recall fell under host_pair. Call
   it a "relaxed-attribution sensitivity check," not a precision upper bound.

3. **The matching rule is the *smallest* source of uncertainty here — concede
   it.** With 77 alerts / ~13–17 positives, the confidence interval on
   precision/recall is far wider than the gap between matching modes. Add one
   sentence stating that **sample size, not the matching choice, dominates the
   uncertainty**, and ideally report CIs / a bootstrap on n=77. This pre-empts
   the obvious examiner question ("three matching modes but no CIs?") and makes
   the analysis *more* credible.

4. **Document multi-alert-flow semantics for the general case.** The method
   works here because flows are single-alert; `flow_primary`/`host_pair` label
   each alert by its flow's GT status while keeping each alert's own triage
   decision. State explicitly what happens when one flow carries multiple alerts
   with conflicting decisions, since the thesis implies the method generalizes
   beyond this curated set.

---

## 4. What was NOT changed
- `triage_agent_iris.py` and all triage execution code.
- All existing `Triaged/` result JSONs.
- Action → binary mapping (Investigate/Immediate/Contain/Escalate → positive; Monitor/Close → negative).
- Summary JSON schema, except the added `match_mode` / `tolerance_seconds` fields.
- `eval_all_modes.py` remains as the reference probe (matching logic source of truth), not a replacement.

---

## 5. How to reproduce
```bash
# primary metric
python evaluate_triage_against_gt.py --match-mode flow_primary ...
# sensitivity bounds
python evaluate_triage_against_gt.py --match-mode strict_alert ...
python evaluate_triage_against_gt.py --match-mode host_pair_episode ...
```
`--tolerance-seconds N` overrides the per-mode default if needed.
