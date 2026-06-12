from __future__ import annotations

from typing import Any


# Deterministic policy gate applied after the LLM: severity decides case
# creation outright where possible, and the model's own
# `case_should_be_created` flag is only consulted as a fallback for the
# ambiguous middle severities — i.e. the gate can override the model's
# escalation decision.
def should_create_case(triage: dict[str, Any] | None) -> bool:
    if not triage:
        return False

    severity = str(triage.get("severity", "")).strip()
    action = str((triage.get("recommended_action") or {}).get("type", "")).strip()
    fp_score = triage.get("false_positive_score", 50)
    explicit = triage.get("case_should_be_created")

    if severity in {"Critical", "High"}:
        return True

    if severity == "Medium":
        if action in {"Immediate", "Investigate"} and fp_score < 80:
            return True
        return bool(explicit) if explicit is not None else False

    if severity == "Low":
        if action == "Close":
            return False
        if action == "Monitor":
            return True
        return bool(explicit) if explicit is not None else False

    if severity == "Informational":
        return False

    return bool(explicit) if explicit is not None else False
