from __future__ import annotations

import argparse
import json
import sys
from copy import deepcopy
from pathlib import Path
from typing import Any

# Repo root on sys.path so `src.*` imports resolve when run as a plain script.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.iris.case_creation_policy import should_create_case
from src.iris.iris_reporter import report_to_iris


def normalize_result(result: dict[str, Any]) -> dict[str, Any]:
    normalized = deepcopy(result)
    normalized.setdefault("meta", {})
    normalized.setdefault("alert_summary", {})
    normalized.setdefault("payload_sent", {})

    meta = normalized["meta"]
    summary = normalized["alert_summary"]
    payload_sent = normalized["payload_sent"]
    network = payload_sent.get("network") or {}

    summary.setdefault("src_port", network.get("src_port"))
    summary.setdefault("dest_port", network.get("dest_port"))
    summary.setdefault("proto", network.get("proto"))
    summary.setdefault("rule_level", (payload_sent.get("rule") or {}).get("level"))
    summary.setdefault("rule_description", (payload_sent.get("rule") or {}).get("description"))
    summary.setdefault("ids_signature", (payload_sent.get("ids_alert") or {}).get("signature"))
    summary.setdefault("src_ip", network.get("src_ip"))
    summary.setdefault("dest_ip", network.get("dest_ip"))
    summary.setdefault("app_proto", network.get("app_proto"))

    meta.setdefault("parse_ok", normalized.get("triage") is not None)

    return normalized


def raw_alert_from_payload_sent(result: dict[str, Any]) -> dict[str, Any]:
    meta = result.get("meta") or {}
    payload_sent = deepcopy(result.get("payload_sent") or {})

    payload_sent.setdefault("alert_id", meta.get("alert_id"))
    payload_sent.setdefault("timestamp", meta.get("timestamp"))
    payload_sent.setdefault("event_timestamp", meta.get("timestamp"))
    return payload_sent


def default_output_path(input_path: Path) -> Path:
    return input_path.with_name(f"{input_path.stem}_iris_import_results.json")


def run_import(
    input_path: Path,
    customer_id: int,
    classification_id: int | None,
    output_path: Path,
    limit: int | None,
    create_all: bool,
    dry_run: bool,
) -> None:
    with open(input_path, encoding="utf-8") as handle:
        results = json.load(handle)

    if not isinstance(results, list):
        raise RuntimeError(f"Expected a list of triage results in {input_path}")

    if limit is not None:
        results = results[:limit]

    print(f"Input:  {input_path}")
    print(f"Output: {output_path}")
    print(f"Customer ID: {customer_id}")
    if classification_id is not None:
        print(f"Classification ID: {classification_id}")
    print(f"Mode: {'dry-run' if dry_run else 'create in IRIS'}")
    print(f"Filter: {'all parsed triage entries' if create_all else 'same case-creation rule as triage_agent_iris.py'}")
    print()

    import_results: list[dict[str, Any]] = []
    attempted = 0
    created = 0
    skipped = 0

    for idx, original in enumerate(results, start=1):
        normalized = normalize_result(original)
        meta = normalized.get("meta") or {}
        triage = normalized.get("triage")
        alert_id = meta.get("alert_id", f"row-{idx}")
        severity = (triage or {}).get("severity", "?")
        action = ((triage or {}).get("recommended_action") or {}).get("type", "?")

        create_case = create_all or should_create_case(triage)
        if not triage or not meta.get("parse_ok", triage is not None):
            skipped += 1
            print(f"[{idx}/{len(results)}] {alert_id} | SKIP | no parsed triage")
            import_results.append(
                {
                    "alert_id": alert_id,
                    "severity": severity,
                    "action": action,
                    "status": "skipped",
                    "reason": "No parsed triage data",
                }
            )
            continue

        if not create_case:
            skipped += 1
            print(f"[{idx}/{len(results)}] {alert_id} | {severity} | {action} | SKIP | rule says no case")
            import_results.append(
                {
                    "alert_id": alert_id,
                    "severity": severity,
                    "action": action,
                    "status": "skipped",
                    "reason": "Case creation heuristic returned false",
                }
            )
            continue

        attempted += 1
        raw_alert = raw_alert_from_payload_sent(normalized)

        if dry_run:
            print(f"[{idx}/{len(results)}] {alert_id} | {severity} | {action} | DRY RUN")
            import_results.append(
                {
                    "alert_id": alert_id,
                    "severity": severity,
                    "action": action,
                    "status": "dry-run",
                }
            )
            continue

        iris_result = report_to_iris(
            normalized,
            raw_alert=raw_alert,
            customer_id=customer_id,
            classification_id=classification_id,
        )

        if iris_result.get("status") in {"success", "partial"}:
            created += 1

        status = iris_result.get("status", "error")
        print(f"[{idx}/{len(results)}] {alert_id} | {severity} | {action} | {status.upper()}")

        import_results.append(
            {
                "alert_id": alert_id,
                "severity": severity,
                "action": action,
                "status": status,
                "case_id": iris_result.get("case_id"),
                "case_url": iris_result.get("case_url"),
                "error": iris_result.get("error"),
                "errors": iris_result.get("errors"),
            }
        )

    with open(output_path, "w", encoding="utf-8") as handle:
        json.dump(import_results, handle, indent=2, default=str)

    print()
    print(f"Done. {len(results)} triage results processed, {attempted} attempted, {created} created, {skipped} skipped.")
    print(f"Results saved to {output_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Create IRIS cases directly from an already-triaged results JSON file."
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="Triaged/early_runs/cloud/triage_results_cloud_gpt_120b.json",
        help="Path to a triaged results JSON file",
    )
    parser.add_argument("--customer-id", type=int, required=True, help="DFIR-IRIS customer ID")
    parser.add_argument("--classification-id", type=int, default=None, help="Optional DFIR-IRIS classification ID")
    parser.add_argument("--output", type=str, default=None, help="Optional output JSON path for import results")
    parser.add_argument("--limit", type=int, default=None, help="Only process the first N triaged alerts")
    parser.add_argument(
        "--all-triaged",
        action="store_true",
        help="Attempt to create a case for every parsed triage entry, not only those matching the case heuristic",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Do not write to IRIS; only show which alerts would be imported",
    )
    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output) if args.output else default_output_path(input_path)

    run_import(
        input_path=input_path,
        customer_id=args.customer_id,
        classification_id=args.classification_id,
        output_path=output_path,
        limit=args.limit,
        create_all=args.all_triaged,
        dry_run=args.dry_run,
    )


if __name__ == "__main__":
    main()
