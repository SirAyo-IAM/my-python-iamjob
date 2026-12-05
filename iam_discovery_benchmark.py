#!/usr/bin/env python3
"""Historical missed-vacancy benchmark for UK IAM Hunter.

These are user-supplied discovery regression examples, not a claim that each
advert is still open. A miss is diagnostic; it does not force an email or
circumvent current UK/permanent/live-application checks.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path
from urllib.parse import urlparse, parse_qs

BENCHMARK = [
    ("Spotify", "d86e7feb-15df-434d-8054-b7fb65010586"),
    ("Amazon", "10577615"),
    ("Tesco", "218148"),
    ("Ebury", "4922605101"),
    ("Sky", "R0052359"),
    ("Sky", "R0058030"),
    ("CloudPay", "JR1001116"),
    ("Kingfisher", "160095"),
    ("FSP", "/careers/257"),
    ("Methods", "1E9DDCD92B"),
    ("Manchester Metropolitan", "/9639-"),
    ("Fitch", "1437240133"),
    ("Sizewell C", "1435888933"),
    ("Hippo Digital", "1574/senior-iam-governance"),
    ("Maples Group", "onoBAfwG"),
    ("Goldsmiths", "060PS2026"),
]
RESULTS = Path("uk_iam_results.csv")
STATE = Path(".iam_state/seen_jobs.json")
OUT = Path("iam_discovery_benchmark.json")


def main() -> None:
    with RESULTS.open(encoding="utf-8-sig", newline="") as handle:
        jobs = list(csv.DictReader(handle))
    state = {}
    if STATE.exists():
        state = json.loads(STATE.read_text(encoding="utf-8")).get("jobs", {})
    candidates = []
    for job in jobs:
        candidates.append((job.get("url", "") + " " +
                           job.get("canonical_url", "") + " " +
                           job.get("job_reference", "")).lower())
    remembered = []
    if isinstance(state, dict):
        for record in state.values():
            if isinstance(record, dict):
                remembered.append((str(record.get("canonical_url", "")) + " " +
                                   str(record.get("job_reference", ""))).lower())

    rows = []
    for employer, fragment in BENCHMARK:
        current = any(fragment.lower() in text for text in candidates)
        historical = any(fragment.lower() in text for text in remembered)
        status = "IN CURRENT RESULTS" if current else (
            "IN SAVED HISTORY ONLY" if historical else "NOT DISCOVERED")
        rows.append({"employer": employer, "requisition": fragment, "status": status})
        print(f"BENCHMARK | {employer} | {fragment} | {status}")

    summary = {
        "benchmark_type": "historical user-reported missed postings; not verified live vacancies",
        "current_matches": sum(x["status"] == "IN CURRENT RESULTS" for x in rows),
        "saved_history_only": sum(x["status"] == "IN SAVED HISTORY ONLY" for x in rows),
        "not_discovered": sum(x["status"] == "NOT DISCOVERED" for x in rows),
        "total": len(rows),
        "items": rows,
    }
    OUT.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("BENCHMARK SUMMARY | " + " ".join(
        f"{k}={summary[k]}" for k in
        ("current_matches", "saved_history_only", "not_discovered", "total")))


if __name__ == "__main__":
    main()
