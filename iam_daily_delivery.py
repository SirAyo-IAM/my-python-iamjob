#!/usr/bin/env python3
"""Deliver only genuinely NEW, verified UK IAM vacancies after each scan.

The Hunter's persisted seen-state is the cross-run notification ledger. A
successful email confirms pending jobs; scans with zero new opportunities
send no repeat digest. Never mark an empty scan as "delivered" for the day:
a later scan may discover a new vacancy.
"""
from __future__ import annotations

import os
import subprocess
import sys


def run() -> None:
    env = dict(os.environ)
    env["IAM_EMAIL_RESULTS_FILE"] = "uk_iam_new_results.csv"
    print("DAILY DISPATCH | only NEW verified vacancies; no repeated snapshots", flush=True)
    subprocess.run([sys.executable, "send_email.py"], check=True, env=env)


if __name__ == "__main__":
    run()
