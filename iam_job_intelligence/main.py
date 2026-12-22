import json
import logging
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from discover import UK, collect
from engine import analyse, connect, render
from google_io import Google


def wait_seconds(now):
    return max(
        0,
        (now.replace(hour=12, minute=0, second=0, microsecond=0) - now).total_seconds(),
    )


def deliver(api, path, db, day, stats, jobs):
    if db.execute("SELECT 1 FROM delivery WHERE state='pending'").fetchone():
        raise RuntimeError("Unresolved delivery")
    if db.execute("SELECT 1 FROM delivery WHERE day=?", (day,)).fetchone():
        return
    subject, body = render(stats, jobs, day)
    db.execute("INSERT INTO delivery VALUES(?,'pending',NULL)", (day,))
    db.commit()
    api.push(path)  # persist the reservation before Gmail, even if the runner vanishes
    receipt = api.send(subject, body)
    db.executemany("UPDATE jobs SET sent=? WHERE id=?", [(day, key) for key in jobs])
    db.execute("UPDATE delivery SET state='sent',receipt=? WHERE day=?", (receipt, day))
    db.commit()
    api.push(path)


def daily():
    root = Path("state")
    root.mkdir(exist_ok=True)
    path = root / "remote.sqlite"
    conf = json.loads(os.environ["JOB_CONFIG"])
    api = Google(conf)
    api.pull(path)
    db = connect(path)
    now = datetime.now(UK)
    day = str(now.date())
    if db.execute("SELECT 1 FROM delivery WHERE state='pending'").fetchone():
        raise RuntimeError("Unresolved delivery")
    if db.execute("SELECT 1 FROM delivery WHERE day=?", (day,)).fetchone():
        return
    feeds = collect(now)
    stats, jobs = analyse(db, feeds, now, conf["profile"])
    if stats["failed"] == stats["boards"]:
        api.push(path)
        raise RuntimeError("All feeds failed")
    current = datetime.now(UK)
    if current.date() != now.date() or current.hour < 11:
        raise RuntimeError("Outside dispatch window")
    time.sleep(wait_seconds(current))
    deliver(api, path, db, day, stats, jobs)
    db.close()
    if stats["failed"]:
        raise RuntimeError("Partial coverage, see feed errors")


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING)
    try:
        daily()
    except Exception as e:
        logging.error(
            "Daily run stopped (%s). Inspect private state before retry.",
            type(e).__name__,
        )
        sys.exit(1)
