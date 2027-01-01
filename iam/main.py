import json
import os
import sys
import time
from datetime import datetime

from brevo import Brevo
from discover import UK, collect
from engine import analyse, render
from persistence import History


def wait_seconds(now):
    return max(
        0,
        (now.replace(hour=12, minute=0, second=0, microsecond=0) - now).total_seconds(),
    )


def ready(db, day):
    if db.execute("SELECT 1 FROM delivery WHERE state='pending'").fetchone():
        raise RuntimeError("Unresolved delivery")
    return not db.execute("SELECT 1 FROM delivery WHERE day=?", (day,)).fetchone()


def deliver(api, db, day, stats, jobs, checkpoint=None):
    if not ready(db, day) or not jobs:
        return
    subject, body = render(stats, jobs, day)
    db.execute("INSERT INTO delivery VALUES(?,'pending',NULL)", (day,))
    db.commit()
    if checkpoint:
        checkpoint(db)
    receipt = api.send(subject, body)
    db.executemany("UPDATE jobs SET sent=? WHERE id=?", [(day, key) for key in jobs])
    for key, job in jobs.items():
        if "Earlier posting" in job:
            db.execute(
                """INSERT INTO relistings(job_id,first_posted,first_sent,repeat_sent)
                VALUES(?,?,?,?) ON CONFLICT(job_id) DO UPDATE SET repeat_sent=excluded.repeat_sent""",
                (key, job["Earlier posting"], day, day),
            )
    db.execute("UPDATE delivery SET state='sent',receipt=? WHERE day=?", (receipt, day))
    db.commit()
    if checkpoint:
        checkpoint(db)


def daily():
    if os.getenv("GITHUB_REF") != "refs/heads/main":
        raise RuntimeError("Dispatch is disabled")
    event = os.environ["GITHUB_EVENT_NAME"]
    mode = sys.argv[1]
    send = event == "schedule" and mode == "search"
    config = json.loads(os.environ.pop("IAM_STATE_CONFIG"))
    history = History("../history", config["key"])
    if mode == "prepare":
        if event == "push":
            history.initialise(config)
        history.restore().close()
        print("Encrypted state verified.")
        return
    if mode != "search":
        raise ValueError("Unknown mode")
    db = history.restore()
    now = datetime.now(UK)
    day = str(now.date())
    if send and not ready(db, day):
        print("Daily report already handled.")
        return
    if send and now.hour < 11:
        raise RuntimeError("Unexpected start")
    stats, jobs = analyse(db, collect(now), now, config["profile"])
    print(
        "Boards checked:",
        stats["boards"],
        "failed:",
        stats["failed"],
        "UK listings:",
        stats["uk_in_window"],
        "new qualifying:",
        stats["new"],
        "recently advertised again:",
        stats["relisted"],
        flush=True,
    )
    print(
        "Google Jobs in pending digest:",
        sum(r["Source"].startswith("Google Jobs") for r in jobs.values()),
        flush=True,
    )
    print(
        "Rejected for insufficient focus:",
        stats["insufficient_focus"],
        "duplicate observations:",
        stats["duplicate"],
        "pending with unconfirmed original date:",
        sum("Date basis" in x for x in jobs.values()),
        flush=True,
    )
    if stats["failed"] == stats["boards"]:
        raise RuntimeError("No usable feeds")
    if not send:
        print("Restored history and completed read-only search. Email disabled.")
        return
    if not jobs:
        if not stats["failed"]:
            db.execute("INSERT INTO delivery VALUES(?,'empty',NULL)", (day,))
        history.save(db)
        print("No new qualifying roles. No email sent.")
    else:
        api = Brevo(
            os.environ.pop("BREVO_API_KEY"),
            os.environ.pop("BREVO_SENDER_EMAIL"),
            os.environ.pop("REPORT_EMAIL"),
        )
        api.verify_sender()
        current = datetime.now(UK)
        if current.date() != now.date():
            raise RuntimeError("Day changed")
        time.sleep(wait_seconds(current))
        if datetime.now(UK).date() != now.date():
            raise RuntimeError("Day changed")
        deliver(api, db, day, stats, jobs, history.save)
        print("Brevo accepted the report and delivery history was saved.")
    if stats["failed"]:
        raise RuntimeError("Incomplete coverage")


if __name__ == "__main__":
    try:
        daily()
    except Exception as exc:
        print(
            "::error::Daily workflow stopped ("
            + type(exc).__name__
            + "). Check feed health, saved state and Brevo transactional logs before retrying."
        )
        sys.exit(1)
