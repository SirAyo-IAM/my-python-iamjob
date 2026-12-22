"""Local recovery only. Check Gmail Sent before resolving any reservation."""

import json
from pathlib import Path

from engine import connect
from google_io import Google


def recover():
    root = Path("state")
    api = Google(json.loads((root / "secret.json").read_text()))
    path = root / "recovery.sqlite"
    api.pull(path)
    db = connect(path)
    row = db.execute("SELECT day FROM delivery WHERE state='pending'").fetchone()
    if not row:
        return
    day = row[0]
    print("Check Gmail Sent for", day, "and stop scheduled runs before continuing.")
    decision = input(
        "Enter SENT or UNSENT only after confirmation, otherwise press Enter: "
    )
    if decision == "SENT":
        db.execute(
            "UPDATE jobs SET sent=? WHERE status='active' AND sent IS NULL AND substr(last_seen,1,10)=?",
            (day, day),
        )
        db.execute(
            "UPDATE delivery SET state='sent',receipt='manual confirmation' WHERE day=?",
            (day,),
        )
    elif decision == "UNSENT":
        db.execute("DELETE FROM delivery WHERE day=?", (day,))
    else:
        return
    db.commit()
    db.close()
    api.push(path)


if __name__ == "__main__":
    recover()
