import json
from datetime import datetime
from pathlib import Path

from engine import analyse, connect, render


def preview(root):
    data = json.loads((root / "run.json").read_text())
    now = datetime.fromisoformat(data["at"])
    db = connect(root / "jobs.sqlite")
    stats, jobs = analyse(
        db, data["feeds"], now, json.loads((root / "profile.json").read_text())
    )
    print(stats)
    for r in jobs.values():
        print(r)
    title, content = render(stats, jobs, now.date())
    (root / "initial.html").write_text(
        '<!doctype html><meta charset="utf-8"><title>' + title + "</title>" + content,
        encoding="utf8",
    )
    print(db.execute("select title,reason from checks").fetchall())
    db.close()


if __name__ == "__main__":
    preview(Path("state"))
