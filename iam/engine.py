import hashlib
import html
import json
import re
import sqlite3
from datetime import timedelta

import pandas as pd

from matching import classify, score, verify
from sources import recent
from relevance import evidence, listing_evidence


def connect(path):
    db = sqlite3.connect(path)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, board TEXT, fingerprint TEXT, first_seen TEXT, last_seen TEXT, status TEXT, posted TEXT, sent TEXT, report TEXT);
    CREATE INDEX IF NOT EXISTS fp ON jobs(fingerprint);
    CREATE TABLE IF NOT EXISTS checks(at TEXT, board TEXT, title TEXT, url TEXT, reason TEXT, UNIQUE(at,board,url));
    CREATE TABLE IF NOT EXISTS runs(at TEXT PRIMARY KEY, stats TEXT);
    CREATE TABLE IF NOT EXISTS delivery(day TEXT PRIMARY KEY, state TEXT, receipt TEXT);
    """)
    return db


def analyse(db, feeds, now, profile):
    # Also migrate encrypted databases restored directly into memory.
    db.execute("""CREATE TABLE IF NOT EXISTS relistings(
        job_id TEXT PRIMARY KEY, first_posted TEXT NOT NULL, first_sent TEXT NOT NULL,
        repeat_sent TEXT)""")
    db.execute("""INSERT OR IGNORE INTO relistings(job_id,first_posted,first_sent)
        SELECT id,posted,sent FROM jobs WHERE sent IS NOT NULL AND posted IS NOT NULL
        AND status!='excluded' AND report!='{}'""")
    ts = now.isoformat()
    cut = str(now.date() - timedelta(days=6))
    repost_cut = str(now.date() - timedelta(days=30))
    stats = dict(
        boards=len(feeds),
        failed=0,
        advert_rows=0,
        uk_in_window=0,
        relevant=0,
        insufficient_focus=0,
        agency=0,
        employer_review=0,
        date_review=0,
        duplicate=0,
        verified=0,
    )
    found = {}
    summaries = set()
    pending = []
    db.execute("UPDATE jobs SET status='outside window' WHERE posted<?", (cut,))
    watch = "web:www.itjobswatch.co.uk"
    # Prefer full vacancy records to syndications and search-page snippets.
    priority = {"google:jobs": 1, watch: 2}
    for key in sorted(feeds, key=lambda k: priority.get(k, 0)):
        data = feeds[key]
        if "error" in data:
            stats["failed"] += 1
            continue
        stats["advert_rows"] += data["total"]
        db.execute(
            "UPDATE jobs SET status='not seen' WHERE board=? AND status='active'",
            (key,),
        )
        for r in sorted(
            data["rows"], key=lambda x: x.get("posted") or "", reverse=True
        ):
            if r["posted"] and not recent(r["posted"], now):
                continue
            if r["posted"]:
                stats["uk_in_window"] += 1
            cat = classify(r["title"], r["body"])
            if not cat:
                continue
            basis = evidence(r["title"], r["body"], key == "web:www.itjobswatch.co.uk")
            if key in priority and basis:
                basis = listing_evidence(r["body"])
                if re.search(
                    r"(?i)\b(?:no longer accepting applications|applications (?:are |have )?closed|vacancy has expired|position has been filled)\b",
                    r["body"],
                ):
                    basis = None
            if not basis:
                stats["insufficient_focus"] += 1
                continue
            reason = verify(r)
            if not r["posted"]:
                reason = "Date review"
            else:
                stats["relevant"] += 1
            if reason == "Agency":
                stats["agency"] += 1
            if reason not in ("Verified", "Agency", "Advertiser"):
                stats[reason.lower().replace(" ", "_")] += 1
                db.execute(
                    "INSERT OR IGNORE INTO checks VALUES(?,?,?,?,?)",
                    (ts, key, r["title"], r["url"], reason),
                )
                continue
            if key == "web:www.itjobswatch.co.uk":
                summary = re.sub(r"\W+", " ", r["body"].lower()).strip()
                sig = (r["title"].casefold(), summary)
                if len(summary) >= 100 and sig in summaries:
                    stats["duplicate"] += 1
                    continue
                summaries.add(sig)
            result = score(r, cat, profile)
            result["Identity focus"] = basis
            text = re.sub(r"\W+", " ", r["body"].casefold()).strip()
            if len(text) >= 180:
                result["_text"] = hashlib.sha256(text.encode()).hexdigest()
            if key == watch:
                result["Date basis"] = (
                    "IT Jobs Watch listing date. Original publication date unconfirmed."
                )
            if key == "google:jobs":
                result["Date basis"] = (
                    "Approximate UK date from Google Jobs ("
                    + r["age"]
                    + "). Original publication date unconfirmed."
                )
            fp = (
                re.sub(r"[^a-z0-9]", "", result["Employer"].lower())
                + "|"
                + re.sub(r"\W+", " ", r["title"].lower()).strip()
                + "|"
                + r["location"].lower().strip()
            )
            ident = key + ":" + r["ref"]
            old = db.execute(
                """SELECT id,sent FROM jobs
                   WHERE id=? OR (fingerprint=?
                     AND (posted>=? OR (sent>=? AND board=?))
                     AND json_extract(report,'$.Employment')=?
                     AND json_extract(report,'$.Salary')=?)
                   ORDER BY (sent IS NOT NULL) DESC, id=? DESC LIMIT 1""",
                (
                    ident,
                    fp,
                    cut,
                    repost_cut,
                    key,
                    result["Employment"],
                    result["Salary"],
                    ident,
                ),
            ).fetchone()
            if not old:
                from google_jobs import cross_source

                old = cross_source(db, result, repost_cut)
            if old:
                ident = old[0]
            previous = db.execute(
                "SELECT first_posted,first_sent,repeat_sent FROM relistings WHERE job_id=?",
                (ident,),
            ).fetchone()
            repeat = bool(
                previous and not previous[2] and result["Posted"] > max(previous[:2])
            )
            if key in priority:
                # Rounded ages and index refreshes cannot establish a repost.
                repeat = False
            if old and old[1] and not repeat:
                stats["duplicate"] += 1
                db.execute(
                    "UPDATE jobs SET last_seen=?,status='active' WHERE id=?",
                    (ts, ident),
                )
                found.setdefault(ident, result)
                continue
            if repeat:
                result["Earlier posting"] = previous[0]
                result["First reported"] = previous[1]
            elif (
                key not in priority
                and not previous
                and r.get("prior_post")
                and r["prior_post"] < cut
            ):
                result["Earlier posting"] = r["prior_post"]
            if ident in found:
                stats["duplicate"] += 1
                if key in priority or found[ident]["Posted"] >= result["Posted"]:
                    continue
            db.execute(
                """INSERT INTO jobs VALUES(?,?,?,?,?,'active',?,NULL,?)
                ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen,status='active',report=excluded.report,posted=excluded.posted,board=excluded.board""",
                (ident, key, fp, ts, ts, result["Posted"], json.dumps(result)),
            )
            found[ident] = result
            if (not old or not old[1] or repeat) and ident not in pending:
                pending.append(ident)
    stats["verified"] = sum(
        x["Verification"] == "Verified direct" for x in found.values()
    )
    stats["qualifying"] = len(found)
    stats["relisted"] = sum("Earlier posting" in found[k] for k in pending)
    stats["new"] = len(pending) - stats["relisted"]
    frame = pd.DataFrame(found.values())
    for col in ("Category", "Seniority"):
        stats[col] = frame[col].value_counts().to_dict() if len(frame) else {}
    db.execute("INSERT OR REPLACE INTO runs VALUES(?,?)", (ts, json.dumps(stats)))
    db.commit()
    return stats, {
        k: found[k] for k in sorted(pending, key=lambda k: -found[k]["Match"])
    }


def render(stats, jobs, day):
    esc = lambda x: html.escape(str(x), quote=True)
    subject = "Daily IAM & PAM Job Intelligence Report – " + str(day)
    body = (
        '<main style="font:16px Arial;color:#17324b;max-width:760px;margin:auto"><h1>'
        + esc(subject)
        + "</h1>"
    )
    if stats["failed"]:
        body += "<p>Partial coverage. Check the failed feeds before drawing conclusions.</p>"
    if not jobs:
        body += "<p>No new verified vacancies in the feeds checked.</p>"
    for name, lo, hi in [
        ("Excellent Matches", 80, 101),
        ("Good Matches", 60, 80),
        ("Other Relevant Opportunities", 0, 60),
        ("Board listings – original date unconfirmed", 0, 101),
        ("Recently advertised again", 0, 101),
    ]:
        repeat = name == "Recently advertised again"
        board = name.startswith("Board listings")
        section = [
            r
            for r in jobs.values()
            if lo <= r["Match"] < hi
            and ("Earlier posting" in r) == repeat
            and ("Date basis" in r) == board
        ]
        if not section:
            continue
        body += '<h2 style="color:#006963">' + name + "</h2>"
        for r in section:
            label = (
                "Employer"
                if r.get("Verification") == "Verified direct"
                else "Advertiser"
            )
            action = (
                "Find vacancy on IT Jobs Watch"
                if r.get("Source") == "IT Jobs Watch"
                else "View vacancy and apply"
            )
            rating = (
                f"{r['Match']}%"
                if r.get("Skills", "").count(",") >= 2
                else "Limited skills detail"
            )
            body += f"<h3>{esc(r['Title'])} · {label} {esc(r['Employer'])} · {rating}</h3><table>"
            for k, v in r.items():
                if (
                    k.startswith("_")
                    or k in ("Points", "Match", "Title", "Employer", "URL")
                    or v
                    in (
                        "Unspecified",
                        "UK salary not identified",
                        "Check advert",
                        "Check requirements in advert",
                    )
                ):
                    continue
                if board and k == "Posted":
                    k = "Board date"
                body += f'<tr><th align="left" valign="top">{esc(k)}</th><td style="padding:4px 12px">{esc(v)}</td></tr>'
            body += '</table><p><a href="' + esc(r["URL"]) + '">' + action + "</a></p>"
    body += "<h2>Search Statistics</h2>"
    for k in ("new", "relisted", "duplicate", "failed"):
        v = stats.get(k, 0)
        body += f"<p>{esc(k.replace('_', ' ').title())} &nbsp; {esc(v)}</p>"
    return (
        subject,
        body
        + "<p>Skills are extracted from the advert. Confirm mandatory requirements with the employer. Scores estimate profile alignment.</p></main>",
    )
