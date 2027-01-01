"""SerpApi Google Jobs. Keep credentials and raw provider responses out of logs."""

import hashlib
import os
import re
import time
from datetime import date, timedelta
from urllib.parse import urlsplit

import requests

from sources import british

BOARD = "google:jobs"
TERMS = (
    "CyberArk PAM",
    "IAM analyst",
    "SailPoint",
    "IAM engineer",
    "privileged access management",
    "identity governance",
    "identity operations engineer",
    "identity provisioning analyst",
    "access governance analyst",
    "IDAM engineer",
    "Saviynt",
    "Okta IAM",
    "Entra ID identity engineer",
    "Delinea PAM",
    "identity access administrator",
    "IAM developer",
)


def allowance(account, now, preview):
    remaining = max(0, int(account["plan_searches_left"]))
    if account.get("total_searches_left") is not None:
        remaining = min(remaining, int(account["total_searches_left"]))
    if account.get("account_rate_limit_per_hour"):
        remaining = min(
            remaining,
            max(
                0,
                int(account["account_rate_limit_per_hour"])
                - int(account.get("this_hour_searches", 0)),
            ),
        )
    if not remaining:
        return 0
    renewal = account.get("plan_renewal_date")
    days = (date.fromisoformat(renewal[:10]) - now.date()).days if renewal else 31
    if not 1 <= days <= 31:
        days = 31
    limit = min(6, max(1, remaining // days))
    if preview:
        return min(limit, 3, max(0, remaining - 1))
    return limit


def posting_day(label, now):
    label = label.strip().lower()
    if label in ("today", "just posted", "just now"):
        return now.date().isoformat()
    if label == "yesterday":
        return (now.date() - timedelta(days=1)).isoformat()
    m = re.fullmatch(r"(\d{1,3}|a|an)\s*(minute|min|hour|hr|day|h|d)s? ago", label)
    if not m:
        return None
    n = int(m[1]) if m[1].isdigit() else 1
    unit = m[2][0]
    if unit == "d":
        day = now.date() - timedelta(days=n)
    else:
        day = (now - timedelta(minutes=n * (60 if unit == "h" else 1))).date()
    if 0 <= (now.date() - day).days <= 6:
        return day.isoformat()


def valid_link(link):
    if not isinstance(link, str) or re.search(r"[\s\\\x00-\x1f]", link):
        return False
    try:
        u = urlsplit(link)
        host = u.hostname or ""
        return (
            u.scheme == "https"
            and u.netloc.lower() == host
            and re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", host) is not None
            and not host.endswith((".local", ".internal", ".localhost", ".serpapi.com"))
            and host != "serpapi.com"
            and not re.search(r"(?i)[?&]api_key=", link)
        )
    except ValueError:
        return False


def parse(job, now):
    title = job["title"].strip()
    company = job["company_name"].strip()
    loc = job["location"].strip()
    body = job["description"].strip()
    info = job.get("detected_extensions") or {}
    label = info.get("posted_at") or next(
        (s for s in job.get("extensions", []) if posting_day(s, now)), ""
    )
    stamp = posting_day(label, now)
    if not stamp or not title or not company or not body:
        return None
    if not british(loc):
        if loc.lower() not in ("anywhere", "remote", "work from home") or not re.search(
            r"\b(?:remote (?:within |in |from )?(?:the )?(?:UK|United Kingdom)|UK[- ](?:based|remote|only)|based in (?:the )?(?:UK|United Kingdom))\b",
            body,
            re.I,
        ):
            return None
        loc = "UK remote"
    links = [
        a["link"]
        for a in job.get("apply_options") or []
        if isinstance(a, dict) and valid_link(a.get("link"))
    ]
    if not links:
        return None
    # Prefer an employer or ATS option over a mirror. Never request result URLs here.
    from listings import allowed

    def rank(url):
        host = urlsplit(url).hostname
        if host.endswith(
            (
                "jobleads.com",
                "learn4good.com",
                "bebee.com",
                "trabajo.org",
                "studysmarter.co.uk",
            )
        ):
            return 3
        if host.endswith(
            (
                ".greenhouse.io",
                ".ashbyhq.com",
                ".lever.co",
                ".myworkdayjobs.com",
                ".smartrecruiters.com",
                ".oraclecloud.com",
            )
        ):
            return 0
        brand = company.lower().split()[0]
        if len(brand) >= 3 and brand in host.split("."):
            return 0
        return 1 if allowed(url) else 2

    url = min(links, key=rank)
    ident = (
        job.get("job_id") or url.split("?")[0] + " " + title + " " + company + " " + loc
    )
    return dict(
        board=BOARD,
        ref=hashlib.sha256(ident.encode()).hexdigest(),
        url=url,
        title=title,
        company=company,
        body=body,
        location=loc,
        posted=stamp,
        age=label,
        employment=info.get("schedule_type") or "",
        mode="Remote" if info.get("work_from_home") else "",
    )


def request(path, token, **params):
    response = requests.get(
        "https://serpapi.com/" + path,
        params={"api_key": token, **params},
        timeout=(6, 35),
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise RuntimeError("HTTP " + str(response.status_code))
    data = response.json()
    if data.get("error") and not str(data["error"]).startswith(
        "Google hasn't returned any results"
    ):
        raise ValueError("provider error")
    return data


def collect_google(now):
    token = os.environ.pop("SERPAPI_API_KEY", "").strip()
    if not token:
        print("::warning::Google Jobs skipped. SERPAPI_API_KEY unavailable.")
        return None
    preview = os.getenv("GITHUB_EVENT_NAME") != "schedule"
    try:
        account = request("account.json", token)
        count = allowance(account, now, preview)
        del account
        print("SerpApi account checked. Search budget for this run:", count, flush=True)
    except Exception as exc:
        print("::warning::SerpApi account check failed:", type(exc).__name__)
        return None
    if not count:
        print("::warning::SerpApi quota reserved or unavailable.")
        return None
    terms = TERMS[:count]
    if not preview:
        fixed = min(3, count - 1)
        pool = TERMS[fixed:]
        start = now.date().toordinal() * (count - fixed)
        terms = TERMS[:fixed] + tuple(
            pool[(start + i) % len(pool)] for i in range(count - fixed)
        )
    rows = {}
    raw = completed = 0
    for term in terms:
        try:
            data = request(
                "search.json",
                token,
                engine="google_jobs",
                q=term + " jobs in the UK",
                location="United Kingdom",
                gl="uk",
                hl="en",
                google_domain="google.co.uk",
            )
            if data.get("search_metadata", {}).get(
                "status"
            ) != "Success" and not isinstance(data.get("jobs_results"), list):
                raise ValueError("incomplete response")
            jobs = data.get("jobs_results") or []
            raw += len(jobs)
            completed += 1
            for job in jobs:
                try:
                    item = parse(job, now)
                    if item and token not in str(item):
                        rows.setdefault(item["ref"], item)
                except (KeyError, TypeError, ValueError, AttributeError):
                    continue
        except Exception as exc:
            print("::warning::Google Jobs query failed:", type(exc).__name__)
            break
        if completed < count:
            time.sleep(1.2)
    print(
        "Google Jobs searches:",
        completed,
        "cards:",
        raw,
        "distinct recent UK listings:",
        len(rows),
        flush=True,
    )
    return dict(total=raw, rows=list(rows.values())) if completed else None


def identity(x):
    def norm(s):
        return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()

    name = re.sub(r" (ltd|plc|limited)$", "", norm(x["Employer"]))
    name = {"fca": "financial conduct authority", "lorien resourcing": "lorien"}.get(
        name, name
    )
    title = norm(x["Title"])
    title = re.sub(r"\bidentity (?:and )?access management\b", "iam", title)
    title = re.sub(
        r"\b(?:iam engineer cyberark|cyberark pam engineer)\b",
        "cyberark engineer",
        title,
    )
    city = norm(x["Location"].split(",")[0]).removeprefix("greater ")
    return name, title, city


def cross_source(db, result, cutoff):
    """Compare legacy reports too. Preserve different grades and contract types."""
    import json

    name, title, city = identity(result)
    for ident, sent, record in db.execute(
        """SELECT id,sent,report FROM jobs WHERE (posted>=? OR sent>=?) AND report!='{}'
        AND status!='excluded' ORDER BY sent DESC""",
        (cutoff, cutoff),
    ):
        old = json.loads(record)
        if not all(old.get(k) for k in ("Employer", "Title", "Location", "Employment")):
            continue
        org, role, place = identity(old)
        if title != role:
            continue
        a, b = (x["Employment"] for x in (result, old))
        if (
            a != b
            and "Unspecified" not in (a, b)
            and not (
                "Contract" in (a, b) and all(t.startswith("Contract") for t in (a, b))
            )
        ):
            continue
        same_text = bool(result.get("_text") and result["_text"] == old.get("_text"))
        same_pay = result["Salary"] == old.get("Salary") and any(
            c.isdigit() for c in result["Salary"]
        )
        same_skills = (
            result["Skills"] == old.get("Skills") and result["Skills"].count(",") >= 3
        )
        if name != org:
            if not (
                same_text
                and city == place
                and result["Source"] == old.get("Source")
                and result["Source"].startswith("Google Jobs")
            ):
                continue
        if city != place and not (same_pay and same_skills):
            continue
        if not any(x.get("Date basis") for x in (result, old)) and not same_text:
            continue
        return ident, sent
    return None
