"""Public vacancy facts for private alerts. Never follow links in job descriptions."""

import hashlib
import json
import logging
import os
import re
import time
from datetime import datetime
from urllib.parse import urlsplit

import requests
from bs4 import BeautifulSoup

from sources import Client, british, plain, recent

WATCH = "www.itjobswatch.co.uk"
GOV = "www.jobs.service.gov.uk"
TOPICS = (
    "IAM",
    "PAM",
    "SailPoint",
    "CyberArk",
    "Identity-Management",
    "Privileged-Access-Management",
    "IDAM",
    "Okta",
)
HOSTS = {
    GOV,
    "www.accenture.com",
    "careers.ba.com",
    "jobs.smartrecruiters.com",
    "job-boards.greenhouse.io",
    "job-boards.eu.greenhouse.io",
    "www.totaljobs.com",
    "www.cwjobs.co.uk",
    "www.jobsite.co.uk",
    "www.hays.co.uk",
    "www.lorienglobal.com",
    "www.robertwalters.co.uk",
}
QUERIES = (
    'site:jobs.service.gov.uk "identity and access" OR "IAM" OR "SailPoint"',
    'site:jobs.service.gov.uk "privileged access" OR "CyberArk" OR "PAM engineer"',
    'UK "IAM Engineer" OR "IAM Analyst" contract OR permanent',
    'UK "privileged access management" OR "CyberArk" contract jobs',
    'UK "SailPoint" OR "Saviynt" engineer developer jobs',
    'UK "identity operations" OR "IDAM" OR "identity governance" jobs',
    'site:myworkdayjobs.com UK "identity operations" OR "IAM" OR "privileged access"',
)


def allowed(url):
    u = urlsplit(url)
    return (
        u.scheme == "https"
        and u.netloc == u.hostname
        and not u.fragment
        and not re.search(r"[\s\\]", url)
        and (
            u.hostname in HOSTS
            or re.fullmatch(r"[a-z0-9-]+\.wd\d+\.myworkdayjobs\.com", u.hostname or "")
            is not None
        )
        and (u.hostname != GOV or re.fullmatch(r"/jobs/[a-z0-9-]+", u.path) is not None)
    )


def row(url, title, company, loc, body, stamp, kind, now, ref=None):
    if not (title and company and body and british(loc) and recent(stamp, now)):
        return None
    return dict(
        board="web:" + urlsplit(url).hostname,
        url=url,
        title=title.strip(),
        company=company.strip(),
        location=loc,
        body=body,
        posted=stamp,
        employment=kind,
        mode="",
        ref=ref or hashlib.sha256(url.encode()).hexdigest(),
    )


def watch(soup, url, now):
    rows = []
    for card in soup.select("article.job-card"):
        clock = card.select_one("time[datetime]")
        heading = card.select_one("h2[id]")
        desc = card.select_one(".job-card-body")
        if not (clock and heading and desc):
            continue
        title = heading.get_text(strip=True)
        values = {
            dt.get_text(strip=True): dt.find_next_sibling("dd").get_text(strip=True)
            for dt in card.select("dt")
            if dt.find_next_sibling("dd")
        }
        ref = heading["id"]
        if not re.fullmatch(r"job-role-[a-zA-Z0-9-]+", ref):
            continue
        item = row(
            url + "#" + ref,
            title,
            values.get("Hiring Organisation"),
            values.get("Location", ""),
            desc.get_text(" ", strip=True),
            clock["datetime"],
            values.get("Employment Type", ""),
            now,
            ref,
        )
        if item:
            item["pay"] = values.get("Salary")
            rows.append(item)
    return rows


def workhub(soup, url, now):
    fields = {
        tr.th.text.strip().rstrip(":"): tr.td.text.strip()
        for tr in soup.select("#view-job-summary-table tr")
        if tr.th and tr.td
    }
    if not fields:
        return None

    def date(key):
        return datetime.strptime(
            fields[key].replace(" Sept ", " Sep "), "%d %b %Y"
        ).date()

    if fields.get("Closing date") and date("Closing date") < now.date():
        return None
    return row(
        url,
        soup.h1.text,
        fields["Company"],
        fields["Location"],
        soup.main.get_text(" ", strip=True).split("Similar jobs")[0],
        date("Posting date").isoformat(),
        fields.get("Job type", ""),
        now,
    )


def structured(soup, url, now):
    for script in soup.select('script[type="application/ld+json"]'):
        try:
            data = json.loads(script.get_text())
        except ValueError:
            continue
        entries = data if isinstance(data, list) else data.get("@graph", [data])
        for x in entries:
            if not isinstance(x, dict) or x.get("@type") != "JobPosting":
                continue
            if (
                x.get("validThrough")
                and x["validThrough"][:10] < now.date().isoformat()
            ):
                continue
            locations = x.get("jobLocation", [])
            for place in locations if isinstance(locations, list) else [locations]:
                addr = place.get("address", {})
                country = addr.get("addressCountry", "")
                if isinstance(country, dict):
                    country = country.get("name", "")
                if country and not british(country):
                    continue
                loc = ", ".join(
                    filter(
                        None,
                        [
                            addr.get("addressLocality"),
                            addr.get("addressRegion"),
                            country,
                        ],
                    )
                )
                item = row(
                    url,
                    x.get("title"),
                    x["hiringOrganization"]["name"],
                    loc,
                    plain(x.get("description")),
                    x.get("datePosted"),
                    str(x.get("employmentType", "")),
                    now,
                )
                if item:
                    return item


def extra(now):
    client = Client()
    feeds = {}

    def add(host, rows):
        dest = feeds.setdefault("web:" + host, dict(total=0, rows=[]))
        dest["rows"].extend(rows)
        dest["total"] += len(rows)

    for topic in TOPICS:
        url = f"https://{WATCH}/find/{topic}-jobs-in-UK"
        try:
            soup = BeautifulSoup(client.get(url).content, "html.parser")
            if not soup.select_one("article.job-card"):
                logging.warning("No readable vacancy cards for %s", topic)
                continue
            add(WATCH, watch(soup, url, now))
        except Exception as exc:
            logging.warning("Topic %s unavailable (%s)", topic, type(exc).__name__)
    if "web:" + WATCH not in feeds:
        feeds["web:" + WATCH] = dict(error="Index unavailable")
    token = os.environ.pop("BRAVE_SEARCH_API_KEY", "")
    seen = set()
    count = 0
    for q in QUERIES:
        if not token:
            logging.warning("Search API not configured")
            break
        try:
            res = requests.get(
                "https://api.search.brave.com/res/v1/web/search",
                headers={"X-Subscription-Token": token},
                timeout=15,
                allow_redirects=False,
                params=dict(q=q, country="gb", freshness="pw", count=20),
            )
            if res.status_code != 200:
                logging.warning("Search API unavailable (%s)", res.status_code)
                break
            results = res.json().get("web", {}).get("results", [])
            count += 1
        except Exception as exc:
            logging.warning("Search API failed (%s)", type(exc).__name__)
            break
        time.sleep(1.2)
        for result in results:
            try:
                url = result["url"].split("#")[0]
                if not allowed(url) or url in seen:
                    continue
                seen.add(url)
                host = urlsplit(url).hostname
                soup = BeautifulSoup(client.get(url).content, "html.parser")
                parser = workhub if host == GOV else structured
                item = parser(soup, url, now)
                if item:
                    add(host, [item])
            except Exception as exc:
                logging.info("Listing unavailable (%s)", type(exc).__name__)
    print(
        "Search queries completed:",
        count,
        "eligible links checked:",
        len(seen),
        "recent index rows:",
        feeds["web:" + WATCH].get("total", 0),
        flush=True,
    )
    return feeds
