"""Public vacancy facts for private alerts. Never follow links in job descriptions."""

import hashlib
import json
import logging
import os
import re
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup

from providers import (
    AGENCIES,
    HOST_NAMES,
    NTT,
    SEARCHES,
    index_links,
    microdata,
    queries,
)
from employers import PORTALS, portal_links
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
    "Privileged-Access",
    "Identity-Governance",
    "Identity-and-Access-Management",
    "CyberArk-Engineer",
    "Entra-ID",
)
HOSTS = {
    GOV,
    "www.accenture.com",
    "careers.ba.com",
    "www.jobleads.com",
    "www.learn4good.com",
    "contractfeed.co.uk",
    "candidatesubmission.sysgroup.com",
    "www.talan.com",
    "cybernorth.biz",
    "evoportaluk.tracker-rms.com",
    "apply.careers.hsbc.com",
    "portal.careers.hsbc.com",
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
    'site:uk.linkedin.com/jobs/view "CyberArk" OR "PAM Engineer"',
    'site:uk.linkedin.com/jobs/view "IAM Analyst" OR "IAM Engineer" OR "SailPoint"',
    'site:uk.linkedin.com/jobs/view "PAM Analyst" OR "privileged access management"',
    'site:jobs.smartrecruiters.com London "PAM" OR "CyberArk" OR "identity governance"',
    'site:myworkdayjobs.com UK "CyberArk" OR "PAM Engineer" OR "IAM Security Engineer"',
    'site:jobleads.com/gb/job "CyberArk" OR "PAM Engineer"',
    'site:learn4good.com/jobs "CyberArk" UK',
    'UK "CyberArk Architect" OR "CyberArk Engineer" jobs',
    'UK "PAM Analyst" OR "PAM Consultant" jobs',
    'UK "SailPoint Engineering Lead" OR "IAM Governance Analyst" jobs',
    '"Reed Technology" UK IAM OR "privileged access" OR "CyberArk" jobs',
    '"Adecco" UK IAM OR "privileged access" OR "SailPoint" jobs',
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
            u.hostname in HOST_NAMES
            or u.hostname in HOSTS
            or u.hostname in PORTALS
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


def records(soup, host):
    for script in soup.select('script[type="application/ld+json"]'):
        try:
            data = json.loads(script.get_text())
        except ValueError:
            continue
        for x in data if isinstance(data, list) else [data]:
            if not isinstance(x, dict):
                continue
            for record in x.get("@graph") or [x]:
                if isinstance(record, dict) and record.get("@type") == "JobPosting":
                    yield record
    fallback = microdata(soup, host)
    if fallback:
        yield fallback


def structured(soup, url, now, archive=None):
    host = urlsplit(url).hostname
    for x in records(soup, host):
        if (
            x.get("validThrough")
            and str(x["validThrough"])[:10] < now.date().isoformat()
        ):
            continue
        org = x.get("hiringOrganization")
        if isinstance(org, dict):
            org = org.get("name")
        if host in AGENCIES and host != "www.reed.co.uk":
            org = HOST_NAMES[host]
        if not isinstance(org, str) or not org.strip():
            continue
        locations = x.get("jobLocation") or []
        if not isinstance(locations, list):
            locations = [locations]
        if host in NTT:
            label = soup.find("h6", string=lambda t: t and t.strip() == "Location")
            value = label.parent.select_one(".white") if label else None
            if value:
                locations = locations + [
                    {"address": {"addressLocality": value.get_text(" ", strip=True)}}
                ]
        if x.get("jobLocationType") == "TELECOMMUTE":
            regions = x.get("applicantLocationRequirements") or []
            for region in regions if isinstance(regions, list) else [regions]:
                if isinstance(region, dict) and region.get("@type") == "Country":
                    locations = locations + [
                        {
                            "address": {
                                "addressCountry": region.get("name"),
                                "addressLocality": "Remote",
                            }
                        }
                    ]
        uk = []
        for place in locations:
            if not isinstance(place, dict):
                continue
            addr = place.get("address")
            if not isinstance(addr, dict):
                continue
            country = addr.get("addressCountry") or ""
            if isinstance(country, dict):
                country = country.get("name", "")
            if country == "GBR":
                country = "GB"
            if country and not british(country):
                continue
            parts = [addr.get("addressLocality"), addr.get("addressRegion"), country]
            loc = ", ".join(
                dict.fromkeys(
                    v
                    for v in parts
                    if isinstance(v, str) and v and v.lower() != "unavailable"
                )
            )
            if british(loc) and loc not in uk:
                uk.append(loc)
        if uk:
            item = row(
                url,
                x.get("title"),
                org,
                " | ".join(uk),
                plain(x.get("description")),
                x.get("datePosted"),
                str(x.get("employmentType", "")),
                now,
            )
            if item:
                return item
            if archive is not None and x.get("datePosted") and x.get("title"):
                day = datetime.fromisoformat(x["datePosted"]).date()
                if 7 <= (now.date() - day).days <= 365:
                    archive.append((org, x["title"], uk, day.isoformat()))


def canonical(url):
    u = urlsplit(url)
    # Preserve requisition identifiers and remove marketing parameters only.
    params = [
        (k, v)
        for k, v in parse_qsl(u.query, keep_blank_values=True)
        if not k.lower().startswith("utm_")
        and k.lower() not in ("src", "source", "gh_src", "jobsource", "trk")
    ]
    return urlunsplit((u.scheme, u.netloc, u.path, urlencode(params), ""))


def search_index(token):
    candidates = defaultdict(dict)
    completed = 0
    scoped = list(queries())
    plans = [("", q) for q in QUERIES] + scoped
    deadline = time.monotonic() + 215
    followups = set()
    for scope, q in plans:
        if time.monotonic() > deadline:
            break
        if not token:
            logging.warning("Search API not configured")
            break
        try:
            res = requests.get(
                "https://api.search.brave.com/res/v1/web/search",
                headers={"X-Subscription-Token": token},
                timeout=15,
                allow_redirects=False,
                params=dict(
                    q=q, country="gb", freshness="pm" if scope else "pw", count=20
                ),
            )
            if res.status_code != 200:
                logging.warning("Search API unavailable (%s)", res.status_code)
                if res.status_code in (401, 402, 403, 429):
                    break
                continue
            results = res.json().get("web", {}).get("results", [])
            completed += 1
        except Exception as exc:
            logging.warning("Search API failed (%s)", type(exc).__name__)
            continue
        finally:
            time.sleep(1.2)
        accepted = 0
        for result in results:
            try:
                url = canonical(result["url"])
                host = urlsplit(url).hostname
                # Public search results provide leads only. Never fetch LinkedIn pages.
                if host in ("uk.linkedin.com", "www.linkedin.com") and urlsplit(
                    url
                ).path.startswith("/jobs/view/"):
                    lead = plain(result.get("title", "")).split("|")[0].split(" — ")[0]
                    if (
                        len(followups) < 6
                        and lead not in followups
                        and re.search(
                            r"\b(?:IAM|PAM|SailPoint|CyberArk|IDAM|privileged access|identity governance)\b",
                            lead,
                            re.I,
                        )
                        and re.fullmatch(r"[\w &(),./+–’'-]{8,140}", lead)
                    ):
                        followups.add(lead)
                        plans.append(("", lead + " UK vacancy -site:linkedin.com"))
                    continue
                if not allowed(url) or (scope and host != scope.split("/")[0]):
                    continue
                candidates[host][url] = None
                accepted += 1
            except (ValueError, KeyError, TypeError):
                continue
        if scope:
            print("Site search", scope, "candidate links", accepted, flush=True)
    print("Indexed job title follow-ups:", len(followups), flush=True)
    print("Search queries completed:", completed, "planned:", len(plans), flush=True)
    if completed < len(plans):
        print("::warning::Search API coverage incomplete. Check key and quota.")
    return candidates


def scan_host(host, links, now, deadline=None, archive=None):
    client = Client()
    rows = []
    pages = errors = indexes = 0
    # Restrict each host to one serial worker with its own robots and rate-limit state.
    if deadline is None:
        deadline = time.monotonic() + 520
    if host in PORTALS:
        try:
            links.update(portal_links(client, host, deadline))
        except Exception as exc:
            print("::warning::Portal unavailable", host, type(exc).__name__)
    for path in SEARCHES.get(host, ()):
        if time.monotonic() > deadline or host in client.blocked:
            break
        try:
            doc = BeautifulSoup(
                client.get("https://" + host + path).content, "html.parser"
            )
            indexes += 1
            for url in index_links(host, doc):
                links[canonical(url)] = None
        except Exception:
            errors += 1
    for url in list(links)[:40]:
        if time.monotonic() > deadline:
            print("::warning::Time budget reached for", host)
            break
        try:
            if not allowed(url) or urlsplit(url).hostname != host:
                continue
            soup = BeautifulSoup(client.get(url).content, "html.parser")
            pages += 1
            item = (
                workhub(soup, url, now)
                if host == GOV
                else structured(soup, url, now, archive)
            )
            if item:
                rows.append(item)
            elif host in PORTALS and not any(
                x.get("datePosted") for x in records(soup, host)
            ):
                print("Portal detail missing structured date", host, flush=True)
        except Exception:
            errors += 1
            if host in client.blocked or (host not in client.rules and not pages):
                break
    print(
        "Public pages",
        host,
        "indexes",
        indexes,
        "read",
        pages,
        "errors",
        errors,
        "recent UK",
        len(rows),
        flush=True,
    )
    return host, rows


def pair_earlier(feeds, archive):
    # Older pages can corroborate an advert but can never create an alert.
    def identity(org, title, location):
        org = re.sub(r"\s+(?:plc|ltd|limited)$", "", org.strip().casefold())
        return (
            org,
            re.sub(r"\W+", " ", title.casefold()).strip(),
            location.split(",")[0].strip().casefold(),
        )

    old = {}
    for org, title, places, day in archive:
        for place in places:
            key = identity(org, title, place)
            if key[-1] not in (
                "",
                "gb",
                "uk",
                "united kingdom",
                "remote",
                "england",
                "wales",
                "scotland",
                "northern ireland",
            ):
                old[key] = max(day, old.get(key, ""))
    for feed in feeds.values():
        for item in feed.get("rows", []):
            key = identity(item["company"], item["title"], item["location"])
            if key in old:
                item["prior_post"] = old[key]


def extra(now):
    from google_jobs import BOARD, collect_google

    google = collect_google(now)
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
    candidates = search_index(token)
    for host in (*SEARCHES, *PORTALS):
        candidates.setdefault(host, {})
    deadline = time.monotonic() + 520
    archives = {host: [] for host in candidates}
    with ThreadPoolExecutor(max_workers=8) as pool:
        tasks = [
            pool.submit(scan_host, host, links, now, deadline, archives[host])
            for host, links in candidates.items()
        ]
        for task in tasks:
            host, rows = task.result()
            if rows:
                add(host, rows)
    if google is not None:
        feeds[BOARD] = google
    pair_earlier(feeds, [entry for group in archives.values() for entry in group])
    print("Recent index rows:", feeds["web:" + WATCH].get("total", 0), flush=True)
    return feeds
