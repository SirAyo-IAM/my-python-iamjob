"""Public employer feeds. No session cookies, private endpoints or challenge handling."""

import html
import json
import re
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser
from zoneinfo import ZoneInfo

import requests
from bs4 import BeautifulSoup

UK = ZoneInfo("Europe/London")
AGENT = "UKIdentityVacancies/1.0"
geo = re.compile(
    r"\b(?:UK|U\.K|GB|United Kingdom|Great Britain|England|Scotland|Wales|Northern Ireland|London|Manchester|Glasgow|Belfast|Derry|Cardiff|Newport|Swansea|Edinburgh|Aberdeen|Leeds|Reading|Birmingham|Newcastle upon Tyne|Bristol|Cambridge|Oxford|Sheffield|Nottingham|Liverpool|Leicester|Southampton|Bournemouth|Bath|Gloucester|York|Dundee|Milton Keynes|Guildford|Brighton|Slough|Basingstoke|Belfast|Coventry|Cheltenham|Swindon|Exeter|Warwick|Portsmouth|Chester|Hampshire|Surrey|Kent|Essex|Berkshire|Yorkshire|Derby|Norwich|Ipswich|Solihull|Bracknell|Burgess Hill|Crawley|Staines|Woking|Watford|Northampton|Reigate|Luton|Newry|Lisburn|Wrexham|Bangor|Inverness|Stirling|Peterborough|Antrim|Newtownabbey|Craigavon|Coleraine|Londonderry|Armagh|Fife|Falkirk|Paisley|Perthshire|Livingston|Renfrew|Caerphilly|Bridgend|Merthyr Tydfil|Newport Gwent|Pontypridd|Conwy|Monmouthshire|Gwent|Bexhill|Hove|Bournemouth|Gateshead|Tyne and Wear|Salford|Bradford|Derbyshire|Bolton|Wakefield|Stevenage|Warrington|Warwickshire|Lancashire|Cornwall|Devon|Gloucestershire|Oxfordshire|Cambridgeshire|Aberdeenshire)\b",
    re.IGNORECASE,
)


def british(loc):
    return (
        bool(geo.search(loc))
        and not re.search(
            r"\b(New York|New England|New London|Ontario|Massachusetts|Alabama|Pennsylvania|New Hampshire|Connecticut|USA|United States|Australia|New Zealand)\b|, (MA|AL|ON|PA|KY|WA|NH|CT|VA|TX|US)\b",
            loc,
            re.IGNORECASE,
        )
        or bool(
            re.search(
                r"\b(UK|United Kingdom|Great Britain|Northern Ireland)\b",
                loc,
                re.IGNORECASE,
            )
        )
    )


def recent(stamp, now):
    if not stamp:
        return False
    d = datetime.fromisoformat(stamp)
    if not d.tzinfo:
        d = d.replace(tzinfo=UK)
    return now.date() - timedelta(days=6) <= d.astimezone(UK).date() and d <= now


class Client:
    def __init__(self):
        self.s = requests.Session()
        self.s.headers["User-Agent"] = AGENT
        self.rules = {}
        self.ready = {}
        self.blocked = set()

    def request(self, url, **kw):
        host = urlsplit(url).netloc
        if host in self.blocked:
            raise RuntimeError("paused host")
        time.sleep(max(0, self.ready.get(host, 0) - time.monotonic()))
        r = self.s.get(url, timeout=(6, 30), allow_redirects=False, **kw)
        self.ready[host] = time.monotonic() + max(
            1, self.rules.get(host) and self.rules[host].crawl_delay(AGENT) or 1
        )
        if r.status_code == 429:
            self.blocked.add(host)
        if r.is_redirect:
            raise RuntimeError("redirect refused")
        return r

    def get(self, url, **kw):
        host = urlsplit(url).netloc
        if host not in self.rules:
            r = self.request("https://" + host + "/robots.txt")
            # Ashby returns 401 for robots but explicitly documents this public API.
            public = host == "api.ashbyhq.com" and r.status_code == 401
            if not public and r.status_code != 404:
                r.raise_for_status()
            rules = RobotFileParser()
            rules.parse(r.text.splitlines() if r.ok else [])
            self.rules[host] = rules
        if not self.rules[host].can_fetch(AGENT, url):
            raise RuntimeError("robots exclusion")
        r = self.request(url, **kw)
        r.raise_for_status()
        return r


def plain(body):
    return BeautifulSoup(html.unescape(body or ""), "html.parser").get_text(
        " ", strip=True
    )


def workable(items, key, now):
    rows = []
    if not items:
        raise ValueError("empty Workable feed")
    for x in items:
        stamp = x.get("published_on")
        if stamp and not recent(stamp, now):
            continue
        locs = [
            v
            for v in x.get("locations") or [x]
            if v.get("countryCode") == "GB" or v.get("country") == "United Kingdom"
        ]
        if not locs:
            continue
        location = " | ".join(
            dict.fromkeys(
                ", ".join(
                    filter(
                        None,
                        [
                            v.get("city"),
                            v.get("region") or v.get("state"),
                            "United Kingdom",
                        ],
                    )
                )
                for v in locs
            )
        )
        rows.append(
            dict(
                board=key,
                ref=x["shortcode"],
                title=x["title"],
                location=location,
                url=x["url"],
                posted=stamp,
                body=" ".join(
                    plain(x.get(k)) for k in ("description", "requirements", "benefits")
                ),
                company="",
                mode="Remote" if x.get("telecommuting") is True else "",
            )
        )
    return len(items), rows


def feed(client, key, now, cache=None):
    kind, b = key.split(":")
    url = {
        "wk": f"https://apply.workable.com/api/v1/widget/accounts/{b}?details=true",
        "gh": f"https://boards-api.greenhouse.io/v1/boards/{b}/jobs",
        "ash": f"https://api.ashbyhq.com/posting-api/job-board/{b}",
        "lv": f"https://api.lever.co/v0/postings/{b}?mode=json",
    }[kind]
    if kind == "wk":
        return workable(client.get(url).json()["jobs"], key, now)
    if cache:
        items = json.loads((cache / (b if kind == "gh" else key)).read_text())
    else:
        data = client.get(url).json()
        items = data if kind == "lv" else data["jobs"]
    if not isinstance(items, list) or not items:
        raise ValueError("empty or invalid board")
    rows = []
    for x in items:
        if not x.get("isListed", True):
            continue
        if kind == "gh":
            loc = x["location"]["name"]
            stamp = x.get("first_published")
            link = x["absolute_url"]
            title = x["title"]
            body = ""
            if (
                x.get("application_deadline")
                and datetime.fromisoformat(x["application_deadline"]) < now
            ):
                continue
        elif kind == "ash":
            loc = " | ".join(
                [x["location"]]
                + [
                    v["location"]
                    for v in x.get("secondaryLocations", [])
                    if v.get("location")
                ]
            )
            if ((x.get("address") or {}).get("postalAddress") or {}).get(
                "addressCountry"
            ) in ("GB", "United Kingdom"):
                loc += "" if british(loc) else " UK"
            stamp = x.get("publishedAt")
            link = x["jobUrl"]
            title = x["title"]
            body = x["descriptionPlain"]
        else:
            loc = x["categories"].get("location", "") + (
                " UK" if x.get("country") == "GB" else ""
            )
            title = x["text"]
            link = x["hostedUrl"]
            stamp = None
            body = (
                x.get("descriptionPlain", "")
                + " "
                + plain(" ".join(v["content"] for v in x.get("lists", [])))
            )
            if not british(loc):
                continue
            # Creation is not proof of publication. Only accept a public JobPosting date.
            if not re.search(
                "identity|iam\\b|pam\\b|access management|security|engineer|administrator|systems|infrastructure|cyberark|sailpoint|okta|iga\\b",
                title,
                re.IGNORECASE,
            ):
                continue
            if not link.startswith(f"https://jobs.lever.co/{b}/"):
                continue
            if x.get("createdAt") and not recent(
                datetime.fromtimestamp(x["createdAt"] / 1000, UTC).isoformat(),
                now,
            ):
                continue
            page = BeautifulSoup(client.get(link).text, "html.parser")
            for tag in page.select('script[type="application/ld+json"]'):
                obj = json.loads(tag.string)
                if isinstance(obj, dict) and obj.get("@type") == "JobPosting":
                    stamp = obj.get("datePosted")
        if not british(loc) or (stamp and not recent(stamp, now)):
            continue
        if kind == "gh":
            detail = client.get(url + "/" + str(int(x["id"]))).json()
            body = plain(detail["content"])
        rows.append(
            dict(
                board=key,
                ref=str(x.get("internal_job_id") or x["id"]),
                title=title,
                location=loc,
                url=link,
                posted=stamp,
                body=body,
                company=x.get("company_name", ""),
                mode=x.get("workplaceType") or "",
            )
        )
    return len(items), rows
