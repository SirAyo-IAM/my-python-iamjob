"""Curated UK employer portals. Only follow public same-host links."""

import csv
import re
import time
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit, urldefrag

from bs4 import BeautifulSoup

from providers import IDENTITY

with Path(__file__).with_name("employers.tsv").open(encoding="utf8") as handle:
    REGISTER = list(csv.DictReader(handle, delimiter="\t"))
PORTALS = {urlsplit(x["careers"]).hostname: x for x in REGISTER}
KPMG = "www.kpmgcareers.co.uk"
TERMS = re.compile(
    r"identity|privileged.access|cyberark|sailpoint|access.management|access.governance|saviynt|beyondtrust|delinea|entra.id|active.directory|okta|(?:^|[^a-z])(?:iam|idam|pam|iga|ciam)(?![a-z])",
    re.I,
)
JOB = re.compile(
    r"vacanc|jobs?|career|recruit|position|opening|opportunit|apply|role|stellen", re.I
)


def safe(host, base, link):
    try:
        url = urldefrag(urljoin(base, link.strip()))[0]
        u = urlsplit(url)
        if (
            u.scheme == "https"
            and u.netloc == host
            and not re.search(
                r"[\\\s\x00-\x1f]|(?:token|signature|api_key|password)=", url, re.I
            )
        ):
            return url
    except (TypeError, ValueError):
        return None


def direct(host, company):
    if host not in PORTALS:
        return False

    # A shared or group portal alone cannot establish the employing entity.
    def norm(s):
        return re.sub(
            r"[^a-z0-9]",
            "",
            re.sub(r"\b(?:plc|limited|ltd|uk|group|the)\b", "", s.lower()),
        )

    return bool(norm(company)) and norm(PORTALS[host]["employer"]) == norm(company)


def portal_links(client, host, deadline):
    start = PORTALS[host]["careers"]
    pages = [start]
    if host == KPMG:
        pages.extend(
            start.replace("Identity", term)
            for term in ("IAM", "PAM", "CyberArk", "SailPoint")
        )
    if host in (
        "careers.bentleymotors.com",
        "www.jaguarlandrovercareers.com",
        "jobs.bt.com",
        "careers.bbc.co.uk",
        "jobs.standardchartered.com",
    ):
        pages.extend(
            "https://" + host + "/search/?q=" + t
            for t in ("identity", "IAM", "PAM", "CyberArk")
        )
    links = {}
    read = errors = maps = 0
    limit = 12 if host == KPMG else 6

    def candidate(url, label):
        if (
            url
            and url not in pages
            and JOB.search(url)
            and (IDENTITY.search(label) or TERMS.search(unquote(urlsplit(url).path)))
        ):
            links[url] = None

    for base in pages:
        if (
            read + errors >= limit
            or time.monotonic() > deadline
            or host in client.blocked
        ):
            break
        try:
            doc = BeautifulSoup(client.get(base).content, "html.parser")
            read += 1
            for a in doc.select("a[href]"):
                url = safe(host, base, a["href"])
                if not url:
                    continue
                label = a.get_text(" ", strip=True)
                if (
                    host == KPMG and "page=" in url and "/search/vacancies/" in url
                ) or (
                    re.fullmatch(
                        r"(?:view|see|search|find|browse)(?: all| our| current)? (?:jobs|vacancies|openings|roles)",
                        label,
                        re.I,
                    )
                    and JOB.search(url)
                ):
                    if url not in pages:
                        pages.append(url)
                else:
                    candidate(url, label)
            if host == KPMG:
                # Result cards may have only a selected vacancy hyperlink.
                for slug, ref in re.findall(
                    r"/[Vv]acancies/([a-zA-Z0-9-]+)/(\d{5,9})", str(doc)
                ):
                    if TERMS.search(slug) or slug.lower().startswith(("iam", "pam")):
                        links[
                            "https://" + host + "/Vacancies/" + slug.lower() + "/" + ref
                        ] = None
        except Exception:
            errors += 1
            if host not in client.rules:
                break
    if host in client.rules:
        roots = client.rules[host].site_maps() or []
        queue = [v for x in roots if (v := safe(host, start, x)) and v.endswith(".xml")]
        queue.sort(key=lambda s: not JOB.search(urlsplit(s).path))
        for i, url in enumerate(queue):
            if i >= 4 or time.monotonic() > deadline or host in client.blocked:
                break
            try:
                with client.get(url, stream=True) as res:
                    data = bytearray()
                    for chunk in res.iter_content(65536):
                        data.extend(chunk)
                        if len(data) > 6000000:
                            break
                maps += 1
                for loc in re.findall(
                    r"<loc>\s*([^<]+?)\s*</loc>", data.decode("utf8", "ignore")
                ):
                    loc = safe(host, start, loc.replace("&amp;", "&"))
                    if not loc:
                        continue
                    if loc.endswith(".xml"):
                        if JOB.search(urlsplit(loc).path) and loc not in queue:
                            queue.append(loc)
                    else:
                        candidate(loc, "")
            except Exception:
                errors += 1
    print(
        "Portal",
        host,
        "pages",
        read,
        "maps",
        maps,
        "identity links",
        len(links),
        "errors",
        errors,
        flush=True,
    )
    return links
