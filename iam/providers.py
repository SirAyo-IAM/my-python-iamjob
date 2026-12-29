"""UK technology providers and recruiters. Scope searches to public job pages."""

import re
from datetime import datetime
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

MSP = {
    "nttdatajobs.com": "NTT DATA UK",
    "nttdata.jobs": "NTT DATA UK",
    "careers.services.global.ntt": "NTT",
    "www.accenture.com/gb-en/careers": "Accenture",
    "careers.computacenter.com/uk": "Computacenter",
    "jobs.computacenter.com": "Computacenter",
    "careers.capgemini.com": "Capgemini",
    "careers.dxc.com": "DXC Technology",
    "dxctechnology.wd1.myworkdayjobs.com": "DXC Technology",
    "kyndryl.wd5.myworkdayjobs.com": "Kyndryl",
    "careers.hcltech.com": "HCLTech",
    "ibegin.tcsapps.com/candidate/next/en-GB": "TCS",
    "careers.wipro.com": "Wipro",
    "www.jobs.global.fujitsu.com": "Fujitsu",
    "jobs.atos.net": "Atos",
    "careers.soprasteria.co.uk": "Sopra Steria",
    "careers.cognizant.com/uki-en": "Cognizant",
    "cgi.njoyn.com": "CGI",
}
RECRUITERS = {
    "www.adecco.com/en-gb/job-search": "Adecco",
    "www.reed.co.uk/jobs": "Reed Technology",
    "www.reed.com/jobs": "Reed",
    "www.hays.co.uk/job-detail": "Hays",
    "www.experis.co.uk": "Experis",
    "www.lorienglobal.com/jobs": "Lorien",
    "www.robertwalters.co.uk": "Robert Walters",
    "www.roberthalf.com/gb/en": "Robert Half",
    "www.michaelpage.co.uk": "Michael Page",
    "www.harveynash.co.uk": "Harvey Nash",
    "www.sandersonplc.com/job": "Sanderson",
    "www.lafosse.com": "La Fosse",
    "www.computerfutures.com/en-gb": "Computer Futures",
    "www.triarecruitment.com/jobs": "TRIA Recruitment",
    "www.randstad.co.uk/jobs": "Randstad",
    "www.gcstechtalent.com": "GCS",
}
SITES = MSP | RECRUITERS
HOST_NAMES = {scope.split("/")[0]: name for scope, name in SITES.items()}
AGENCIES = {scope.split("/")[0] for scope in RECRUITERS}
NTT = {"nttdatajobs.com", "nttdata.jobs"}
# Search the keyword forms separately from the web index. Only follow public job links.
SEARCHES = {
    "nttdatajobs.com": ["/vacancies/"],
    "jobs.computacenter.com": [
        "/search/?q=" + q + "&locationsearch=United+Kingdom"
        for q in ("IAM", "PAM", "Identity", "CyberArk")
    ],
    "careers.capgemini.com": [
        "/search/?q=" + q + "&locationsearch=United+Kingdom"
        for q in ("IAM", "PAM", "Identity", "SailPoint", "CyberArk")
    ],
    "www.hays.co.uk": [
        "/job-search/" + q + "-jobs"
        for q in (
            "iam-engineer",
            "identity-and-access-management",
            "cyberark",
            "sailpoint",
        )
    ],
    "www.sandersonplc.com": ["/candidates/search-jobs/"],
    "www.experis.co.uk": ["/jobs"],
}
IDENTITY = re.compile(
    r"\b(?:iam|pam|idam|iga|ciam|identity|privileged|access management|sailpoint|cyberark|delinea|beyondtrust|saviynt|okta|entra|active directory|jml|access governance)\b",
    re.IGNORECASE,
)


def queries():
    for scope in SITES:
        prefix = '"Reed Technology" ' if scope.startswith("www.reed.co.uk") else ""
        yield (
            scope,
            f'site:{scope} UK {prefix}"IAM" OR "PAM" OR "identity and access" OR "privileged access" OR "SailPoint" OR "CyberArk" OR "IDAM"',
        )


def index_links(host, soup):
    for a in soup.select("a[href]"):
        url = urlsplit(urljoin("https://" + host + "/", a["href"]))
        if url.scheme != "https" or url.netloc != host:
            continue
        if not re.fullmatch(
            r"/(?:vacancies|job|job-detail)/[^/]+(?:/\d+)?/?", url.path
        ):
            continue
        if not IDENTITY.search(a.get_text(" ", strip=True) + " " + unquote(url.path)):
            continue
        yield urlunsplit(("https", host, url.path, "", ""))


def microdata(soup, host):
    """Convert public HTML JobPosting properties to the same shape as JSON-LD."""
    if host not in HOST_NAMES and host != "jobs.smartrecruiters.com":
        return None

    def field(key):
        node = soup.select_one('[itemprop="' + key + '"]')
        return (
            (node.get("content") or node.get_text(" ", strip=True)).strip()
            if node
            else ""
        )

    employer = HOST_NAMES.get(host)
    if host == "jobs.smartrecruiters.com":
        node = soup.select_one('[itemprop="hiringOrganization"] [itemprop="name"]')
        if not node:
            return None
        employer = node.get("content") or node.get_text(" ", strip=True)
    stamp = field("datePosted")
    if not stamp or not field("title") or not field("description"):
        return None
    if " UTC " in stamp:
        stamp = (
            datetime.strptime(stamp, "%a %b %d %H:%M:%S UTC %Y").isoformat() + "+00:00"
        )
    locations = []
    for node in soup.select('[itemprop="address"]'):
        parts = {}
        for key in ("addressCountry", "addressLocality", "streetAddress"):
            value = node.select_one('[itemprop="' + key + '"]')
            if value:
                parts[key] = value.get("content") or value.get_text(" ", strip=True)
        if parts:
            parts.setdefault("addressLocality", parts.get("streetAddress", ""))
            locations.append({"address": parts})
    if not locations and field("addressCountry"):
        locations = [
            {
                "address": {
                    "addressCountry": field("addressCountry"),
                    "addressLocality": field("addressLocality"),
                }
            }
        ]
    kind = field("employmentType")
    if not kind:
        match = re.search(
            r"Contract Type:\s*(Permanent|Contract|Fixed.Term|Temporary)",
            soup.get_text(" ", strip=True),
            re.IGNORECASE,
        )
        kind = match[1] if match else ""
    return {
        "@type": "JobPosting",
        "title": field("title"),
        "datePosted": stamp,
        "description": field("description"),
        "employmentType": kind,
        "validThrough": field("validThrough"),
        "hiringOrganization": employer,
        "jobLocation": locations,
    }
