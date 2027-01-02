import re
from datetime import datetime
from urllib.parse import urlsplit

from discover import BOARDS
from sources import UK


def has(pattern, text):
    return bool(re.search(pattern, text, re.IGNORECASE))


# Role eligibility precedes scoring. Vendor marketing copy alone is insufficient.
DOMAINS = {
    "IGA": r"iga|sailpoint|identityiq|saviynt|identity governance|access governance|access (?:reviews?|certification|recertification)|entitlement management|identity lifecycle|joiners?[ ,/–-]+movers?[ ,/–-]+leavers?|jml|segregation of duties",
    "PAM": r"pam|privileged (?:access|account|identity|session)s?|cyberark|beyondtrust|delinea|password vaulting|privilege elevation|privileged access management",
    "IAM": r"iam|idam|ciam|identity (?:and |& )?access|identity (?:consultant|management|administration|operations|provisioning|services|security|engineer|analyst|administrator|architect|specialist)|access (?:management|administration|provisioning)|(?:identity|user|account) (?:de)?provisioning|workforce identity|access requests?",
    "Related": r"active directory|directory services|azure ad|entra (?:id|connect)|conditional access|okta|adfs|ad fs|sso|single sign.on|mfa|scim|rbac|authentication|multi.factor authentication",
}
ACTIONS = r"\b(?:administ\w+|manag(?:e|es|ed|ing)|operat(?:e|es|ed|ing)|oversee\w*|implement\w*|deploy\w*|configur\w+|troubleshoot\w*|maintain\w*|support(?:ing|ed|s)?|provision(?:ing|ed)?|deprovision\w*|automate\w*|govern(?:ing|s|ed)?|deliver(?:ing|ed)?|integrat\w+|enforc\w+|review(?:ing|ed)?|revoke\w*|own(?:s|ing|ed)?|lead(?:s|ing)?|audit(?:ing|s|ed)?|monitor\w*|design(?:ing|ed)?)\b"


def classify(title, body):
    title = re.sub(r"[_\s]+", " ", title).strip()
    if has(
        r"\b(?:sales|presales|pre.sales|marketing|recruiter|account executive|business development|physical (?:access|security)|brand identity|graphic designer|product (?:manager|management|owner|director|lead)|head of product|product strategy|product marketing)\b",
        title,
    ):
        return None

    def domains(text):
        return [
            k
            for k, pattern in DOMAINS.items()
            if has(r"\b(?:" + pattern + r")\b", text)
        ]

    dedicated = domains(title)
    software = has(
        r"\b(software|full.stack|frontend|backend|front.end|back.end|mobile|platform security|machine identity|product security|application developer|developer)\b",
        title,
    )
    platform = has(
        r"\b(?:sailpoint|identityiq|saviynt|cyberark|delinea|beyondtrust|okta|entra id|active directory|iga|pam|iam|idam)\b",
        title,
    )
    if (
        platform
        and dedicated
        and has(r"\bdeveloper\b", title)
        and not has(
            r"\b(software|full.stack|front.end|back.end|mobile|application developer|product)\b",
            title,
        )
    ):
        return dedicated[0]
    if software and not platform:
        return None
    if (
        dedicated
        and not software
        and not has(r"\b(authentication|sso|mfa|scim|rbac|single sign.on)\b", title)
    ):
        return dedicated[0]
    if not has(
        r"\b(?:engineer|security|analyst|specialist|admin|administrator|architect|manager|support|operations|consultant|technician|lead|director|developer|head|technology|infrastructure|service desk|systems|officer|practitioner|associate|coordinator|apprentice|trainee)\b",
        title,
    ):
        return None
    hits = []
    for sentence in re.split(r"[.!?;\n•]", body):
        if has(
            r"\b(?:about us|our product|our platform|we sell|selling|familiarity with|awareness of|knowledge of|desirable|nice to have|is a plus)\b",
            sentence,
        ):
            continue
        for action in re.finditer(ACTIONS, sentence, re.IGNORECASE):
            fragment = sentence[max(0, action.start() - 36) : action.end() + 105]
            ds = domains(fragment)
            if not ds:
                continue
            if has(
                r"\b(?:personal identity|customer.facing product|sdk|software library|api design|sales cycle|business development)\b",
                fragment,
            ):
                continue
            if ds == ["Related"] and not has(
                r"\b(active directory|directory services|entra id|azure ad|conditional access|okta|adfs|ad fs|workforce|users?|employees?|accounts?|tenants?|policies|applications?)\b",
                fragment,
            ):
                continue
            hits.extend(ds)
            break
    if not hits:
        return None
    if software and not has(
        r"\b(?:connectors?|workflows?|provisioning|identity lifecycle|access reviews?|privileged access|vaulting|recertification|onboarding|entitlements?)\b",
        body,
    ):
        return None
    if (
        len(hits) == 1
        and not dedicated
        and has(r"\b(?:active directory|azure ad|okta)\b", body)
        and not has(
            r"\b(?:groups?|permissions?|accounts?|user access|conditional access|identity|access management|provisioning|jml|mfa|sso|federation|domain controllers?|directory services)\b",
            body,
        )
    ):
        return None
    return next(k for k in DOMAINS if k in hits)


def verify(r):
    from providers import AGENCIES

    status = validate_source(r)
    if status == "Employer review":
        return status
    if urlsplit(r["url"]).hostname in AGENCIES - {"www.reed.co.uk"}:
        return "Agency"
    if has(
        r"\b(on behalf of (?:our|a|an unnamed) client|recruitment consultancy|recruiting on behalf|our end client|our client seeks|for our client|our client has|staffing solutions|our client (?:is|seeks|requires)|recruiting for (?:our|a) client|staffing agency|acting as an employment (?:agency|business))\b",
        r["body"],
    ) or has(
        r"\b(adecco|reed technology|reed specialist|sanderson plc|michael page|la fosse|harvey nash|randstad|robert half|computer futures|recruitment|staffing|resourcing|recruiters|hays|lorien|w3global|experis|robert walters|nicoll curtin|tria recruitment|cbs butler|talent smart|experis|keystream group|cyber talent)\b",
        r["company"],
    ):
        return "Agency"
    return status


def validate_source(r):
    from listings import allowed
    from employers import direct

    key = r["board"]
    if key == "google:jobs":
        from google_jobs import valid_link

        return (
            "Advertiser"
            if valid_link(r["url"]) and r["company"] and r["body"]
            else "Employer review"
        )
    if key.startswith("web:"):
        url = r["url"]
        u = urlsplit(url)
        if (
            key == "web:" + str(u.hostname)
            and r["body"].strip()
            and r["company"].strip()
            and (
                allowed(url)
                or re.fullmatch(
                    r"https://www[.]itjobswatch[.]co[.]uk/find/[a-zA-Z-]+-jobs-in-UK#job-role-[a-zA-Z0-9-]+",
                    url,
                )
            )
        ):
            return "Verified" if direct(u.hostname, r["company"]) else "Advertiser"
        return "Employer review"
    u = urlsplit(r["url"])
    if key not in BOARDS or u.scheme != "https" or u.username or not r["body"].strip():
        return "Employer review"
    kind, b = key.split(":")
    if u.port not in (None, 443) or u.password or u.fragment or u.netloc != u.hostname:
        return "Employer review"
    if kind == "wk":
        if (
            u.hostname == "apply.workable.com"
            and re.fullmatch(r"/j/[A-Za-z0-9]+/?", u.path)
            and u.path.strip("/").split("/")[-1] == r["ref"]
            and has(r"\b" + re.escape(BOARDS[key]) + r"\b", r["body"])
        ):
            return "Verified"
        return "Employer review"
    if kind == "gh":
        if r["company"].strip().lower() != BOARDS[key].lower() and not has(
            r"\b(recruitment|staffing|resourcing|recruiters)\b", r["company"]
        ):
            return "Employer review"
        if u.hostname in (
            "boards.greenhouse.io",
            "job-boards.greenhouse.io",
            "job-boards.eu.greenhouse.io",
        ) and u.path.lower().startswith("/" + b.lower() + "/jobs/"):
            return "Verified"
        if b == "elastic" and u.hostname == "jobs.elastic.co" and "gh_jid=" in r["url"]:
            return "Verified"
        if u.hostname in (b + ".com", "www." + b + ".com") and has(
            "careers|jobs|gh_jid", r["url"]
        ):
            return "Verified"
    if (
        kind == "lv"
        and key in ("lv:palantir", "lv:octoenergy")
        and u.hostname == "jobs.lever.co"
        and u.path.startswith("/" + b + "/")
        and has(re.escape(BOARDS[key]), r["body"])
    ):
        return "Verified"
    evidence = {"ash:1password": "https://1password.com/careers"}
    if (
        key == "ash:elevenlabs"
        and u.hostname == "jobs.ashbyhq.com"
        and u.path.startswith("/ElevenLabs/")
        and has("elevenlabs", r["body"])
    ):
        return "Verified"
    if (
        key in evidence
        and u.hostname == "jobs.ashbyhq.com"
        and u.path.startswith("/" + b + "/")
        and has(re.escape(b), r["body"])
    ):
        return "Verified"
    if (
        (kind == "ash" and u.hostname == "jobs.ashbyhq.com")
        or (kind == "lv" and u.hostname == "jobs.lever.co")
    ) and u.path.lower().startswith("/" + b.lower() + "/"):
        return "Advertiser"
    return "Employer review"


def employment(r):
    text = " ".join([r.get("employment", ""), r["title"], r["body"][:650]])
    ir = re.search(r"\b(inside|outside)\s*IR\s*35\b", text, re.IGNORECASE)
    if ir:
        return "Contract (" + ir[1].lower() + " IR35)"
    for pattern, label in [
        (r"fixed[- ]term|\bFTC\b", "Fixed-term"),
        (r"\bcontract(?:or)?\b|day rate|per day|freelance", "Contract"),
        (r"\btemporary\b", "Temporary"),
        (r"\bpermanent\b", "Permanent"),
    ]:
        if has(pattern, text):
            return label
    return "Unspecified"


skills = {
    "Active Directory": r"active directory",
    "Entra ID": r"entra id|azure ad",
    "Entra Connect": r"entra connect|azure ad connect",
    "PowerShell": "powershell",
    "Intune": "intune",
    "JML": "jml|joiner.{1,5}mover|identity lifecycle",
    "Provisioning": "provisioning",
    "ServiceNow": "servicenow",
    "Microsoft 365": "microsoft 365|m365",
    "MFA": "mfa|multi.factor authentication",
    "Conditional Access": "conditional access",
    "Okta": "okta",
    "CyberArk": "cyberark",
    "SailPoint": "sailpoint|identityiq",
    "SAML": "saml",
    "SCIM": "scim",
    "OAuth": "oauth2?",
    "OIDC": "openid connect|oidc",
    "Saviynt": "saviynt",
    "Delinea": "delinea",
    "BeyondTrust": "beyondtrust",
    "Distributed systems": "distributed systems",
    "TypeScript": "typescript",
    "Node.js": r"node\.js",
    "Backend development": "backend development",
    "Product management": "product manager|product management",
    "Software development": "software (?:application )?development",
    "Go": "Golang|Go, Rust",
    "Rust": "rust",
    "JavaScript": "javascript",
    "Java": "java",
    "Python": "python",
    "Linux": "linux",
    "AWS": "aws",
    "RBAC": "rbac|role.based access control",
    "Terraform": "terraform",
    "Kubernetes": "kubernetes",
    "Policy enforcement": "policy enforcement",
    "Authentication": "authentication",
    "Authorisation": "authori[sz]ation",
}


def score(r, cat, p):
    title = r["title"]
    body = r["body"]
    loc = r["location"]
    level_title = re.sub(r"microsoft identity manager", "MIM", title, flags=re.I)
    level = next(
        (
            v
            for v, pat in [
                ("Principal", "staff product manager"),
                ("Management", "manager|director|head of|chief|vp"),
                ("Principal", "principal|staff|architect"),
                ("Lead", "lead"),
                ("Senior", "senior|sr"),
                ("Entry", "junior|trainee|graduate|apprentice|intern|entry"),
            ]
            if has(r"\b(" + pat + r")\b", level_title)
        ),
        "Unspecified",
    )
    mode = r["mode"]
    if not mode or mode.lower() in ("unspecified", "unknown"):
        mode = next(
            (
                v
                for v, pat in [
                    ("Hybrid", "hybrid"),
                    ("Remote", r"\bremote\b"),
                    ("Onsite", "on.site|onsite"),
                ]
                if has(pat, loc + " " + title)
            ),
            "Unspecified",
        )
    if mode == "Unspecified" and has(
        "location remote|this is a remote|work remotely", body
    ):
        mode = "Remote"
    req = []
    opt = []
    optional = False
    for s in re.split(r"(?<=[.!?])\s+|\n", title + "\n" + body):
        if has(
            r"^\s*(?:bonus|desirable|nice.to.have|preferred qualifications)\s*:?\s*$", s
        ):
            optional = True
        if has(r"^\s*(?:requirements|essential|location|what you will do)\s*:?\s*$", s):
            optional = False
        bucket = (
            opt
            if optional
            or has(
                "desirable|nice.to.have|bonus|helpful|preferred|a plus|optional|advantageous",
                s,
            )
            else req
        )
        bucket.extend(k for k, v in skills.items() if has(r"\b(?:" + v + r")\b", s))
    req = sorted(set(req))
    opt = sorted(set(opt) - set(req))
    known = set(p["hands_on"])
    lab = set(p["exposure"])

    def weight(k):
        return 1 if k in known else 0.4 if k in lab else 0

    ratio = (sum(map(weight, req)) + 0.25 * sum(map(weight, opt))) / max(
        1, len(req) + 0.25 * len(opt)
    )
    hit = sorted(set(req + opt) & known)
    partial = sorted(set(req + opt) & lab)
    gaps = sorted(set(req) - known - lab)
    years = re.search(
        r"\b(\d{1,2})(?:\+| or more| to \d+)? years? (?:of )?(?:relevant |professional )?(?:experience(?:(?: in | as )[^.,;\n]{1,45})?|software application development)",
        body,
        re.IGNORECASE,
    )
    penalty = 0
    if years:
        gaps.append("Check " + years[0])
        penalty = min(12, int(years[1]) * 2)
    for sentence in re.split(r"[.\n]", body):
        cert = re.search(
            r"\b(CISSP|CISM|SC-300|CCSP|CISA|CISMP|CISSP-ISSAP)\b",
            sentence,
            re.IGNORECASE,
        )
        if cert:
            if has("preferred|desirable|bonus|plus", sentence):
                opt.append(cert[0])
            else:
                gaps.append("Check certification " + cert[0])
                penalty += 6
            break
    transfer = has(
        "infrastructure|service desk|endpoint|troubleshoot|windows server|hybrid identity|access requests|provisioning",
        body,
    )
    # A one-skill snippet is too little evidence to award the full technical score.
    support = min(1.0, len(req) / 3)
    points = {
        "relevance": 20 if cat != "Related" else 14,
        "technical": round(45 * ratio * support),
        "transfer": 10 if transfer else 0,
        "level": {
            "Management": 2,
            "Principal": 1,
            "Senior": 5,
            "Lead": 4,
            "Entry": 15,
            "Unspecified": 11,
        }[level],
        "location": 10
        if mode.lower() == "remote"
        else 8
        if has(p.get("preferred_area") or "(?!)", loc)
        else 5
        if mode.lower() == "hybrid"
        else 3,
        "requirements": -penalty,
    }
    why = []
    if support < 1:
        why.append("Limited skills evidence in the advert")
    if hit:
        why.append("Hands-on overlap with " + ", ".join(hit))
    if partial:
        why.append("Exposure or lab only for " + ", ".join(partial))
    if transfer:
        why.append("Infrastructure operations experience may transfer")
    if not why:
        why.append("Identity domain overlap only. No confirmed hands-on skill match")
    salary = re.search(
        r"(?:£|GBP\s*)\d[\d,]*(?:\.\d+)?[kK]?(?:\s*(?:GBP )?(?:-|–|to|and)\s*(?:£|GBP\s*)?\d[\d,]*[kK]?)?(?:\s*(?:per |/)(?:day|hour|year|annum))?",
        body,
    )
    return dict(
        Employer=r["company"] or BOARDS[r["board"]],
        Title=title,
        Verification={
            "Verified": "Verified direct",
            "Agency": "Recruiter / agency",
            "Advertiser": "Advertiser listed, hiring employer unconfirmed",
        }.get(verify(r), "Unconfirmed"),
        Employment=employment(r),
        Source=("Google Jobs via " + urlsplit(r["url"]).hostname)
        if r["board"] == "google:jobs"
        else "IT Jobs Watch"
        if r["board"] == "web:www.itjobswatch.co.uk"
        else urlsplit(r["url"]).hostname,
        Location=loc,
        Arrangement=mode,
        Salary=r.get("pay") or (salary[0] if salary else "UK salary not identified"),
        Posted=str(datetime.fromisoformat(r["posted"]).astimezone(UK).date())
        if "T" in r["posted"]
        else r["posted"],
        Category=cat,
        Seniority=level,
        Match=max(0, sum(points.values())),
        Skills=", ".join(req) or "Check advert",
        Desirable=", ".join(opt) or "Unspecified",
        Fit=". ".join(why),
        Gaps=", ".join(gaps) or "Check requirements in advert",
        Points=", ".join(f"{k} {v}" for k, v in points.items()),
        URL=r["url"],
    )
