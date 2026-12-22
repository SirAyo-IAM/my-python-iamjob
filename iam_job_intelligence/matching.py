import re
from datetime import datetime
from urllib.parse import urlsplit

from discover import BOARDS
from sources import UK


def has(pattern, text):
    return bool(re.search(pattern, text, re.IGNORECASE))


topics = {
    "PAM": r"privileged (?:account|access|identity)|cyberark|beyondtrust|delinea|pam|secrets management",
    "IGA": r"iga|identity governance|sailpoint|identityiq|saviynt|access certification|identity lifecycle|joiner[ ,/-]+mover[ ,/-]+leaver|jml",
    "IAM": r"iam|idam|ciam|identity (?:and |& )?access|access management|identity (?:security|operations|management|provisioning|engineer|administrator|analyst|specialist|platform)|authentication|single sign.on|federated identity",
    "Related": r"directory services|active directory|azure ad|entra (?:id|connect)|conditional access|okta|machine identity|non.human identit(?:y|ies)|identity and security|identity services|identity infrastructure|identity architect|identity solutions|identity protection|identity systems|identity integration|identity automation|identity developer|identity assurance|identity resilience|identity tooling|identity foundations|identity & authentication|mfa|sso|scim|saml|rbac",
}


def classify(title, body):
    if has(
        r"\b(sales|marketing|recruiter|account executive|business development|physical access|brand identity|graphic designer)\b",
        title,
    ):
        return

    def matches(t):
        return [k for k, v in topics.items() if has(r"\b(?:" + v + r")\b", t)]

    head = matches(title)
    if head:
        return head[0]
    if not has(
        r"engineer|security|analyst|specialist|administrator|architect|manager|support|operations|consultant|technician|lead|director|developer|head of|technology|infrastructure|service desk|IT systems",
        title,
    ):
        return
    if has(
        "permissioning services|workspaces & user management|build.{0,50}access control|own.{0,70}identity platform|own.{0,60}identity protocols",
        body,
    ):
        return "IAM"
    if (
        has("saml", body)
        and has("role.based access control", body)
        and has("own.{0,100}saml", body)
    ):
        return "IAM"
    if (
        has("product manager", title)
        and has("oauth", body)
        and has("saml", body)
        and has("roadmap", body)
    ):
        return "IAM"
    clauses = re.split(r"[.!?\n•]", body)
    hits = [
        s
        for s in clauses
        if matches(s)
        and has(
            r"\b(?:administ\w+|manag(?:e|es|ing|ed)|implement\w*|operat\w+|provision\w*|integrat\w+|design\w*|configur\w+|build\w*|maintain\w*|own\w*|troubleshoot\w*|automat\w+|support\w*)\b",
            s,
        )
    ]
    strong = [
        s
        for s in hits
        if has(
            r"\b(?:iam|idam|cyberark|sailpoint|okta|entra id|privileged access|access management|identity governance|conditional access|identity lifecycle|saviynt|identity provisioning|directory services)\b",
            s,
        )
    ]
    if strong or len(hits) >= 2 or (hits and len(matches(" ".join(hits))) >= 2):
        return matches(" ".join(strong or hits))[0]


def verify(r):
    if has(
        r"\b(on behalf of (?:our|a) client|our client (?:is|seeks|requires)|recruiting for (?:our|a) client|staffing agency|acting as an employment (?:agency|business))\b",
        r["body"],
    ) or has(r"\b(recruitment|staffing|resourcing|recruiters)\b", r["company"]):
        return "Agency"
    key = r["board"]
    u = urlsplit(r["url"])
    if key not in BOARDS or u.scheme != "https" or u.username or not r["body"].strip():
        return "Employer review"
    kind, b = key.split(":")
    if kind == "gh":
        if r["company"].strip().lower() != BOARDS[key].lower():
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
    return "Employer review"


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
            if has(r"\b(" + pat + r")\b", title)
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
            r"\b(CISSP|CISM|SC-300|CCSP|CISA|CISMP|CISSP-ISSAP)\b", sentence, re.IGNORECASE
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
    points = {
        "relevance": 20 if cat != "Related" else 14,
        "technical": round(45 * ratio),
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
        Employer=BOARDS[r["board"]],
        Title=title,
        Verification="Verified direct",
        Location=loc,
        Arrangement=mode,
        Salary=salary[0] if salary else "UK salary not identified",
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
