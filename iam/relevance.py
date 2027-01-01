"""Email admission is stricter than topic classification or profile scoring."""

import re

# A single mention of a cloud permission, security tool or directory is insufficient.
CORE = re.compile(
    r"\b(?:iam|idam|iga|pam|ciam|sailpoint|identityiq|saviynt|cyberark|beyondtrust|delinea|okta|"
    r"privileged (?:access|identity|accounts?|sessions?)|identity (?:and |& )?access|"
    r"identity (?:operations|management|governance|security|provisioning|lifecycle|engineer|analyst|administrator|specialist|consultant|architect)|"
    r"access (?:governance|management|provisioning|administration|certification)|"
    r"workforce identity|user provisioning|joiner mover leaver|jml|microsoft identity manager)\b",
    re.I,
)
ROLES = re.compile(
    r"\b(?:engineers?|engineering|analysts?|developers?|architects?|consultants?|specialists?|administrators?|admin|lead|operations|support|head|manager|director|advis[oe]r|associate|officer|technician|practitioner|expert|sme|apprentice|coordinator|trainee|intern|owner|delivery|supervisor)\b",
    re.I,
)
ADJACENT = re.compile(
    r"\b(?:entra id|azure ad|active directory|directory services|conditional access|federation|single sign on|sso|authentication)\b",
    re.I,
)
MIXED = re.compile(
    r"\b(?:ai platform|pki|cryptography|devops|software|full stack|site reliability|data protection|compliance|workplace|endpoint|service desk|network|infrastructure|cloud platform|sales|pre sales|solutions engineer)\b",
    re.I,
)
NON_IDENTITY = re.compile(
    r"\b(?:physical access|access control installer|brand identity|patient access|market access|property asset management|personal assistant|product manager|account manager|sales engineer|presales|business development)\b",
    re.I,
)
TASKS = {
    "Identity lifecycle": r"(?:joiners?|movers?|leavers?|jml|identity lifecycle|(?:de)?provision(?:ing)? (?:access|users?|accounts?|identities)|(?:user|identity|account) (?:de)?provisioning)",
    "Access governance": r"(?:entitlements?|access reviews?|access certification[s]?|recertification|access governance|segregation of duties|role mining)",
    "Privileged access": r"(?:privileged (?:access|accounts?|sessions?|identity)|cyberark|beyondtrust|delinea|credential rotation|password vaulting)",
    "Identity integrations": r"(?:sailpoint|identityiq|saviynt|identity connectors?|scim|okta|identity federation|saml|single sign on|sso)",
    "Directory and authentication controls": r"(?:conditional access|entra connect|directory synchroni[sz]ation|multi factor authentication|mfa policies|entra id protection|adfs)",
    "Identity administration": r"(?:iam platform|identity platform|access requests?|user permissions|group memberships?|account lifecycle|identity governance|identity and access management)",
}
ACTION = re.compile(
    r"\b(?:administer|manag|operat|own|design|build|implement|configur|integrat|maintain|automat|troubleshoot|support|deliver|develop|enforc|monitor|review|run|perform|revok|provision|deploy|onboard|deprovision|govern|optimis|optimiz|secur)(?:e|es|s|ed|ing)?\b",
    re.I,
)
WEAK = re.compile(
    r"\b(?:awareness|familiarity|knowledge|preferred|desirable|optional|experience with|nice to have|exposure to|our products?|we sell|including but not limited to)\b",
    re.I,
)


def evidence(title, body, preview=False):
    text = re.sub(r"[-/–—_\s]+", " ", title).strip()
    if NON_IDENTITY.search(text) or not ROLES.search(text):
        return None
    core = CORE.search(text)
    if core and not MIXED.search(text):
        return "Role title specifies " + core[0]
    if preview:
        return None
    found = {}
    for part in re.split(r"[.!?;\n•]", body):
        if WEAK.search(part):
            continue
        for action in ACTION.finditer(part):
            fragment = part[action.start() : action.end() + 85]
            for name, pattern in TASKS.items():
                if re.search(r"\b" + pattern + r"\b", fragment, re.I):
                    found.setdefault(name, part.strip().casefold())
    # Broad titles need an explicit identity remit AND separate responsibilities.
    focus = re.search(
        r"\b(?:responsible for|focus(?:ed|es)? on|speciali[sz](?:ing|es) in|dedicated to|own(?:ing)?|lead(?:ing)?|manage|administer|deliver|operate)\s+(?:(?:our|the|enterprise|global|workforce|hybrid|organisation.s)\s+){0,3}(?:iam|pam|iga|idam|identity (?:and |& )?access|identity (?:management|governance|operations|lifecycle)|privileged access|sailpoint|cyberark|saviynt|okta)\b",
        body,
        re.I,
    )
    if not (core or ADJACENT.search(text) or focus):
        return None
    if len(found) < 2 or len(set(found.values())) < 2:
        return None
    return "Responsibilities include " + " and ".join(list(found)[:3]).lower()


def listing_evidence(body):
    """Require at least one concrete responsibility on syndicated adverts."""
    for part in re.split(r"[.!?;\n•]", body):
        if WEAK.search(part):
            continue
        for action in ACTION.finditer(part):
            fragment = part[action.start() : action.end() + 105]
            for name, pattern in TASKS.items():
                if re.search(r"\b" + pattern + r"\b", fragment, re.I):
                    return name
            if re.search(
                r"\b(?:entra id|active directory|azure ad|rbac|conditional access|iam systems?|iam solutions?|pam solutions?|identity services|access controls?|identityiq|pim|privileged credentials|access rights|iam processes|user access|iam tools?|pam platform|identity and access|identity management)\b",
                fragment,
                re.I,
            ):
                return "Identity and access controls"
    return None
