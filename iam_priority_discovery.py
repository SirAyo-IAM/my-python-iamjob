#!/usr/bin/env python3
"""Supplemental official-source discovery for UK IAM Hunter V5.4.

This module is intentionally small and conservative. It closes source-coverage
holes observed in live Hunter runs without replacing the main engine.

It:
- checks a small set of high-value official/ATS job URLs that the main crawler
  has previously missed;
- searches selected official career domains for fresh IAM/PAM/IGA roles;
- reuses uk_iam_hunter.py validation, UK-only filtering, permanent-only rules,
  closed-vacancy rejection, scoring, and persistent NEW/SEEN state;
- merges only validated results into the existing V5.4 CSV/JSON outputs.

Google Apps Script is deliberately untouched.
"""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Any, Dict, List

from bs4 import BeautifulSoup

import uk_iam_hunter as hunter


# Regression seeds are employer or recruiter career pages discovered manually
# or by an independent fresh web check. Every page is still passed through the
# main hunter's strict UK/permanent/relevance validation before it is retained.
DIRECT_JOB_SEEDS = [
    # Fresh September 2026 misses.
    "https://sainsburys.jobs/jobs/description/400057178",
    "https://www.sainsburys.jobs/jobs/description/400057342",
    "https://jobs.coop.co.uk/job/manchester/principal-security-architect-iam/22964/100062143088",
    "https://jobs.coop.co.uk/job/manchester/principal-identity-and-access-manager/22964/99792609072",
    "https://apply.hollandandbarrettjobs.com/jobs/vacancy/idam-security-manager-38872-london/38851/description/",
    "https://careers.medicalprotection.org/jobs/job/Identity-and-Access-Management-Lead/2162",
    "https://www.83zero.com/jobs/625203-IAM-Delivery-Consultant/",
    "https://www.lloydsbankinggroup.com/careers/job-search/workday-job.161635.html",
    "https://www.lloydsbankinggroup.com/careers/job-search/workday-job.161727.html",
    "https://careers.ey.com/ey/job/London-Senior-Consultant%2C-Cyber%2C-FS-E14-5EY/1168991101/",
    "https://chetwood-bank.pinpointhq.com/postings/127b579f-97af-4d87-9da3-8f33672d366a",
    "https://accenture.wd103.myworkdayjobs.com/en-US/AccentureCareers/job/PAM-Consultant---London_R00310618",
    "https://careers.hippodigital.co.uk/vacancies/1489/principal-business-analyst-identity.html",
    # Verified live official/ATS roles missed by recent current-results sets.
    "https://job-boards.eu.greenhouse.io/mangroup/jobs/4997703101",  # SailPoint Engineer
    "https://job-boards.eu.greenhouse.io/mangroup/jobs/4997701101",  # Technical IAM Analyst
    "https://ybscareers.co.uk/job/identity-engineer-in-bradford.1338",
    "https://jobs.jobvite.com/maplesandcalder/job/onoBAfwG",
    "https://cgi.njoyn.com/corp/xweb/xweb.asp?BRID=1174217&Jobid=J1124-2743&NTKN=c&Page=JobDetails&clid=21001&lang=2",
    "https://cgi.njoyn.com/CORP/xweb/xweb.asp?BRID=1174218&Jobid=J1124-2744&NTKN=c&Page=JobDetails&clid=21001&lang=6",
    "https://careers.blackrock.com/job/edinburgh/identity-security-engineering-sailpoint-vice-president/45831/97285028448",
    "https://careers.blackrock.com/job/edinburgh/identity-security-engineer-sailpoint-associate/45831/97285028480",
    "https://statestreet.wd1.myworkdayjobs.com/en-US/Global/job/Infrastructure-Access-Product-Owner--Vice-President_R-795863",
    "https://jobs.lever.co/cyderes/b240768a-a7d6-4431-8e35-e50a99ed8aac",
    "https://careers.capgemini.com/job/Inverness-Cloud-IAM-Support-Engineer/1389253333/",
    "https://bupa.wd3.myworkdayjobs.com/ext_career/job/Identity-and-Access-Management-Product-Lead_R1224210",
    "https://fca.wd3.myworkdayjobs.com/en-US/FCA_Careers/job/London/Senior-Cyber-Security-Engineer_JR0022061-1",
    "https://morningstar.wd5.myworkdayjobs.com/en-US/morningstar/job/London/Lead-IAM-Engineer_REQ-057147",
    "https://jobs.sizewellc.com/job/London-Identity-and-Access-Management-Lead-EC2R-7BP/1435888933/",
    "https://www.accenture.com/gb-en/careers/jobdetails?id=R00325732_en",
    # Independent 27 Oct audit: official pages remain live but were missed by the main 180-candidate budget.
    "https://careers.hippodigital.co.uk/vacancies/1574/senior-iam-governance-analyst.html",
    "https://www.ansonmccade.com/vacancy_detail.php?vacancy_id=104247",
    "https://www.ansonmccade.com/vacancy_detail.php?vacancy_id=104067",
    # Additional verified official UK permanent IAM/PAM vacancies (27 Oct 2026).
    "https://tmhcc.wd108.myworkdayjobs.com/en-US/External/job/Identity-Systems-Engineer--CyberArk-_2026-359",
    "https://bupa.wd3.myworkdayjobs.com/en-GB/EXT_CAREER/job/IAM-Lead-Engineer_R1215795",
    "https://jobs.smartrecruiters.com/TheAA1/744000155022738-identity-access-manager",


    # Independently verified 29 October 2026 permanent IAM vacancy.
    "https://jobs.gold.ac.uk/vacancy.aspx?ref=060PS2026",  # Goldsmiths Identity Manager

    # User-reported October 2026 misses: all remain subject to live-page,
    # UK/permanent, IAM relevance and original-posting-date safeguards.
    "https://careers.tesco.com/en_GB/careers/JobDetail/218148",
    "https://job-boards.eu.greenhouse.io/ebury/jobs/4922605101",
    "https://careers.sky.com/jobs/t-R0052359",
    "https://cloudpay.wd3.myworkdayjobs.com/CloudPay_External/job/Andover-United-Kingdom/Senior-IDM_JR1001116",

    # User-provided regression cases / platform families.
    "https://careers.astonmartin.com/mob/en/job/512173/identity-and-access-management-specialist",
    "https://jobs.ashbyhq.com/allica-bank/cbc13a4d-2bc2-4e92-b4a1-c31284b894fc/application",
    "https://cgi.njoyn.com/corp/xweb/xweb.asp?clid=21001&page=jobdetails&jobid=J0526-1965&BRID=1304115&SBDID=943&lang=1",
    "https://www.fruitiongroup.com/job/iam-platform-manager-2035/",
    "https://fa-evdq-saasfaprod1.fa.ocs.oraclecloud.com/hcmUI/CandidateExperience/en/sites/CX_2001/job/11708",
    # User-reported 1 Nov Oracle CX_1001 miss; do not assume the role qualifies.
    "https://hcmn.fa.ap1.oraclecloud.com/hcmUI/CandidateExperience/en/sites/CX_1001/job/15746",
    # Independent official-employer finds on 3 Nov. Check live/fresh evidence before alert.
    "https://careers.postoffice.co.uk/join-us/search-our-jobs/M365-Engineer-19016",
    "https://careers.postoffice.co.uk/join-us/search-our-jobs/Customer-Identity-Product-Owner-19155",
    # User-reported 3 November misses: discovery inputs, NEVER pre-approved alerts.
    "https://careers.sky.com/jobs/t-R0058030",
    "https://jobs.lever.co/spotify/d86e7feb-15df-434d-8054-b7fb65010586",
    "https://www.amazon.jobs/en-gb/jobs/10577615/security-support-engineer-identity-and-access-management",
    "https://fsp.bamboohr.com/careers/257",
    "https://careers.nttdata.com/global/en/job/NTT1GLOBALR149580EXTERNALENGLOBAL/IDAM-PAM-Engineer",
    "https://careers-kingfisher2.icims.com/jobs/160095/identity-governance-platform-engineer/job",
    "https://hcnq.fa.em2.oraclecloud.com/hcmUI/CandidateExperience/en/sites/CX/job/1072345",
    "https://apply.workable.com/methods/j/1E9DDCD92B/",
    "https://manmetjobs.mmu.ac.uk/jobs/vacancy/senior-identity--access-engineer--9639-manchester-all-saints-campus/9535/description/",
    "https://jobs.ashbyhq.com/eb485598-6bf3-40a5-8560-d70150131305/2ab50e7b-1179-45bd-b249-d959e65a7209",
    "https://careers.fitch.group/job/Manchester-Associate-Director%2C-Identity-Governance-and-Administration-%28Manchester%29/1437240133/",

]


# Some enterprise career platforms can serve stale JobPosting markup even after
# the canonical vacancy page says the role has been filled. These exact known
# closed vacancies are excluded before parsing so stale markup cannot re-enter
# the current-results file.
KNOWN_CLOSED_URL_FRAGMENTS = [
    "careers.givaudan.com/global/en/job/119132/",
    "careers.givaudan.com/global/en/job/givgivgb119132externalenglobal/",
    "careers.givaudan.com/br/pt/job/119132/",
    # Confirmed closed on the official employer pages (23 October 2026).
    "careers.legalandgeneral.com/job/identity-and-access-management-team-lead-in-brighton-and-hove-jid-9055",
    "jobs.pwc.co.uk/uk/en/job/pudpunuk700864wdexternalenuk/manager-identity-and-access-management",
]


# Domain sweeps complement the main generic queries. They target employers and
# ATS families that repeatedly expose relevant UK IAM roles but are not reliably
# surfaced by broad Bing/DDG queries from GitHub-hosted runners.
PRIORITY_OFFICIAL_QUERIES = [
    'site:sainsburys.jobs/jobs/description (IAM OR "Identity and Access Management" OR "Privileged Access Management")',
    'site:jobs.coop.co.uk/job (IAM OR "Identity and Access" OR "Identity Security")',
    'site:apply.hollandandbarrettjobs.com/jobs/vacancy (IAM OR IDAM OR "Identity and Access")',
    'site:careers.medicalprotection.org/jobs/job (IAM OR "Identity and Access Management" OR SailPoint OR Delinea)',
    'site:83zero.com/jobs (IAM OR "Identity and Access" OR SailPoint OR Saviynt OR CyberArk)',
    'site:careers.astonmartin.com (IAM OR "Identity and Access Management")',
    'site:jobs.ashbyhq.com/allica-bank (IAM OR "Identity and Access" OR "Identity Security")',
    'site:jobs.ashbyhq.com/clearbank (IAM OR "Identity and Access" OR "Identity Security")',
    'site:jobs.ashbyhq.com/primer.io (IAM OR "Identity" OR "Access Governance")',
    'site:jobs.smartrecruiters.com/Netcompany1 (IAM OR "Identity and Access" OR SailPoint)',
    'site:tmhcc.wd108.myworkdayjobs.com/External (CyberArk OR "Identity Systems" OR IAM) London',
    'site:bupa.wd3.myworkdayjobs.com/EXT_CAREER (CyberArk OR BeyondTrust OR "IAM Lead Engineer")',
    'site:jobs.smartrecruiters.com/TheAA1 ("Identity & Access" OR IAM OR PAM)',

    'site:jobs.gold.ac.uk/vacancy.aspx ("Identity Manager" OR IAM OR "Identity and Access")',

    # Official employer/ATS sweeps for four confirmed discovery blind spots.
    'site:careers.tesco.com/en_GB/careers/JobDetail (IAM OR "Identity and Access" OR "Access Management")',
    'site:job-boards.eu.greenhouse.io/ebury/jobs (IAM OR "Identity Team" OR "Access Governance" OR "Identity") London',
    'site:careers.sky.com/jobs (IAM OR "Identity and Access" OR "One Identity")',
    'site:cloudpay.wd3.myworkdayjobs.com/CloudPay_External/job (IDM OR IAM OR "Identity Management" OR ForgeRock)',
    'site:jobs.lever.co/sophos ("Identity Engineer" OR Saviynt OR Entra)',
    'site:job-boards.eu.greenhouse.io/mangroup/jobs (SailPoint OR "Technical IAM" OR "Identity") London',
    'site:nccgroup.pinpointhq.com/postings (IAM OR "Identity Governance" OR CyberArk)',
    'site:cgi.njoyn.com (IAM OR SailPoint OR CyberArk OR "Identity and Access")',
    'site:oraclecloud.com/hcmUI/CandidateExperience (IAM OR "Identity and Access Management" OR SailPoint OR CyberArk) "United Kingdom"',
    'site:hcmn.fa.ap1.oraclecloud.com/hcmUI/CandidateExperience/en/sites/CX_1001/job (IAM OR identity OR CyberArk OR SailPoint OR Entra)',
    # Domain sweeps capture new requisitions rather than only the submitted URLs.
    'site:careers.sky.com/jobs/ (authentication services OR identity OR IAM OR Entra)',
    'site:fsp.bamboohr.com/careers (identity OR security engineer OR PKI OR Entra)',
    'site:careers.nttdata.com/global/en/job (IDAM OR PAM OR identity OR cyberark)',
    'site:careers-kingfisher2.icims.com/jobs (identity governance OR IAM OR MIM)',
    'site:careers.kingfisher.com (identity governance OR access management)',
    'site:hcnq.fa.em2.oraclecloud.com/hcmUI/CandidateExperience (identity OR IDAM OR SailPoint OR PAM)',
    'site:apply.workable.com/methods/j (IAM OR identity OR privileged)',
    'site:manmetjobs.mmu.ac.uk/jobs/vacancy (identity OR access OR IDAM)',
    'site:jobs.ashbyhq.com (identity OR SSO OR PAM) (UK OR London OR Edinburgh)',
    'site:careers.fitch.group/job (identity governance OR SailPoint OR IGA)',
    'site:civilservicejobs.service.gov.uk (identity OR IAM OR PAM OR Entra OR SailPoint)',
    '"2015614" "Civil Service" identity OR IAM OR security',

    'site:careers.postoffice.co.uk/join-us/search-our-jobs (identity OR IAM OR Entra OR SSO OR CyberArk)',
    'site:lloydsbankinggroup.com/careers (IAM OR "Identity and Access" OR "Identity Security" OR "Privileged Access")',
    'site:jobs.lloydsbankinggroup.com (IAM OR "Identity and Access" OR SailPoint OR CyberArk)',
    'site:careers.ey.com/ey/job (IAM OR "Identity and Access Management" OR "Identity Security") "London"',
    'site:chetwood-bank.pinpointhq.com/postings (IAM OR "Identity and Access" OR Entra)',
    'site:accenture.wd103.myworkdayjobs.com/AccentureCareers (IAM OR PAM OR CyberArk OR SailPoint OR Saviynt OR Okta) "United Kingdom"',
    'site:careers.hippodigital.co.uk/vacancies (IAM OR Identity OR SailPoint OR Okta OR Entra)',
    'site:careers.aviva.co.uk/apply (CyberArk OR PAM OR "Privileged Access" OR IAM)',
    'site:ybscareers.co.uk/job (IAM OR Identity OR Entra OR SSO) Bradford Leeds',
    'site:jobs.jobvite.com/maplesandcalder (IAM OR "Identity and Access" OR CyberArk OR SailPoint OR Okta)',
    'site:cgi.njoyn.com/corp/xweb (CyberArk OR IAM OR SailPoint OR Saviynt) Reading "United Kingdom"',
    'site:careers.computershare.com (Identity OR IAM OR Entra OR Federation) Bristol London',
    'site:careers.blackrock.com/job ("Identity Security" OR SailPoint OR IAM OR IGA) Edinburgh',
    'site:statestreet.wd1.myworkdayjobs.com/Global ("Infrastructure Access" OR CyberArk OR IAM OR "Identity and Access") London',
    'site:jobs.lever.co/cyderes (IAM OR SailPoint OR CyberArk OR "Identity Services") "Reading, UK"',
    'site:careers.capgemini.com/job (IAM OR "Identity Access Management" OR Entra OR Okta OR BeyondTrust) (Manchester OR Inverness)',
    'site:careers.legalandgeneral.com/job (IAM OR "Identity and Access Management" OR PAM OR JML) (Hove OR Brighton)',
    'site:bupa.wd3.myworkdayjobs.com/ext_career (IAM OR "Identity and Access Management" OR IGA OR PAM) "United Kingdom"',
    'site:fca.wd3.myworkdayjobs.com/FCA_Careers (IAM OR IDAM OR Saviynt OR Delinea OR Entra) (London OR Leeds OR Edinburgh)',
    'site:morningstar.wd5.myworkdayjobs.com/morningstar (IAM OR Okta OR "Identity and Access" OR Entra) London',
    'site:jobs.sizewellc.com/job (IAM OR "Identity and Access Management" OR IGA OR PAM OR Entra) "United Kingdom"',
    'site:accenture.com/gb-en/careers/jobdetails (IAM OR IGA OR SailPoint OR Saviynt OR Okta OR Entra OR CyberArk) "England"',
]


def is_known_closed_url(url: str) -> bool:
    low = hunter.normalise_url(url).lower()
    return any(fragment in low for fragment in KNOWN_CLOSED_URL_FRAGMENTS)


def is_lloyds_job_url(url: str) -> bool:
    return (
        hunter.host(url).endswith("lloydsbankinggroup.com")
        and "/careers/job-search/workday-job." in url.lower()
    )


def extract_lloyds_result(url: str) -> List[Dict[str, Any]]:
    """Parse Lloyds' public Workday wrapper pages before generic extraction.

    Lloyds pages expose the job details as visible HTML but do not consistently
    provide JobPosting JSON-LD, and the generic location extractor can miss the
    labelled multi-city location. Keep this adapter narrow and still pass the
    result through the main hunter's UK/permanent/relevance validation.
    """
    if not is_lloyds_job_url(url):
        return []

    fetched = hunter.fetch_candidate_page(url)
    if not fetched:
        return []

    html_content, final_url = fetched
    soup = BeautifulSoup(html_content, "html.parser")
    text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True)).strip()

    heading = soup.find("h1")
    title = heading.get_text(" ", strip=True) if heading else hunter.page_title(soup)
    title = re.sub(r"\s*-\s*Lloyds Banking Group plc\s*$", "", title, flags=re.I).strip()

    location = ""
    location_match = re.search(
        r"\bLocation\s+(.+?)(?=\s+End date\b|\s+Job type\b|\s+Posted date\b)",
        text,
        re.I,
    )
    if location_match:
        location = re.sub(r"\s+", " ", location_match.group(1)).strip(" ,-|")

    employment_type = ""
    employment_match = re.search(
        r"\bJob type\s+(.+?)(?=\s+Posted date\b|\s+Job Description\b|\s+We're\b)",
        text,
        re.I,
    )
    if employment_match:
        employment_type = re.sub(r"\s+", " ", employment_match.group(1)).strip(" ,-|")

    salary = ""
    salary_match = re.search(
        r"\bSalary range\s+(£\s?[\d,]+\s*-\s*£\s?[\d,]+)",
        text,
        re.I,
    )
    if salary_match:
        salary = salary_match.group(1).replace("£ ", "£").strip()

    company = (
        "Lloyds Banking Group",
        ["lloydsbankinggroup.com"],
        [],
    )
    result = hunter.build_result(
        company=company,
        title=title,
        description=text,
        location=location,
        url=final_url,
        method="V5.4 priority official discovery -> Lloyds Workday wrapper",
        employment_type=employment_type,
        salary=salary,
    )
    return [result] if result else []


def read_csv(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def write_json_results(path: Path, results: List[Dict[str, Any]], count_key: str) -> None:
    payload: Dict[str, Any] = {}
    if path.exists():
        try:
            with path.open("r", encoding="utf-8") as handle:
                raw = json.load(handle)
            if isinstance(raw, dict):
                payload = raw
        except Exception:
            payload = {}

    payload["results"] = results
    payload[count_key] = len(results)
    if count_key == "new_or_updated_count":
        payload["new_or_updated_count"] = len(results)
    else:
        payload["matches"] = len(results)
        payload["match_count"] = len(results)

    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def recover_tesco_employment_type(job: Dict[str, Any]) -> Dict[str, Any]:
    """Recover explicit permanent status when Tesco JSON-LD omits it.

    Do not infer permanence from full-time hours or generic page footers.
    The role-specific description must explicitly label the job location
    as permanent, and only Tesco's official career domain is supported.
    """
    recovered = dict(job)
    if hunter.host(str(recovered.get("url", ""))) != "careers.tesco.com":
        return recovered
    current = str(recovered.get("employment_type", "") or "").lower()
    if any(term in current for term in (
        "contract", "fixed", "temporary", "interim",
        "permanent", "regular", "indefinite",
    )):
        return recovered
    excerpt = str(recovered.get("description_excerpt", "") or "")
    if re.search(r"\bLocation\s*[-–—:]\s*[^.;\n]{1,130}?,\s*Permanent\b", excerpt, re.I):
        recovered["employment_type"] = "Permanent"
    return recovered


def discover() -> List[Dict[str, Any]]:
    candidates: List[str] = list(DIRECT_JOB_SEEDS)
    session = hunter.make_session()

    for query in PRIORITY_OFFICIAL_QUERIES:
        try:
            fresh_query = f"{query} {hunter.RECENT_SEARCH_HINT}".strip()
            found = hunter.search_urls(session, fresh_query)
            if not found:
                found = hunter.search_urls(session, query)
            candidates.extend(found)
        except Exception:
            continue

    # Stable URL de-duplication before network fetches.
    unique_urls: List[str] = []
    seen = set()
    for value in candidates:
        value = hunter.normalise_url(value)
        if is_known_closed_url(value):
            continue
        key = hunter.canonical_url(value)
        if not key or key in seen:
            continue
        seen.add(key)
        unique_urls.append(value)

    results: List[Dict[str, Any]] = []
    for url in unique_urls:
        try:
            if is_lloyds_job_url(url):
                lloyds_results = extract_lloyds_result(url)
                if lloyds_results:
                    results.extend(lloyds_results)
                    continue
            extracted = hunter.extract_results_from_candidate(
                url,
                method="V5.4 priority official discovery",
            )
            if "/sites/CX_1001/job/15746" in url and not extracted:
                print("DISCOVERY MISS | Oracle CX_1001 / job 15746: no verified IAM result; investigate page retrieval, description, UK location and permanent evidence")
            if hunter.host(url) == "job-boards.eu.greenhouse.io" and "/mangroup/jobs/" in url.lower():
                for job in extracted:
                    job["company"] = "Man Group"
            results.extend(recover_tesco_employment_type(job) for job in extracted)
        except Exception:
            continue

    return hunter.deduplicate(
        job for job in results
        if not is_known_closed_url(str(job.get("url", "")))
    )


def main() -> None:
    full_path = Path(hunter.CSV_FILE)
    new_path = Path(hunter.NEW_CSV_FILE)

    # Remove exact known stale/closed rows from the current run as an additional
    # safeguard before supplementing it.
    current = [
        job for job in read_csv(full_path)
        if not is_known_closed_url(str(job.get("url", "")))
    ]
    current_notifications = [
        job for job in read_csv(new_path)
        if not is_known_closed_url(str(job.get("url", "")))
    ]
    supplemental = discover()

    # Identify only jobs not already present in this run's full result set.
    existing_ids = {hunter.job_state_identity(job) for job in current}
    additions = [
        job for job in supplemental
        if hunter.job_state_identity(job) not in existing_ids
    ]

    if additions:
        classified_additions, notifications, stats = hunter.classify_new_jobs(additions)
    else:
        classified_additions, notifications = [], []
        stats = {"new": 0, "updated": 0, "seen": 0, "notify": 0, "state_total": 0}

    merged_full = hunter.deduplicate(current + classified_additions)
    merged_notifications = hunter.deduplicate(current_notifications + notifications)

    hunter.write_csv(hunter.CSV_FILE, merged_full, hunter.RESULT_FIELDS)
    hunter.write_csv(hunter.NEW_CSV_FILE, merged_notifications, hunter.RESULT_FIELDS)

    write_json_results(Path(hunter.JSON_FILE), merged_full, "match_count")
    write_json_results(Path(hunter.NEW_JSON_FILE), merged_notifications, "new_or_updated_count")

    print(
        "Priority official discovery: "
        f"validated={len(supplemental)} | "
        f"added_to_current={len(classified_additions)} | "
        f"email_candidates={len(notifications)} | "
        f"new={stats.get('new', 0)} | "
        f"updated={stats.get('updated', 0)}"
    )


if __name__ == "__main__":
    main()
