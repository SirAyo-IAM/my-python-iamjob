# UK IAM and PAM digest

The main branch schedules a daily search at 11:37 Europe/London. New verified opportunities are sent via Brevo at or after noon. No qualifying change means no email. Delayed runs may arrive late. Two fallback checks at 12:17 and 14:17 skip a completed date. GitHub can suspend inactive schedules. Monitor the Actions page.

A manual dispatch of this workflow only verifies the saved database and previews the current search. A push to the application runs tests and a read-only search. The initial push seeds history once. The separate Brevo delivery test sends one test email when invoked.

The history branch stores an authenticated, encrypted SQLite snapshot. The repository secret IAM_STATE_CONFIG holds the key, private scoring settings and previously reported identifiers. Do not replace or delete it without a migration plan. Never upload a plaintext database. An unavailable history, failed pre-send checkpoint or pending delivery stops automatic sends. A pending delivery requires reconciling Brevo transactional logs against the reservation before resuming. Avoid running other copies of the job hunter.

Run Python 3.12 tests from this directory using python -m unittest -q after installing requirements.txt. Tests use simulated email responses and a temporary Git repository.

UK alerts include agency and direct vacancies across permanent, contract, fixed-term and other arrangements. Unknown terms stay eligible. An advertiser is not necessarily the end employer. The seven UK calendar days and saved delivery ledger still apply.

Public IT Jobs Watch topic pages supplement the employer feeds. Only extracted facts are reported. Links point to the vacancy heading on the results page, which may move as listings change. BRAVE_SEARCH_API_KEY enables up to 43 searches per full run (nine broad or cross-site queries and 34 targeted queries covering 18 service-provider and 16 recruitment site scopes). Each preview also uses quota. Site searches use a wider indexing window to find pages, then validate the actual posting date against the same seven-day filter. Only approved HTTPS hosts with dated UK listings are processed. Search snippets are never treated as publication dates. Check query counts and warnings in Actions for reduced coverage. The digest cannot cover every UK advert.


The site registry lives in providers.py. SEARCHES also checks public listings for NTT DATA, Computacenter, Capgemini, Hays, Experis and Sanderson independently of Brave. Indexed searches are limited to the first 20 results per query and up to 40 detail pages per host. An index hit does not guarantee a readable advert. No access controls are bypassed. A blocked page, unsupported markup or missing publication date can prevent inclusion. Site search lines in the Actions log count candidate links. Public pages lines count readable pages, errors and recent UK records before relevance filtering. The board count in the digest does not measure every query attempted.
