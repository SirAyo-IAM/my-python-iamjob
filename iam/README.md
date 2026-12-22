# UK IAM and PAM digest

The main branch schedules a daily search at 11:37 Europe/London. New verified opportunities are sent via Brevo at or after noon. No qualifying change means no email. Delayed runs may arrive late. Two fallback checks at 12:17 and 14:17 skip a completed date. GitHub can suspend inactive schedules. Monitor the Actions page.

A manual dispatch of this workflow only verifies the saved database and previews the current search. A push to the application runs tests and a read-only search. The initial push seeds history once. The separate Brevo delivery test sends one test email when invoked.

The history branch stores an authenticated, encrypted SQLite snapshot. The repository secret IAM_STATE_CONFIG holds the key, private scoring settings and previously reported identifiers. Do not replace or delete it without a migration plan. Never upload a plaintext database. An unavailable history, failed pre-send checkpoint or pending delivery stops automatic sends. A pending delivery requires reconciling Brevo transactional logs against the reservation before resuming. Avoid running other copies of the job hunter.

Run Python 3.12 tests from this directory using python -m unittest -q after installing requirements.txt. Tests use simulated email responses and a temporary Git repository.
