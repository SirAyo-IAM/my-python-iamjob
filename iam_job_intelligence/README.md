# UK identity vacancy intelligence

Python 3.12. The collectors read public employer boards. No scraping of logged-in services. The workflow is disabled unless explicitly enabled on the default branch. Keep the whole state directory private.

## Run the first seven-day search on Windows

Open PowerShell inside iam_job_intelligence. The private distribution includes the configured profile and initial SQLite baseline. A fresh public checkout requires a new state/profile.json using the example below.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest -v
.\.venv\Scripts\python.exe discover.py
.\.venv\Scripts\python.exe preview.py
Start-Process .\state\initial.html
```

A fresh scan takes several minutes. Check the board failure count and inspect the report before enabling delivery. The preview never emails or marks anything sent. The first live digest can include baseline roles still present and in the window. Remove state/run.json after review to minimise retained advert data. No raw descriptions are uploaded to Drive.

Example profile, with optional preferred_area as a regular expression and exact skill labels from matching.py.

```json
{"hands_on":[],"exposure":[],"preferred_area":""}
```

## Connect Google privately

1. Open [Google Cloud](https://console.cloud.google.com/) and create or select a personal project. In APIs & Services → Library enable Gmail API and Google Drive API.
2. Open Google Auth Platform → Branding and complete the app and support details. Under Audience choose External for personal Gmail. Add your own account as a test user if in Testing. Under Data Access select gmail.send and drive.appdata. External Testing can expire refresh credentials after seven days. Review Google's publishing requirements before relying on unattended access.
3. In Clients create a Desktop app OAuth client. Download the JSON to state/client.json. Never commit it or paste it into chat.
4. Run the following only when ready to create private Drive state and send a test to yourself. Use a trusted personal computer and sign in to the intended Gmail account in the browser. Enter that same address locally.

```powershell
.\.venv\Scripts\python.exe google_io.py
```

5. Check the inbox and Sent folder for the delivery test. The tool uploads SQLite to the app-specific Drive folder, downloads it for a byte comparison and requests a Gmail send receipt. It creates state/secret.json. Protect this file as a password. The app cannot read your inbox. If setup fails after creating the file, keep it and investigate before reinitialising. Never create a replacement history for an established deployment.
6. In the GitHub repository choose Settings → Secrets and variables → Actions → Secrets → New repository secret. Name it JOB_CONFIG. Paste the complete one-line content of state/secret.json directly there. Keep it out of logs, screenshots and issues. Clear your clipboard. To rotate credentials, preserve the existing Drive file ID and replace the OAuth material locally and in GitHub.
7. Review all workflows and restrict write access before trusting a public repository with secrets. Check for older job mailers to avoid parallel reports. Review the separate branch and merge only once ready. The workflow belongs at repository root under .github/workflows/daily_search.yml with the code in iam_job_intelligence/. If installing from the archive, use the supplied root workflow.
8. After confirming the test, under Actions → Variables add JOB_ENABLED with value yes. Scheduled triggers require the default branch. For a supervised first digest, use Actions → UK identity vacancy digest → Run workflow on the default branch after 11 UK time. This sends a real digest at or after noon. Verify the Gmail receipt in Sent and inbox, then rerun that day to check suppression. Review the following day's scheduled run. Turn Actions failure notifications on. Remove JOB_ENABLED to pause.

## How it works

- discover.py runs one sequential worker per API family. sources.py honours robots exclusions, throttles and stops a host on 429. Ashby's explicitly documented public feed is allowed when its robots endpoint returns 401. No authenticated website, CAPTCHA workaround or redirects. Empty boards are treated as failures so they cannot retire existing rows by mistake.
- Greenhouse uses first_published and fetches detailed descriptions for eligible UK posts. Ashby uses publishedAt, which may be a republication. Lever uses createdAt for preselection only and requires datePosted in public JobPosting markup. Older drafts published recently on Lever can be missed. Seven calendar dates include today in Europe/London and exclude future timestamps. City names and country labels are heuristic. EMEA alone does not prove UK eligibility.
- boards.tsv is a curated discovery list, not proof of hiring. matching.py checks recruitment language, company identity and approved URLs. Unresolved sources stay in SQLite checks. For Greenhouse use a matching company name and board path or employer host. Ashby and Lever require additional reviewed mappings. Evidence includes [1Password](https://1password.com/careers), [ElevenLabs](https://elevenlabs.io/careers), [Palantir](https://www.palantir.com/careers/) and [Octopus Energy](https://octopus.energy/careers/). Verify new mappings against employer sites before enabling. Most Ashby boards remain discovery only until reviewed.
- Text rules use titles and duties. Scoring allocates up to 20 points for relevance, 45 for skills, 10 for transferable operations, 15 for level and 10 for working arrangement and location. Exposure earns 40% skill credit. Optional skills have one quarter weight. Experience requirements subtract up to 12 and a detected certification up to 6. The model flags requirements for review and cannot reliably distinguish all mandatory skills, years, salary context, work patterns or certificates. Scores measure overlap, not probability of hiring. Excellent starts at 80 and Good at 60.
- engine.py stores jobs by board and stable ID, also comparing normalised employer, title and location during the window. Similar requisitions may merge and changed adverts may split. Missing listings on successful boards become not seen, never assumed closed. Older ones age out. Failed boards preserve prior state. runs holds aggregate statistics and checks holds excluded candidates with reasons. Inspect private SQLite with a read-only viewer. Query SELECT * FROM checks ORDER BY at DESC. Reassess retention periodically.
- The 11:37 Europe/London daily trigger gives collection a head start. main.py waits until noon before reserving the dispatch and sending. Queue delay, slow APIs and mail processing may delay receipt. New postings after collection wait for the next search. A partial scan is clearly labelled and flags a workflow failure after sending. Total outage suppresses the digest and fails the job. No new matches still produces a normal digest on a healthy run.
- A single GitHub concurrency group protects the private Drive copy. Never run a second writer independently. A reservation is persisted before sending. If the process stops during delivery, subsequent sends stop. Pause the workflow, confirm actual delivery in Gmail Sent, then run reconcile.py locally with the original private config. Only confirm UNSENT when certain. For an unambiguous completed delivery the stored message ID and job flags prevent repeats. No distributed system can guarantee both exactly-once delivery and automatic recovery from an unknown send outcome.

## Access limits and references

No LinkedIn, Indeed, CWJobs, Totaljobs or Jobsite crawler. No confirmed authorised general-purpose search interface was used for those sources. Workday and NHS requests encountered restrictions during feasibility testing. Reed needs a [Jobseeker API key](https://www.reed.co.uk/developers/jobseeker) and a new collector with independent original-link verification. A key alone does not turn it on. No guarantee of comprehensive UK coverage.

[Greenhouse](https://developers.greenhouse.io/job-board.html) · [Ashby](https://developers.ashbyhq.com/docs/public-job-posting-api) · [Lever](https://github.com/lever/postings-api) · [Drive app data](https://developers.google.com/workspace/drive/api/guides/appdata) · [Gmail](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/send) · [GitHub schedule](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onschedule)
