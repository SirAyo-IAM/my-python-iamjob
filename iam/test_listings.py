import unittest
from datetime import datetime
from unittest.mock import Mock
from bs4 import BeautifulSoup
from engine import analyse, connect, render
from listings import WATCH, allowed, watch, structured, workhub
from main import deliver
from sources import UK


class Listings(unittest.TestCase):
    now = datetime(2026, 12, 22, 12, tzinfo=UK)

    def test_recruiter_contract(self):
        url = "https://www.itjobswatch.co.uk/find/PAM-jobs-in-UK"
        html = """<article class="job-card"><h2 id="job-role-aa">PAM Engineer</h2>
          <dl><dt>Hiring Organisation</dt><dd>Example Recruitment</dd>
          <dt>Location</dt><dd>Belfast</dd><dt>Employment Type</dt><dd>Contract</dd></dl>
          <div class="job-card-body">Our client is hiring outside IR35. Support CyberArk.</div>
          <time datetime="2026-12-16"></time></article>"""
        rows = watch(BeautifulSoup(html, "html.parser"), url, self.now)
        feeds = {"web:" + WATCH: dict(total=2, rows=rows * 2)}
        db = connect(":memory:")
        args = (db, feeds, self.now, dict(hands_on=[], exposure=[]))
        stats, jobs = analyse(*args)
        self.assertEqual(len(jobs), 1)
        body = render(stats, jobs, self.now.date())[1]
        self.assertIn("Recruiter / agency", body)
        self.assertIn("outside IR35", body)
        self.assertNotIn("Verified direct", body)
        api = Mock()
        api.send.return_value = "mock"
        deliver(api, db, "2026-12-22", stats, jobs)
        api.send.assert_called_once()
        self.assertFalse(analyse(*args)[1])
        rows[0]["url"] = "https://evil.example/job"
        self.assertFalse(analyse(connect(":memory:"), *args[1:])[1])

    def test_workhub(self):
        fields = {
            "Posting date": "21 Dec 2026",
            "Closing date": "31 Dec 2026",
            "Company": "Example",
            "Job type": "Permanent",
            "Location": "Cardiff",
        }
        html = (
            '<main><h1>IAM Analyst</h1><table id="view-job-summary-table">'
            + "".join(f"<tr><th>{k}:</th><td>{v}</td></tr>" for k, v in fields.items())
            + "</table></main>"
        )
        url = "https://www.jobs.service.gov.uk/jobs/abc"
        self.assertEqual(
            workhub(BeautifulSoup(html, "html.parser"), url, self.now)["employment"],
            "Permanent",
        )
        self.assertIsNone(
            workhub(
                BeautifulSoup(html.replace("31 Dec", "20 Dec"), "html.parser"),
                url,
                self.now,
            )
        )

    def test_structured(self):
        html = """<script type="application/ld+json">{"@type":"JobPosting",
        "title":"Identity Operations Engineer","hiringOrganization":{"name":"Example"},
        "jobLocation":{"address":{"addressCountry":"GB","addressLocality":"London"}},
        "datePosted":"2026-12-16","description":"Manage Entra ID."}</script>"""
        url = "https://example.wd5.myworkdayjobs.com/jobs/1"
        self.assertTrue(allowed(url))
        self.assertFalse(allowed(url + "#x"))
        self.assertFalse(allowed("https://careers.ba.com.evil.test/job"))
        self.assertFalse(allowed("https://example.com@careers.ba.com/job"))
        self.assertTrue(structured(BeautifulSoup(html, "html.parser"), url, self.now))
        self.assertIsNone(
            structured(
                BeautifulSoup(html.replace("12-16", "12-15"), "html.parser"),
                url,
                self.now,
            )
        )

    def test_smartrecruiters(self):
        html = """<div itemprop="hiringOrganization"><meta itemprop="name" content="Example"></div>
          <h1 itemprop="title">PAM Consultant</h1><meta itemprop="datePosted" content="2026-12-21T12:00:00Z">
          <div itemprop="address"><meta itemprop="addressCountry" content="United Kingdom">
          <meta itemprop="addressLocality" content="London"></div>
          <div itemprop="description">Support PAM.</div>"""
        archive = []
        url = "https://jobs.smartrecruiters.com/Example/123"
        self.assertEqual(
            structured(BeautifulSoup(html, "html.parser"), url, self.now)["company"],
            "Example",
        )
        self.assertIsNone(
            structured(
                BeautifulSoup(html.replace("12-21", "11-21"), "html.parser"),
                url,
                self.now,
                archive,
            )
        )
        self.assertEqual(
            archive,
            [("Example", "PAM Consultant", ["London, United Kingdom"], "2026-11-21")],
        )

    def test_prior_date(self):
        from listings import pair_earlier

        item = dict(
            company="Example PLC", title="CyberArk Engineer", location="London, UK"
        )
        other = item | dict(location="Leeds")
        feed = {"test": {"rows": [item, other]}}
        pair_earlier(
            feed,
            [
                (
                    "Example",
                    "CyberArk Engineer",
                    ["London, United Kingdom"],
                    "2026-12-01",
                )
            ],
        )
        self.assertEqual(item["prior_post"], "2026-12-01")
        self.assertNotIn("prior_post", other)
