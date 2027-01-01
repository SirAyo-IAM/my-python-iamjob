import io
import os
import unittest
from contextlib import redirect_stdout
from datetime import datetime
from unittest.mock import Mock, patch
from google_jobs import BOARD, allowance, collect_google, parse, valid_link
from sources import UK
from engine import analyse, connect, render
from main import deliver


class GoogleJobs(unittest.TestCase):
    now = datetime(2026, 12, 29, 12, tzinfo=UK)

    def setUp(self):
        self.job = dict(
            title="CyberArk PAM Engineer",
            company_name="Example Ltd",
            location="London, UK",
            description="Support privileged access and CyberArk.",
            job_id="one",
            detected_extensions={
                "posted_at": "6 days ago",
                "schedule_type": "Contractor",
            },
            apply_options=[
                {"link": "https://www.jobleads.com/gb/job/12"},
                {"link": "https://jobs.smartrecruiters.com/Example/12"},
            ],
        )
        self.account = dict(
            plan_searches_left=90,
            total_searches_left=120,
            plan_renewal_date="2027-01-28",
        )
        self.db = connect(":memory:")
        self.addCleanup(self.db.close)

    def run_feed(self, rows):
        return analyse(
            self.db,
            {BOARD: dict(rows=rows, total=len(rows))},
            self.now,
            dict(hands_on=[], exposure=["CyberArk"]),
        )

    def test_dates(self):
        item = parse(self.job, self.now)
        self.assertEqual(item["posted"], "2026-12-23")
        self.assertIn("smartrecruiters", item["url"])
        for age in ("7 days ago", "1 week ago", "30+ days ago", ""):
            self.assertIsNone(
                parse(self.job | dict(detected_extensions={"posted_at": age}), self.now)
            )
        self.assertEqual(
            parse(
                self.job | dict(detected_extensions={"posted_at": "23 hours ago"}),
                self.now,
            )["posted"],
            "2026-12-28",
        )

    def test_uk_and_links(self):
        for loc in ("London, Ontario", "Anywhere", "New York", "Dublin, Ireland"):
            self.assertIsNone(parse(self.job | dict(location=loc), self.now))
        self.assertTrue(
            parse(
                self.job
                | dict(location="Anywhere", description="Remote within the UK"),
                self.now,
            )
        )
        for link in (
            "file://x",
            "http://example.com",
            "https://127.0.0.1",
            "https://a@b.test/path",
            "https://x.com/?api_key=test",
        ):
            self.assertFalse(valid_link(link))
        self.assertIsNone(parse(self.job | dict(apply_options=[]), self.now))

    def test_quota(self):
        self.assertEqual(allowance(self.account, self.now, False), 3)
        self.assertEqual(
            allowance(self.account | dict(plan_searches_left=0), self.now, False), 0
        )
        self.assertEqual(allowance(dict(plan_searches_left=800), self.now, True), 3)
        self.assertEqual(allowance(dict(plan_searches_left=800), self.now, False), 6)

    def test_send_once(self):
        item = parse(self.job, self.now)
        stats, jobs = self.run_feed([item, item])
        self.assertEqual(len(jobs), 1)
        html = render(stats, jobs, self.now.date())[1]
        self.assertIn("Approximate UK date", html)
        self.assertNotIn("Verified direct", html)
        api = Mock()
        api.send.return_value = "mock"
        deliver(api, self.db, "2026-12-29", stats, jobs)
        self.assertFalse(self.run_feed([item])[1])
        self.assertFalse(
            self.run_feed(
                [
                    item
                    | dict(title="Cloud Engineer", body="Manage IAM policies and RBAC.")
                ]
            )[1]
        )

    def test_cross_source(self):
        item = parse(self.job, self.now)
        item2 = item | dict(
            board="web:jobs.smartrecruiters.com",
            company="Example",
            location="London, England, United Kingdom",
            ref="444",
        )
        stats, jobs = analyse(
            self.db,
            {
                item2["board"]: dict(rows=[item2], total=1),
                BOARD: dict(rows=[item], total=1),
            },
            self.now,
            dict(hands_on=[], exposure=[]),
        )
        self.assertEqual(len(jobs), 1)

    def test_no_secrets_in_errors(self):
        with (
            patch.dict(os.environ, {"SERPAPI_API_KEY": "synthetic-secret"}),
            patch(
                "google_jobs.requests.get", side_effect=TimeoutError("synthetic-secret")
            ),
            redirect_stdout(io.StringIO()) as out,
        ):
            self.assertIsNone(collect_google(self.now))
            self.assertNotIn("synthetic-secret", out.getvalue())

    def test_preview(self):
        account = Mock(status_code=200)
        account.json.return_value = self.account
        res = Mock(status_code=200)
        res.json.return_value = dict(jobs_results=[self.job])
        with (
            patch.dict(
                os.environ,
                {"SERPAPI_API_KEY": "synthetic-secret", "GITHUB_EVENT_NAME": "push"},
            ),
            patch(
                "google_jobs.requests.get", side_effect=[account, res, res, res]
            ) as get,
            patch("google_jobs.time.sleep"),
            redirect_stdout(io.StringIO()),
        ):
            result = collect_google(self.now)
            self.assertEqual(result["total"], 3)
            self.assertEqual(len(result["rows"]), 1)
            self.assertIn("account.json", get.call_args_list[0].args[0])
            self.assertTrue(
                all(c.kwargs["allow_redirects"] == False for c in get.call_args_list)
            )

    def test_board_quality(self):
        item = parse(self.job, self.now)
        for body in (
            "Great opportunity. CyberArk.",
            "Support CyberArk. Applications are closed.",
            "Experience with CyberArk preferred.",
        ):
            self.assertFalse(self.run_feed([item | dict(body=body)])[1])
        stats, jobs = self.run_feed([item])
        body = render(stats, jobs, self.now.date())[1]
        self.assertIn("Board date", body)
        self.assertIn("Limited skills detail", body)
        self.assertNotIn("%</h3>", body)
        self.assertNotIn("Good Matches", body)

    def test_alias_multisite(self):
        item = parse(self.job, self.now) | dict(
            title="IAM Security Engineer",
            company="FCA",
            location="Greater London",
            body="Manage access reviews using Entra ID, Saviynt, Delinea and AWS. £53,800 to £75,000.",
        )
        other = item | dict(
            ref="two", company="Financial Conduct Authority", location="Edinburgh"
        )
        stats, jobs = self.run_feed([item, other])
        self.assertEqual(len(jobs), 1)
        deliver(Mock(send=Mock(return_value="ok")), self.db, "2026-12-29", stats, jobs)
        self.assertFalse(
            self.run_feed([other | dict(location="United Kingdom", ref="three")])[1]
        )
        for change in (
            dict(title="Lead IAM Security Engineer"),
            dict(employment="Permanent"),
            dict(pay="£96,000"),
        ):
            with self.subTest(change=change):
                self.assertTrue(
                    self.run_feed([other | dict(ref=str(change)) | change])[1]
                )

    def test_board_date_cannot_trigger_repeat(self):
        item = parse(self.job, self.now)
        stats, jobs = self.run_feed([item])
        deliver(Mock(send=Mock(return_value="ok")), self.db, "2026-12-29", stats, jobs)
        self.now = datetime(2027, 1, 1, 12, tzinfo=UK)
        mirror = item | dict(
            ref="changed", posted="2027-01-01", title="IAM Engineer (CyberArk)"
        )
        self.assertFalse(self.run_feed([mirror])[1])
        self.assertEqual(
            self.db.execute("SELECT posted FROM jobs").fetchone()[0], item["posted"]
        )
        self.assertTrue(
            self.run_feed([mirror | dict(location="Belfast", ref="belfast")])[1]
        )

    def test_prefer_employer_apply_link(self):
        options = [
            {"link": "https://www.totaljobs.com/job/123"},
            {"link": "https://example.wd5.myworkdayjobs.com/jobs/123"},
        ]
        self.assertEqual(
            parse(self.job | dict(apply_options=options), self.now)["url"],
            options[1]["link"],
        )
