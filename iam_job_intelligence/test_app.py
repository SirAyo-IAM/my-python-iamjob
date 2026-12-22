import base64
import unittest
from datetime import datetime, timedelta
from email import message_from_bytes, policy
from unittest.mock import Mock

from engine import analyse, connect, render
from google_io import Google
from main import deliver, wait_seconds
from matching import classify, score, verify
from sources import UK, british, feed, recent


class Tests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 22, 11, 40, tzinfo=UK)
        self.db = connect(":memory:")
        self.r = dict(
            board="gh:monzo",
            ref="fixture",
            title="IAM Analyst",
            body="Manage Active Directory. Desirable: SailPoint.",
            company="Monzo",
            mode="Remote",
            location="UK",
            posted="2026-12-18",
            url="https://job-boards.greenhouse.io/monzo/jobs/123",
        )
        self.p = dict(hands_on=["Active Directory"], exposure=["SailPoint"])
        self.f = {"gh:monzo": dict(total=1, rows=[self.r])}

    def analyse(self):
        return analyse(self.db, self.f, self.now, self.p)

    def test_window(self):
        for stamp, expect in [
            ("2026-12-16", True),
            ("2026-12-15", False),
            ("2026-12-23", False),
            (None, False),
            ("2026-12-22T16:00:00Z", False),
        ]:
            self.assertEqual(recent(stamp, self.now), expect)

    def test_regions(self):
        for city in (
            "London",
            "Edinburgh",
            "Cardiff",
            "Belfast",
            "UK Remote",
            "Scotland",
            "Northern Ireland",
            "Wales",
            "England",
        ):
            self.assertTrue(british(city))
        for city in (
            "New York",
            "London, Ontario",
            "Cambridge, MA",
            "Dublin",
            "Remote EMEA",
        ):
            self.assertFalse(british(city))

    def test_dst(self):
        for month, utc in [(1, 12), (7, 11)]:
            now = self.now.replace(month=month)
            self.assertEqual(wait_seconds(now), 1200)
            self.assertEqual(
                (now + timedelta(seconds=1200))
                .astimezone(__import__("datetime").timezone.utc)
                .hour,
                utc,
            )

    def test_categories(self):
        for t, c in [
            ("Senior PAM Engineer", "PAM"),
            ("Principal SailPoint Consultant", "IGA"),
            ("Junior IAM Analyst", "IAM"),
            ("Entra ID Administrator", "Related"),
            ("Head of IGA", "IGA"),
            ("IAM Sales Engineer", None),
            ("Access Management Lead", "IAM"),
        ]:
            self.assertEqual(classify(t, ""), c)
        self.assertEqual(
            classify("Systems Engineer", "Administer Entra ID and Conditional Access."),
            "Related",
        )
        self.assertIsNone(
            classify(
                "Support Analyst", "We are an identity and access management company."
            )
        )

    def test_gate(self):
        for edit, decision in [
            ({"company": "Staffing Agency"}, "Agency"),
            ({"body": "Our client is hiring"}, "Agency"),
            ({"company": "Unclear"}, "Employer review"),
            (
                {"url": "https://job-boards.greenhouse.io.evil.test/monzo/jobs/12"},
                "Employer review",
            ),
            ({}, "Verified"),
        ]:
            self.assertEqual(verify(self.r | edit), decision)

    def test_log(self):
        self.r["company"] = "Unknown"
        self.assertFalse(self.analyse()[1])
        self.assertEqual(
            self.db.execute("select reason from checks").fetchone()[0],
            "Employer review",
        )

    def test_match(self):
        r = score(self.r, "IAM", self.p)
        self.assertEqual(r["Desirable"], "SailPoint")
        self.assertIn("lab only", r["Fit"])
        self.assertLess(
            score(
                self.r
                | dict(
                    title="Principal IAM Analyst",
                    body="10+ years of experience. CISSP required.",
                ),
                "IAM",
                self.p,
            )["Match"],
            r["Match"],
        )

    def test_seen(self):
        self.analyse()
        self.f = {"gh:monzo": dict(error="timeout")}
        self.analyse()
        self.assertEqual(
            self.db.execute("select status from jobs").fetchone()[0], "active"
        )
        self.f = {"gh:monzo": dict(total=1, rows=[])}
        self.analyse()
        self.assertEqual(
            self.db.execute("select status from jobs").fetchone()[0], "not seen"
        )

    def test_no_duplicates(self):
        self.f["gh:monzo"]["rows"].append(self.r | dict(ref="other"))
        stats, jobs = self.analyse()
        self.assertEqual(len(jobs), 1)
        api = Mock()
        api.send.return_value = "receipt"
        for _ in range(2):
            deliver(api, None, self.db, "2026-12-22", stats, jobs)
        api.send.assert_called_once()
        self.assertFalse(self.analyse()[1])

    def test_uncertain(self):
        stats, jobs = self.analyse()
        api = Mock()
        api.send.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            deliver(api, None, self.db, "today", stats, jobs)
        with self.assertRaises(RuntimeError):
            deliver(api, None, self.db, "tomorrow", stats, jobs)
        self.assertIsNone(self.db.execute("select sent from jobs").fetchone()[0])

    def test_empty(self):
        subject, body = render({"failed": 0}, {}, "2026-12-22")
        self.assertIn("No new verified", body)
        self.assertEqual(
            subject, "Daily IAM & PAM Job Intelligence Report – 2026-12-22"
        )

    def test_mime(self):
        self.r["title"] += " <script>"
        sub, body = render(*self.analyse(), "2026-12-22")
        self.assertNotIn("<script>", body)
        g = Google.__new__(Google)
        g.config = {"recipient": "test@example.invalid"}
        g.http = Mock()
        g.http.post.return_value.json.return_value = {"id": "receipt"}
        self.assertEqual(g.send(sub, body), "receipt")
        mail = message_from_bytes(
            base64.urlsafe_b64decode(g.http.post.call_args.kwargs["json"]["raw"]),
            policy=policy.default,
        )
        self.assertEqual(mail["Subject"], sub)
        self.assertIn(self.r["url"], mail.get_body(("plain",)).get_content())

    def test_ashby_null_address(self):
        c = Mock()
        c.get.return_value.json.return_value = {
            "jobs": [
                dict(
                    address=None,
                    location="Belfast",
                    title="IAM",
                    id="1",
                    jobUrl="https://example.invalid",
                    descriptionPlain="fixture",
                    publishedAt="2026-12-22",
                )
            ]
        }
        self.assertEqual(len(feed(c, "ash:test", self.now)[1]), 1)

    def test_greenhouse_edit(self):
        c = Mock()
        c.get.return_value.json.return_value = {
            "jobs": [
                dict(
                    location={"name": "UK"},
                    title="IAM",
                    first_published="2026-11-01",
                    updated_at="2026-12-21",
                    absolute_url="",
                )
            ]
        }
        self.assertFalse(feed(c, "gh:test", self.now)[1])

    def test_lever_publication(self):
        c = Mock()
        a = Mock()
        a.json.return_value = [
            dict(
                categories={"location": "Cardiff"},
                text="PAM Engineer",
                hostedUrl="https://jobs.lever.co/test/1",
                id=1,
            )
        ]
        b = Mock()
        b.text = '<script type="application/ld+json">{"@type":"JobPosting","datePosted":"2026-12-16"}</script>'
        c.get.side_effect = [a, b]
        self.assertEqual(feed(c, "lv:test", self.now)[1][0]["posted"], "2026-12-16")

    def test_failed_remote_reservation_no_send(self):
        stats, jobs = self.analyse()
        api = Mock()
        api.push.side_effect = ConnectionError
        with self.assertRaises(ConnectionError):
            deliver(api, None, self.db, "today", stats, jobs)
        api.send.assert_not_called()

    def test_drive_transport(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "sample.sqlite"
            db = connect(file)
            analyse(db, self.f, self.now, self.p)
            db.close()
            g = Google.__new__(Google)
            g.config = {"id": "fixture"}
            g.http = Mock()
            g.push(file)
            g.http.get.return_value.content = g.http.patch.call_args.kwargs["data"]
            copy = Path(tmp) / "copy.sqlite"
            g.pull(copy)
            self.assertEqual(copy.read_bytes(), file.read_bytes())
            g.http.get.return_value.content = b"invalid"
            with self.assertRaises(ValueError):
                g.pull(copy)

    def test_seniority(self):
        for title, expected in [
            ("Junior IAM Analyst", "Entry"),
            ("IAM Manager", "Management"),
            ("Senior PAM Specialist", "Senior"),
            ("Lead IAM Analyst", "Lead"),
            ("Principal IAM Engineer", "Principal"),
        ]:
            self.assertEqual(
                score(self.r | dict(title=title), "IAM", self.p)["Seniority"], expected
            )
