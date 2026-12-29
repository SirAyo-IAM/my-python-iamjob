from datetime import datetime
from unittest import TestCase
from unittest.mock import Mock
from engine import analyse, connect, render
from main import deliver
from matching import classify
from relevance import evidence
from sources import UK


class Focus(TestCase):
    def setUp(self):
        self.db = connect(":memory:")
        self.addCleanup(self.db.close)
        self.now = datetime(2026, 12, 29, 12, tzinfo=UK)
        self.row = dict(
            title="IAM Analyst",
            company="Monzo",
            board="gh:monzo",
            location="London",
            posted="2026-12-29",
            mode="",
            ref="123",
            body="Manage RBAC.",
            url="https://job-boards.greenhouse.io/monzo/jobs/123",
        )

    def search(self, **changes):
        data = self.row | changes
        return analyse(
            self.db,
            {"gh:monzo": {"total": 1, "rows": [data]}},
            self.now,
            dict(hands_on=["RBAC"], exposure=[]),
        )

    def test_noise(self):
        for title in (
            "Cloud Engineer",
            "Corporate IT & Cloud Compliance Manager",
            "Technical Architect",
            "Senior Security Engineer, Proactive Security",
            "Azure Lead & Platform Engineers",
            "Cyber Assurance Lead",
            "Technical Security Architect",
            "Security Engineer",
        ):
            with self.subTest(title=title):
                self.assertFalse(
                    self.search(
                        title=title,
                        body="Manage IAM permissions and RBAC. Support cloud infrastructure and MFA.",
                    )[1]
                )
        self.assertIsNone(
            evidence("Enterprise Architect - PKI/IDAM/Cryptography", "", True)
        )

    def test_specialists(self):
        for title in (
            "SailPoint Developer",
            "Identity Operations Engineer",
            "Level 2 IAM Support Engineer - Microsoft Identity Manager (MIM)",
            "IAM Analyst",
            "PAM Engineer",
            "IGA Specialist",
            "Access Governance Analyst",
            "Digital Identity Engineer",
            "CyberArk - Third Line Engineer",
            "Senior IAM Security Solutions Architect",
            "Saviynt Consultant",
        ):
            with self.subTest(title=title):
                self.assertTrue(classify(title, ""))
                self.assertTrue(evidence(title, "", True))

    def test_duties(self):
        text = "Own the IAM platform. Manage access reviews and entitlements. Implement SailPoint provisioning."
        self.assertTrue(self.search(title="Security Engineer", body=text)[1])
        self.assertFalse(evidence("Security Engineer", text, True))
        self.assertFalse(
            evidence(
                "Security Engineer", "Own the IAM platform. Familiarity with SailPoint."
            )
        )
        self.assertFalse(
            evidence(
                "Infrastructure Engineer",
                "Implement MFA policies. Manage access requests.",
            )
        )

    def test_low_evidence(self):
        stats, jobs = self.search()
        result = next(iter(jobs.values()))
        self.assertIn("technical 15", result["Points"])
        self.assertIn("Identity focus", render(stats, jobs, self.now.date())[1])
        _, jobs = self.search(title="IAM Support Engineer - Microsoft Identity Manager")
        self.assertNotEqual(next(iter(jobs.values()))["Seniority"], "Management")

    def test_repost(self):
        self.now = datetime(2026, 12, 23, 12, tzinfo=UK)
        stats, jobs = self.search(posted="2026-12-22")
        api = Mock()
        api.send.return_value = "test"
        deliver(api, self.db, "2026-12-23", stats, jobs)
        self.now = datetime(2026, 12, 29, 12, tzinfo=UK)
        self.assertFalse(self.search(ref="456", posted="2026-12-23")[1])
        stats, jobs = self.search(ref="456")
        self.assertEqual((stats["new"], stats["relisted"]), (0, 1))
        html = render(stats, jobs, self.now.date())[1]
        self.assertEqual(html.count("IAM Analyst"), 1)
        self.assertIn("IAM Analyst", html.split("Recently advertised again")[1])
        self.assertTrue(self.search(ref="456")[1])
        deliver(api, self.db, "2026-12-29", stats, jobs)
        self.now = datetime(2026, 12, 30, 12, tzinfo=UK)
        self.assertFalse(self.search(ref="789", posted="2026-12-30")[1])
        self.assertTrue(self.search(ref="789", employment="Contract")[1])

    def test_first_alert_can_be_a_relisting(self):
        stats, jobs = self.search(prior_post="2026-10-24")
        self.assertEqual(stats["relisted"], 1)
        api = Mock()
        api.send.return_value = "accepted"
        deliver(api, self.db, "2026-12-29", stats, jobs)
        self.now = datetime(2026, 12, 30, 12, tzinfo=UK)
        self.assertFalse(self.search(posted="2026-12-30")[1])
