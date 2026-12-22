import os
import unittest
from datetime import date, datetime
from unittest.mock import patch

from main import daily, wait_seconds
from matching import classify, verify
from sources import UK, british, workable


class Readiness(unittest.TestCase):
    def test_initial_false_positives(self):
        for t, b in [
            (
                "Full-Stack Engineer (Backend Leaning) - Platform Engineering",
                "Build permissioning services. SCIM and RBAC optional.",
            ),
            (
                "Software Engineer II - Kibana Platform Security",
                "Own features including SAML and role-based access control.",
            ),
            (
                "Staff Product Manager",
                "Own the roadmap for OAuth, SAML and IAM protocols.",
            ),
            (
                "Senior Developer, Machine Identity",
                "Build access management for AI agents.",
            ),
        ]:
            with self.subTest(t=t):
                self.assertIsNone(classify(t, b))

    def test_operational_title_and_duties(self):
        for title, duties, expected in [
            ("Entra ID Engineer", "Administer MFA.", "Related"),
            ("Active Directory Administrator", "Manage group policies.", "Related"),
            ("Junior CyberArk Analyst", "Monitor privileged sessions.", "PAM"),
            ("Senior Delinea Engineer", "Manage vaulting.", "PAM"),
            (
                "SailPoint IdentityIQ Developer",
                "Implement SailPoint provisioning workflows.",
                "IGA",
            ),
            ("Saviynt Consultant", "Implement access reviews.", "IGA"),
            ("Access Governance Manager", "Oversee access reviews.", "IGA"),
            (
                "Service Desk Analyst",
                "Manage user provisioning and access requests.",
                "IAM",
            ),
            (
                "Systems Engineer",
                "Configure Conditional Access policies in Entra ID.",
                "Related",
            ),
            (
                "Infrastructure Analyst",
                "Support privileged access and CyberArk vaulting.",
                "PAM",
            ),
            ("IAM Product Manager", "Own technology strategy.", None),
            (
                "Support Analyst",
                "Familiarity with Active Directory is desirable.",
                None,
            ),
            (
                "Cloud Engineer",
                "Manage infrastructure. Knowledge of IAM is a plus.",
                None,
            ),
            ("Software Engineer", "Design APIs using OAuth and SSO.", None),
            ("Sales Engineer", "Implement CyberArk demos.", None),
        ]:
            with self.subTest(title=title):
                self.assertEqual(classify(title, duties), expected)

    def test_workable(self):
        x = dict(
            shortcode="A01",
            country="United Kingdom",
            city="Cardiff",
            published_on="2026-12-19",
            title="IAM Analyst",
            description="<p>Starling Bank</p>",
            url="https://apply.workable.com/j/A01",
        )
        _, rows = workable(
            [x, x | dict(country="France"), x | dict(published_on="2026-12-01")],
            "wk:starling-bank",
            datetime(2026, 12, 22, tzinfo=UK),
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(verify(rows[0]), "Verified")
        self.assertEqual(
            verify(rows[0] | dict(url="https://apply.workable.com/j/OTHER")),
            "Employer review",
        )
        self.assertEqual(
            verify(
                rows[0] | dict(body="Starling Bank recruiting on behalf of our client")
            ),
            "Agency",
        )

    def test_uk(self):
        for city in ("Armagh", "Inverness", "Caerphilly", "Warrington"):
            self.assertTrue(british(city))
        for city in ("New London, Connecticut", "New England", "Ontario", "New York"):
            self.assertFalse(british(city))

    def test_no_activation(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("main.Brevo") as transport,
        ):
            with self.assertRaisesRegex(RuntimeError, "disabled"):
                daily()
            transport.assert_not_called()

    def test_late(self):
        self.assertEqual(wait_seconds(datetime(2026, 7, 22, 12, 17, tzinfo=UK)), 0)
        for day in (date(2027, 3, 28), date(2027, 10, 31)):
            self.assertEqual(
                wait_seconds(datetime(day.year, day.month, day.day, 11, 37, tzinfo=UK)),
                1380,
            )
