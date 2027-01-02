from datetime import datetime
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock
from bs4 import BeautifulSoup
from employers import PORTALS, REGISTER, KPMG, direct, portal_links, safe
from listings import allowed, structured
from matching import verify, classify
from sources import UK
import time


class Portals(TestCase):
    def test_register(self):
        self.assertEqual(len(PORTALS), len(REGISTER))
        self.assertGreaterEqual(len(REGISTER), 54)
        for host, entry in PORTALS.items():
            self.assertTrue(allowed(entry["careers"]))
            self.assertGreaterEqual(float(entry["millions"]), 5)
            self.assertTrue(entry["financial_source"].startswith("https://"))
            self.assertFalse(safe(host, entry["careers"], "//bad.invalid/job"))
            self.assertFalse(safe(host, entry["careers"], "/job?token=abc"))
        self.assertFalse(direct("www.bmwgroup.jobs", "BMW Group"))
        self.assertTrue(direct(KPMG, "KPMG UK"))

    def test_search(self):
        client = Mock(blocked=set(), rules={})
        client.get.return_value = SimpleNamespace(
            content=b'<a href="/Vacancies/identityandaccessmanagementtechnicalassistantmanager/109905">Read more</a><a href="/Vacancies/redteam/123456">Red Team</a><a href="https://other.invalid/job/iam">IAM Engineer</a>'
        )
        links = portal_links(client, KPMG, time.monotonic() + 10)
        self.assertEqual(
            list(links),
            [
                "https://www.kpmgcareers.co.uk/Vacancies/identityandaccessmanagementtechnicalassistantmanager/109905"
            ],
        )
        for t in (
            "Identity and Access Management (Technical) - Assistant Manager",
            "Identity and Access Management (Advisory) Assistant Manager",
            "IAM Senior Manager",
        ):
            self.assertEqual(classify(t, ""), "IAM")

    def test_date_and_ownership(self):
        html = """<script type="application/ld+json">{"@type":"JobPosting","title":"IAM Engineer","jobLocation":{"address":{"addressCountry":"GB"}},"description":"Operate SailPoint.","datePosted":"2027-01-01","hiringOrganization":{"name":"KPMG"}}</script>"""

        def parse(x):
            return structured(
                BeautifulSoup(x, "html.parser"),
                "https://www.kpmgcareers.co.uk/Vacancies/example/123456",
                datetime(2027, 1, 2, 12, tzinfo=UK),
            )

        self.assertEqual(verify(parse(html)), "Verified")
        self.assertIsNone(parse(html.replace("2027-01-01", "2026-12-01")))
        self.assertIsNone(parse(html.replace("2027-01-01", "")))
        self.assertIsNone(parse(html.replace('"GB"', '"US"')))
