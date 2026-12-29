import json
import unittest
from datetime import datetime
from unittest.mock import Mock, patch

from bs4 import BeautifulSoup

from listings import QUERIES, allowed, canonical, search_index, structured
from matching import verify
from providers import SITES, index_links, queries
from sources import UK


class ProviderTests(unittest.TestCase):
    now = datetime(2026, 12, 22, 12, tzinfo=UK)

    def test_registry(self):
        scopes = dict(queries())
        self.assertEqual(set(scopes), set(SITES))
        for site, q in scopes.items():
            self.assertIn("site:" + site, q)
            self.assertTrue(allowed("https://" + site + "/vacancy"))
        for keyword in (
            "nttdata",
            "accenture",
            "computacenter",
            "adecco",
            "Reed Technology",
        ):
            self.assertTrue(any(keyword in q for q in scopes.values()))
        self.assertFalse(allowed("https://www.adecco.com.invalid/en-gb/job"))
        self.assertFalse(allowed("https://www.adecco.com@invalid.test/"))

    def test_api_queries(self):
        response = Mock(status_code=200)
        response.json.return_value = {
            "web": {
                "results": [
                    {"url": "https://nttdatajobs.com/vacancies/10?utm_campaign=x"},
                    {"url": "https://nttdatajobs.com/vacancies/10"},
                ]
            }
        }
        with (
            patch("listings.requests.get", return_value=response) as req,
            patch("listings.time.sleep"),
            patch("builtins.print"),
        ):
            hits = search_index("mock")
            self.assertEqual(req.call_count, len(SITES) + len(QUERIES))
            self.assertEqual(len(hits["nttdatajobs.com"]), 1)
            self.assertTrue(
                all(not c.kwargs["allow_redirects"] for c in req.call_args_list)
            )

    def test_index_links(self):
        soup = BeautifulSoup(
            '<a href="/job/London-CyberArk/123/">Architect</a><a href="//other.example/job/1">IAM</a><a href="/job/2">Marketing</a>',
            "html.parser",
        )
        self.assertEqual(
            list(index_links("jobs.computacenter.com", soup)),
            ["https://jobs.computacenter.com/job/London-CyberArk/123/"],
        )
        self.assertEqual(
            canonical(
                "https://www.accenture.com/gb-en/careers/jobdetails?id=123&src=linkedin"
            ),
            "https://www.accenture.com/gb-en/careers/jobdetails?id=123",
        )

    def test_microdata(self):
        text = """<meta itemprop="datePosted" content="Tue Dec 22 02:01:00 UTC 2026">
          <h1 itemprop="title">PAM Engineer</h1><div itemprop="description">Manage CyberArk</div>
          <div itemprop="address"><meta itemprop="streetAddress" content="Manchester, GB"></div>"""
        url = "https://careers.capgemini.com/job/123"
        item = structured(BeautifulSoup(text, "html.parser"), url, self.now)
        self.assertEqual(item["location"], "Manchester, GB")
        self.assertIsNone(
            structured(
                BeautifulSoup(
                    text.replace("Manchester, GB", "Berlin, DE"), "html.parser"
                ),
                url,
                self.now,
            )
        )
        self.assertIsNone(
            structured(
                BeautifulSoup(text.replace("Dec 22", "Dec 15"), "html.parser"),
                url,
                self.now,
            )
        )

    def test_ntt_location_and_agency(self):
        entry = {
            "@type": "JobPosting",
            "title": "IAM Engineer",
            "hiringOrganization": "Example",
            "description": "Manage provisioning",
            "datePosted": "2026-12-19",
            "jobLocation": {"address": {"addressLocality": None}},
        }

        def page():
            return BeautifulSoup(
                '<script type="application/ld+json">'
                + json.dumps(entry)
                + '</script><div><h6>Location</h6><div class="white">London</div></div>',
                "html.parser",
            )

        self.assertEqual(
            structured(page(), "https://nttdatajobs.com/vacancies/123", self.now)[
                "location"
            ],
            "London",
        )
        self.assertIsNone(
            structured(
                page(),
                "https://www.accenture.com/gb-en/careers/jobdetails?id=123",
                self.now,
            )
        )
        entry["jobLocation"]["address"]["addressCountry"] = "GB"
        item = structured(
            page(), "https://www.adecco.com/en-gb/job-search/test", self.now
        )
        self.assertEqual(verify(item), "Agency")
        self.assertEqual(item["company"], "Adecco")

    def test_indexed_linkedin_discovery_only(self):
        response = Mock(status_code=200)
        response.json.return_value = {
            "web": {
                "results": [
                    {
                        "url": "https://uk.linkedin.com/jobs/view/123",
                        "title": "IAM Engineer at Example | LinkedIn",
                    }
                ]
            }
        }
        with (
            patch("listings.requests.get", return_value=response) as req,
            patch("listings.time.sleep"),
            patch("builtins.print"),
        ):
            hits = search_index("mock")
            self.assertFalse(hits)
            self.assertEqual(req.call_count, len(SITES) + len(QUERIES) + 1)
            self.assertIn("-site:linkedin.com", req.call_args.kwargs["params"]["q"])
