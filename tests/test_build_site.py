# SPDX-License-Identifier: GPL-3.0-or-later
"""Builds the real site/ and checks what a search engine or a reader would trip over."""
import json
import re
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://example.test"


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.ids, self.links, self.metas = [], [], {}
        self.alternates, self.canonical, self.lang = {}, None, None
        self.h1 = 0
        self.title = ""
        self._title = False
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.append(a["id"])
        if tag == "html":
            self.lang = a.get("lang")
        elif tag == "h1":
            self.h1 += 1
        elif tag == "title":
            self._title = True
        elif tag == "meta" and (a.get("name") or a.get("property")):
            self.metas[a.get("name") or a.get("property")] = a.get("content")
        elif tag == "link" and a.get("rel") == "canonical":
            self.canonical = a["href"]
        elif tag == "link" and a.get("rel") == "alternate" and a.get("hreflang"):
            self.alternates[a["hreflang"]] = a["href"]
        for key in ("href", "src"):
            if a.get(key):
                self.links.append(a[key])

    def handle_endtag(self, tag):
        if tag == "title":
            self._title = False

    def handle_data(self, data):
        if self._title:
            self.title += data


def build(out, base=BASE):
    debs = out.parent / "debs"
    debs.mkdir(exist_ok=True)
    result = subprocess.run(
        [
            sys.executable, str(ROOT / "scripts" / "build_sileo_repo.py"),
            "--debs-dir", str(debs), "--out-dir", str(out),
            "--static-dir", str(ROOT / "repo"), "--site-dir", str(ROOT / "site"),
            "--base-url", base,
        ],
        capture_output=True, text=True,
    )
    if result.returncode:
        raise AssertionError(result.stderr)


class SiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.out = Path(tmp.name) / "site"
        build(cls.out)
        cls.text = {
            "/" + str(p.relative_to(cls.out).parent).strip(".") + "/": p.read_text(encoding="utf-8")
            for p in cls.out.rglob("index.html")
        }
        cls.text = {re.sub("/+", "/", k): v for k, v in cls.text.items()}
        cls.pages = {k: Page(v) for k, v in cls.text.items()}

    def test_links_and_anchors_exist(self):
        pages = dict(self.pages)
        pages["/404.html"] = Page((self.out / "404.html").read_text(encoding="utf-8"))
        for url, page in pages.items():
            for link in page.links:
                parts = urlparse(link)
                if parts.scheme and not link.startswith(BASE):
                    continue
                path = parts.path or url
                with self.subTest(page=url, link=link):
                    target = self.out / path.lstrip("/")
                    if path.endswith("/"):
                        target /= "index.html"
                    self.assertTrue(target.is_file(), "broken link")
                    if parts.fragment:
                        self.assertIn(parts.fragment, pages[path].ids, "missing anchor")

    def test_each_page_has_its_own_search_result(self):
        titles, descriptions = set(), set()
        for url, page in self.pages.items():
            with self.subTest(page=url):
                self.assertEqual(page.h1, 1)
                self.assertEqual(page.canonical, BASE + url)
                self.assertEqual(len(page.ids), len(set(page.ids)), "duplicate id")
                self.assertNotIn(page.title, titles)
                self.assertNotIn(page.metas["description"], descriptions)
                self.assertLessEqual(len(page.metas["description"]), 170)
                self.assertNotIn("{{", self.text[url])
                titles.add(page.title)
                descriptions.add(page.metas["description"])

    def test_languages_point_at_each_other(self):
        for url, page in self.pages.items():
            with self.subTest(page=url):
                self.assertEqual(set(page.alternates), {"en", "zh-Hans", "x-default"})
                self.assertEqual(page.alternates[page.lang], BASE + url)
                for href in page.alternates.values():
                    other = self.pages[href[len(BASE):]]
                    self.assertEqual(other.alternates, page.alternates)

    def test_languages_have_the_same_sections(self):
        for url, page in self.pages.items():
            if not url.startswith("/zh/"):
                self.assertEqual(page.ids, self.pages["/zh" + url].ids, url)

    def test_structured_data_matches_the_page(self):
        for url, text in self.text.items():
            with self.subTest(page=url):
                block = re.search(r'<script type="application/ld\+json">(.*?)</script>', text, re.S)
                graph = {n["@type"]: n for n in json.loads(block.group(1))["@graph"]}
                self.assertIn("SoftwareApplication", graph)
                self.assertEqual("BreadcrumbList" in graph, url not in ("/", "/zh/"))
                questions = text.count("data-faq")
                asked = graph.get("FAQPage", {}).get("mainEntity", [])
                self.assertEqual(len(asked), questions)
                for item in asked:
                    self.assertTrue(item["name"])
                    self.assertGreater(len(item["acceptedAnswer"]["text"]), 20)

    def test_sitemap_lists_every_page(self):
        listed = re.findall(r"<loc>(.*?)</loc>", (self.out / "sitemap.xml").read_text())
        self.assertEqual(sorted(listed), sorted(BASE + url for url in self.pages))
        self.assertIn(f"Sitemap: {BASE}/sitemap.xml", (self.out / "robots.txt").read_text())

    def test_site_below_a_path_keeps_its_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "site"
            build(out, "https://user.example.test/iauth")
            page = Page((out / "index.html").read_text(encoding="utf-8"))
            local = [link for link in page.links if link.startswith("/")]
            self.assertTrue(local)
            for link in local:
                self.assertTrue(link.startswith("/iauth/"), link)


if __name__ == "__main__":
    unittest.main()
