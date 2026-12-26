#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Render the pages of the repository website (https://iauth.cc) from site/.

build_sileo_repo.py calls render_site() after it has written the APT index, so
the version, size and SHA-256 on the pages always describe the newest package.
Standard library only.

Sources:
  site/site.json          languages, interface strings, page order
  site/layout.html        the frame around every page
  site/pages/<lang>/*.html  one page each: `key: value` lines, `---`, then HTML
  site/llms.txt, site/404.html  copied after filling in the placeholders

Conventions inside a page:
  {{name}}                 a placeholder; an unknown one fails the build
  <h2 id="...">            listed in the page's "On this page" menu
  <section data-faq id=..> its first heading and the text after it become a
                           question and answer in the page's FAQPage data
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

GITHUB = "https://github.com/tiann/iauth"
PLACEHOLDER = re.compile(r"\{\{\s*([a-z0-9_]+)\s*\}\}")
VOID = {"br", "img", "hr", "input", "meta", "link", "source", "wbr"}


def fill(text: str, values: Dict[str, str], where: str) -> str:
    def one(match: re.Match) -> str:
        key = match.group(1)
        if key not in values:
            raise ValueError(f"{where}: unknown placeholder {{{{{key}}}}}")
        return values[key]

    return PLACEHOLDER.sub(one, text)


def parse_page(path: Path) -> Tuple[Dict[str, str], str]:
    head, sep, body = path.read_text(encoding="utf-8").partition("\n---\n")
    if not sep:
        raise ValueError(f"{path}: missing the --- line after the page's fields")
    meta: Dict[str, str] = {}
    for line in head.splitlines():
        if line.strip():
            key, colon, value = line.partition(":")
            if not colon:
                raise ValueError(f"{path}: expected 'key: value', got {line!r}")
            meta[key.strip()] = value.strip()
    for key in ("title", "description", "heading", "updated"):
        if not meta.get(key):
            raise ValueError(f"{path}: missing {key!r}")
    return meta, body.strip() + "\n"


def squash(text: str) -> str:
    text = re.sub(r"\s+", " ", text).strip()
    # Tags leave spaces before punctuation; ".deb" keeps the one in front of it.
    return re.sub(r"\s+([，。；：！？、）]|[.,;:!?](?=\s|$))", r"\1", text)


class Outline(HTMLParser):
    """Collects the h2 headings and the question-and-answer sections of a page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.headings: List[Tuple[str, str]] = []
        self.faq: List[Tuple[str, str]] = []
        self._stack: List[str] = []
        self._heading: Optional[Tuple[str, List[str]]] = None
        self._faq_depth: Optional[int] = None
        self._question: List[str] = []
        self._answer: List[str] = []
        self._in_question = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag not in VOID:
            self._stack.append(tag)
        if tag == "h2" and attrs.get("id"):
            self._heading = (attrs["id"], [])
        if "data-faq" in attrs:
            self._faq_depth = len(self._stack)
            self._question, self._answer = [], []
        elif self._faq_depth is not None:
            if tag in ("h2", "h3", "summary") and not self._question:
                self._in_question = True
            elif tag in ("p", "li", "div", "ol", "ul", "pre", "td", "br"):
                self._answer.append(" ")

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        if self._stack and self._stack[-1] == tag:
            self._stack.pop()
        if tag == "h2" and self._heading:
            self.headings.append((self._heading[0], squash("".join(self._heading[1]))))
            self._heading = None
        if self._in_question and tag in ("h2", "h3", "summary"):
            self._in_question = False
        if self._faq_depth is not None and len(self._stack) < self._faq_depth:
            self.faq.append((squash("".join(self._question)), squash("".join(self._answer))))
            self._faq_depth = None

    def handle_data(self, data):
        if self._heading:
            self._heading[1].append(data)
        if self._faq_depth is not None:
            (self._question if self._in_question else self._answer).append(data)


def page_url(lang: str, slug: str, default_lang: str) -> str:
    prefix = "/" if lang == default_lang else f"/{lang}/"
    return prefix if slug == "index" else f"{prefix}{slug}/"


def json_ld(graph: List[dict]) -> str:
    data = {"@context": "https://schema.org", "@graph": graph}
    # "</" would end the script element early.
    text = json.dumps(data, ensure_ascii=False, indent=1).replace("</", "<\\/")
    return f'<script type="application/ld+json">\n{text}\n</script>'


def human_size(size: int) -> str:
    return f"{size / 1_000_000:.1f} MB"


def prefix_root_links(text: str, root: str) -> str:
    """Links are written from the site's root; a fork's site lives under a path."""
    if not root:
        return text
    return re.sub(r'\b(href|src)="/(?!/)', rf'\1="{root}/', text)


def render_site(
    site_dir: Path,
    out_dir: Path,
    base_url: str,
    package: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Write every page, sitemap.xml, robots.txt, llms.txt and 404.html.

    package has version, filename, size and sha256 of the newest .deb, or is None
    when the repository is empty. Returns the site-relative URLs written.
    """
    config = json.loads((site_dir / "site.json").read_text(encoding="utf-8"))
    layout = (site_dir / "layout.html").read_text(encoding="utf-8")
    langs: Dict[str, dict] = config["languages"]
    default_lang: str = config["default_language"]
    guides: List[str] = config["guides"]
    slugs = ["index", *guides]
    base = base_url.rstrip("/")
    root = urlparse(base).path.rstrip("/")

    pkg = package or {}
    has_deb = bool(pkg.get("filename"))
    common = {
        "base_url": base,
        "repo_url": f"{base}/",
        "github": GITHUB,
        "version": pkg.get("version", ""),
        "deb_name": Path(pkg["filename"]).name if has_deb else "",
        "deb_url": f"{base}/{pkg['filename']}" if has_deb else f"{GITHUB}/releases/latest",
        "deb_size": human_size(int(pkg["size"])) if has_deb else "",
        "deb_sha256": pkg.get("sha256", ""),
    }

    def asset(name: str) -> str:
        digest = hashlib.sha256((out_dir / "assets" / name).read_bytes()).hexdigest()[:10]
        return f"/assets/{name}?v={digest}"

    common["css"] = asset("site.css")
    common["js"] = asset("site.js")

    pages = {
        (lang, slug): parse_page(site_dir / "pages" / lang / f"{slug}.html")
        for lang in langs
        for slug in slugs
    }

    written: List[str] = []
    sitemap: List[str] = []
    for (lang, slug), (meta, body) in pages.items():
        strings = langs[lang]["strings"]
        where = f"site/pages/{lang}/{slug}.html"
        path = page_url(lang, slug, default_lang)
        url = base + path
        home_url = base + page_url(lang, "index", default_lang)
        body = fill(body, common, where)
        title = fill(meta["title"], common, where)
        description = fill(meta["description"], common, where)
        outline = Outline()
        outline.feed(body)
        outline.close()

        alternates = [
            (langs[other]["hreflang"], base + page_url(other, slug, default_lang))
            for other in langs
        ]
        alternates.append(("x-default", base + page_url(default_lang, slug, default_lang)))

        # Navigation: the guides are a sequence, so the menu, the path and the
        # links at the foot of a guide all follow the order in site.json.
        nav = []
        for guide in guides:
            here = ' aria-current="page"' if guide == slug else ""
            nav.append(
                f'<a href="{page_url(lang, guide, default_lang)}"{here}>'
                f'{html.escape(pages[(lang, guide)][0]["nav"])}</a>'
            )
        lang_links = [
            f'<a class="lang" href="{page_url(other, slug, default_lang)}" '
            f'hreflang="{langs[other]["hreflang"]}" lang="{langs[other]["hreflang"]}">'
            f'{html.escape(langs[other]["name"])}</a>'
            for other in langs
            if other != lang
        ]

        if slug == "index":
            content = body
        else:
            index = guides.index(slug)
            around = []
            for target, label in ((index - 1, strings["previous"]), (index + 1, strings["next"])):
                if 0 <= target < len(guides):
                    guide = guides[target]
                    rel = "prev" if target < index else "next"
                    around.append(
                        f'<a class="{rel}" rel="{rel}" href="{page_url(lang, guide, default_lang)}">'
                        f"<span>{html.escape(label)}</span>"
                        f'{html.escape(pages[(lang, guide)][0]["heading"])}</a>'
                    )
            toc = "".join(
                f'<li><a href="#{anchor}">{html.escape(text)}</a></li>'
                for anchor, text in outline.headings
            )
            content = (
                '<div class="guide">\n'
                f'<nav class="crumbs" aria-label="{html.escape(strings["breadcrumb"])}">'
                f'<a href="{page_url(lang, "index", default_lang)}">{html.escape(strings["home"])}</a>'
                f'<span aria-hidden="true">/</span><span>{html.escape(meta["nav"])}</span></nav>\n'
                f'<h1>{html.escape(meta["heading"])}</h1>\n'
                f'<p class="lede">{fill(meta["lede"], common, where)}</p>\n'
                f'<p class="updated">{html.escape(strings["updated"])} '
                f'<time datetime="{meta["updated"]}">{meta["updated"]}</time></p>\n'
                f'<nav class="toc" aria-label="{html.escape(strings["toc"])}">'
                f'<p>{html.escape(strings["toc"])}</p><ul>{toc}</ul></nav>\n'
                f'<article>\n{body}</article>\n'
                f'<nav class="around" aria-label="{html.escape(strings["guides"])}">'
                f'{"".join(around)}</nav>\n</div>\n'
            )

        author = {
            "@type": "Person",
            "@id": f"{base}/#author",
            "name": "weishu",
            "url": "https://github.com/tiann",
        }
        image = f"{base}/assets/og-{lang}.png"
        page_ld = {
            "@type": "WebPage" if slug == "index" else "TechArticle",
            "@id": f"{url}#page",
            "url": url,
            "name": title,
            "headline": meta["heading"],
            "description": description,
            "inLanguage": langs[lang]["hreflang"],
            "dateModified": meta["updated"],
            "image": image,
            "isPartOf": {"@id": f"{base}/#site"},
            "about": {"@id": f"{base}/#software"},
            "author": {"@id": f"{base}/#author"},
        }
        if slug == "index":
            page_ld.pop("headline")
        software = {
            "@type": "SoftwareApplication",
            "@id": f"{base}/#software",
            "name": "iDroid Apple Auth",
            "alternateName": ["iAuth", "dev.idroid.ext.appleauth"],
            "url": home_url,
            "description": langs[lang]["software_description"],
            "applicationCategory": "UtilitiesApplication",
            "operatingSystem": "iOS 27.2.1 on iDroid (rootless)",
            "downloadUrl": common["deb_url"],
            "releaseNotes": f"{GITHUB}/releases",
            "license": "https://www.gnu.org/licenses/gpl-3.0.html",
            "isAccessibleForFree": True,
            "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
            "author": {"@id": f"{base}/#author"},
            "sameAs": [GITHUB],
        }
        if common["version"]:
            software["softwareVersion"] = common["version"]
        graph: List[dict] = [
            {
                "@type": "WebSite",
                "@id": f"{base}/#site",
                "url": f"{base}/",
                "name": "iAuth",
                "alternateName": "iDroid Apple Auth",
                "inLanguage": [entry["hreflang"] for entry in langs.values()],
                "publisher": {"@id": f"{base}/#author"},
            },
            author,
            software,
            page_ld,
        ]
        if slug != "index":
            graph.append(
                {
                    "@type": "BreadcrumbList",
                    "@id": f"{url}#breadcrumb",
                    "itemListElement": [
                        {"@type": "ListItem", "position": 1, "name": strings["home"], "item": home_url},
                        {"@type": "ListItem", "position": 2, "name": meta["heading"], "item": url},
                    ],
                }
            )
        if outline.faq:
            graph.append(
                {
                    "@type": "FAQPage",
                    "@id": f"{url}#faq",
                    "inLanguage": langs[lang]["hreflang"],
                    "mainEntity": [
                        {
                            "@type": "Question",
                            "name": question,
                            "acceptedAnswer": {"@type": "Answer", "text": answer},
                        }
                        for question, answer in outline.faq
                    ],
                }
            )

        values = {
            **common,
            **{f"t_{key}": html.escape(text) for key, text in strings.items()},
            "lang": langs[lang]["hreflang"],
            "og_locale": langs[lang]["og_locale"],
            "og_locale_alternate": "".join(
                f'<meta property="og:locale:alternate" content="{langs[other]["og_locale"]}">\n'
                for other in langs
                if other != lang
            ).strip(),
            "og_type": "website" if slug == "index" else "article",
            "title": html.escape(title),
            "description": html.escape(description),
            "canonical": url,
            "og_image": image,
            "og_image_alt": html.escape(langs[lang]["og_image_alt"]),
            "alternates": "\n".join(
                f'<link rel="alternate" hreflang="{code}" href="{href}">'
                for code, href in alternates
            ),
            "json_ld": json_ld(graph),
            "home": page_url(lang, "index", default_lang),
            "nav": "".join(nav),
            "lang_links": "".join(lang_links),
            "content": content,
        }
        rendered = prefix_root_links(fill(layout, values, "site/layout.html"), root)
        target = out_dir / path.lstrip("/") / "index.html"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8")
        written.append(path)
        links = "".join(
            f'\n    <xhtml:link rel="alternate" hreflang="{code}" href="{href}"/>'
            for code, href in alternates
        )
        sitemap.append(
            f"  <url>\n    <loc>{url}</loc>{links}\n"
            f"    <lastmod>{meta['updated']}</lastmod>\n  </url>\n"
        )

    (out_dir / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" '
        'xmlns:xhtml="http://www.w3.org/1999/xhtml">\n' + "".join(sitemap) + "</urlset>\n",
        encoding="utf-8",
    )
    (out_dir / "robots.txt").write_text(
        f"User-agent: *\nAllow: /\n\nSitemap: {base}/sitemap.xml\n", encoding="utf-8"
    )
    for name in ("llms.txt", "404.html"):
        text = fill((site_dir / name).read_text(encoding="utf-8"), common, f"site/{name}")
        if name.endswith(".html"):
            text = prefix_root_links(text, root)
        (out_dir / name).write_text(text, encoding="utf-8")
    return written
