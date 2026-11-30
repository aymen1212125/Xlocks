"""Pull compact classification signals out of an HTML page."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

MAX_HTML_CHARS = 600_000
MAX_TEXT = 1500
MAX_IMAGES = 30
_SKIP = {"script", "style", "noscript", "template", "svg"}


@dataclass
class PageSignals:
    domain: str
    path: str = "/"
    title: str = ""
    description: str = ""
    keywords: str = ""
    rating: str = ""
    opengraph: dict[str, str] = field(default_factory=dict)
    text: str = ""
    image_alts: list[str] = field(default_factory=list)
    image_urls: list[str] = field(default_factory=list)


class _Extractor(HTMLParser):
    def __init__(self, signals: PageSignals) -> None:
        super().__init__(convert_charrefs=True)
        self.signals = signals
        self.skip: str | None = None
        self.in_title = False
        self.title: list[str] = []
        self.chunks: list[str] = []
        self.length = 0

    def handle_starttag(self, tag, attrs):
        if self.skip:
            return
        values = {k: (v or "") for k, v in attrs}
        if tag in _SKIP:
            self.skip = tag
        elif tag == "title":
            self.in_title = True
        elif tag == "meta":
            self._meta(values)
        elif tag == "img":
            if (alt := values.get("alt", "").strip()) and len(self.signals.image_alts) < MAX_IMAGES:
                self.signals.image_alts.append(alt[:120])
            source = values.get("src", "").strip()
            if source and not source.startswith("data:") \
                    and len(self.signals.image_urls) < MAX_IMAGES:
                self.signals.image_urls.append(source[:200])

    def _meta(self, values):
        name = values.get("name", "").lower()
        prop = values.get("property", "").lower()
        content = values.get("content", "").strip()[:500]
        if name in {"description", "keywords", "rating"}:
            setattr(self.signals, name, content)
        elif values.get("http-equiv", "").lower() == "rating":
            self.signals.rating = content
        elif prop.startswith("og:") and len(self.signals.opengraph) < 12:
            self.signals.opengraph[prop[:40]] = content

    def handle_endtag(self, tag):
        if tag == self.skip:
            self.skip = None
        elif tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.skip:
            return
        if self.in_title:
            self.title.append(data)
        elif self.length < MAX_TEXT and (clean := " ".join(data.split())):
            self.chunks.append(clean)
            self.length += len(clean) + 1


def extract(html: str, domain: str, path: str = "/") -> PageSignals:
    signals = PageSignals(domain=domain, path=path.split("?", 1)[0][:300])
    parser = _Extractor(signals)
    try:
        parser.feed(html[:MAX_HTML_CHARS])
        parser.close()
    except (AssertionError, ValueError):
        pass  # malformed markup: keep what was parsed
    signals.title = re.sub(r"\s+", " ", "".join(parser.title)).strip()[:300]
    signals.text = " ".join(parser.chunks)[:MAX_TEXT]
    return signals
