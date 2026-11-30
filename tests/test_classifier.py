import json
from pathlib import Path

import pytest

from xlocks.classifier.engine import Engine
from xlocks.classifier.heuristic import HeuristicClassifier
from xlocks.classifier.ollama import ClassifierError, OllamaClassifier, parse_verdict
from xlocks.proxy.extractor import MAX_TEXT, PageSignals, extract

EXAMPLES = Path(__file__).parents[1] / "examples"


def judge(file, host="site.test"):
    return HeuristicClassifier().classify(extract((EXAMPLES / file).read_text(), host))


def test_examples():
    assert judge("adult-keywords.html").confidence >= 0.8
    assert judge("safe.html").confidence < 0.3
    assert judge("health-education.html").confidence < 0.8


@pytest.mark.parametrize("html", [
    "<title>University of Essex - Sussex campus</title>",
    "<title>Biology: sex chromosomes</title>",
    "<title>Sexy new car, hardcore gaming, amateur radio</title>",
    "<title>One porn mention</title>",
])
def test_ordinary_pages_stay_below_default_threshold(html):
    assert HeuristicClassifier().classify(extract(html, "essex-news.test")).confidence < 0.8


@pytest.mark.parametrize("title", ["Vidéos de sexe - porno gratuit", "افلام سكس اباحية"])
def test_french_and_arabic(title):
    page = extract(f"<title>{title}</title>", "site.test")
    assert HeuristicClassifier().classify(page).confidence >= 0.8


def test_self_rating_label():
    page = extract('<meta name="rating" content="RTA-5042-1996-1400-1577-RTA">', "a.test")
    assert HeuristicClassifier().classify(page).confidence == 0.98


def test_extractor_skips_scripts_and_is_bounded():
    html = ('<title>T</title><meta property="og:title" content="OG"><script>porn()</script>'
            '<style>.xxx{}</style><img src="/a.jpg" alt="cat">' + "<p>word</p>" * 5000)
    page = extract(html, "a.test", "/p?secret=1")
    assert page.title == "T" and page.opengraph == {"og:title": "OG"}
    assert page.image_alts == ["cat"] and page.image_urls == ["/a.jpg"]
    assert "porn" not in page.text and len(page.text) <= MAX_TEXT
    assert page.path == "/p"


GOOD = {"is_nsfw": True, "confidence": 0.93, "category": "adult", "reason": "explicit"}


def test_llm_json_parsing():
    assert parse_verdict(json.dumps(GOOD)).confidence == 0.93


@pytest.mark.parametrize("raw", [
    "not json", "[]", "null", json.dumps({**GOOD, "is_nsfw": "true"}),
    json.dumps({**GOOD, "confidence": 7}), json.dumps({**GOOD, "confidence": True}),
    json.dumps({**GOOD, "category": "banana"}), json.dumps({**GOOD, "extra": 1}),
    '{"is_nsfw": true, "confidence": NaN, "category": "adult", "reason": "x"}',
    "```json\n" + json.dumps(GOOD) + "\n```",
])
def test_llm_json_rejected(raw):
    with pytest.raises(ClassifierError):
        parse_verdict(raw)


class BrokenLLM:
    def classify(self, page):
        raise ClassifierError("offline")


def test_fallback_when_ollama_is_down(config):
    result = Engine(config, BrokenLLM()).classify(PageSignals("a.test"), "ollama", 0.8)
    assert result.degraded and result.backend == "heuristic"


def test_unreachable_ollama_raises_classifier_error():
    with pytest.raises(ClassifierError):
        OllamaClassifier("http://127.0.0.1:9", "m", 1).classify(PageSignals("a.test"))


def test_llm_cannot_unblock_an_obvious_hit(config):
    class Gullible:
        def classify(self, page):
            raise AssertionError("must not be consulted")

    page = extract((EXAMPLES / "adult-keywords.html").read_text(), "a.test")
    assert Engine(config, Gullible()).classify(page, "ollama", 0.8).is_nsfw
