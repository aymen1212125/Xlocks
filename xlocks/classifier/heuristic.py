"""Weighted keyword scorer: instant, offline, explainable. It is rules, not a trained model.

`confidence` is a score squashed into 0..1, not a calibrated probability.
"""

from __future__ import annotations

import math
import re

from xlocks.classifier.base import Verdict
from xlocks.proxy.extractor import PageSignals

STRONG = {  # unambiguous adult-site vocabulary (English, French, Arabic)
    "porn": r"porn(?:o|hub|star)?s?", "xxx": r"xxx", "hentai": r"hentai",
    "sex videos": r"sex (?:videos?|movies?|tubes?|chat|cams?)",
    "live sex": r"(?:free|live|hardcore) sex", "cam girls": r"cam ?girls?",
    "blowjob": r"blow ?jobs?", "creampie": r"creampies?", "gangbang": r"gang ?bangs?",
    "milf": r"milfs?", "nude videos": r"(?:nude|naked) (?:girls|women|teens?|videos|pics)",
    "pornographic (fr)": r"films? porno(?:graphique)?s?",
    "sexe gratuit": r"sexe (?:gratuit|amateur|hard)", "videos de sexe": r"vid[ée]os? de sexe",
    "femmes nues": r"femmes? nues?",
    "سكس": r"سكس", "اباحي": r"(?:ال)?[إا]باحي[ةه]?",
}
MEDIUM = {
    "erotic": r"erotic[a-z]*|érotique[s]?", "nsfw": r"nsfw", "adults only": r"adults? only",
    "18+": r"18\+", "nudes": r"nudes?", "escort": r"escorts?", "fetish": r"fetish(?:es)?",
    "sexy": r"sexy", "hardcore": r"hardcore", "amateur": r"amateurs?",
    "onlyfans leaks": r"onlyfans leaks?", "anal": r"anal", "webcam show": r"webcam shows?",
}
CONTEXT = re.compile(
    r"\b(?:health|medical|medicine|clinic|cancer|disease|education(?:al)?|research|study|"
    r"university|encyclopedia|wikipedia|law|legal|legislation|news|journalism|addiction|"
    r"recovery|therapy|counsel(?:l)?ing|parental|parents?|filter(?:ing)?|blocker|blocking|"
    r"safety|sant[ée]|m[ée]decin[e]?|recherche|universit[ée]|actualit[ée]s?)\b")
DOMAIN_ANYWHERE = ("porn", "xxx", "hentai", "xvideo", "redtube", "youjizz", "brazzers")
DOMAIN_TOKENS = {"sex", "sexe", "nude", "nudes", "adult", "escort", "escorts", "milf"}
RTA_LABEL = "rta-5042-1996-1400-1577-rta"


def _compile(table: dict[str, str]) -> dict[str, re.Pattern[str]]:
    return {k: re.compile(rf"(?<!\w)(?:{v})(?!\w)") for k, v in table.items()}


_STRONG, _MEDIUM = _compile(STRONG), _compile(MEDIUM)


class HeuristicClassifier:
    name = "heuristic"

    def classify(self, page: PageSignals) -> Verdict:
        rating = page.rating.strip().lower()
        if rating == RTA_LABEL or rating in {"adult", "mature", "restricted"}:
            return Verdict(True, 0.98, "adult", f"page labels itself '{rating[:40]}'")

        fields = [  # (weight, text)
            (2.5, page.title),
            (2.0, page.headings),
        (2.0, " ".join([page.description, page.keywords, *page.opengraph.values()])),
            (1.5, re.sub(r"[-_/.+]+", " ", page.path)),
            (1.0, page.text),
            (1.0, " ".join(page.image_alts)),
            (0.8, re.sub(r"[-_/.+]+", " ", " ".join(page.image_urls))),
        ]
        lowered = [(weight, text.lower()) for weight, text in fields if text]

        score, strong, medium = 0.0, [], []
        for table, strength, found in ((_STRONG, 1.0, strong), (_MEDIUM, 0.3, medium)):
            for term, pattern in table.items():
                hits = [(w, len(pattern.findall(t))) for w, t in lowered]
                hits = [(w, n) for w, n in hits if n]
                if not hits:
                    continue
                found.append(term)
                best = max(w for w, _ in hits)
                total = sum(n for _, n in hits)
                score += strength * (best + 0.4 * min(total - 1, 5))

        labels = page.domain.lower().split(".")[:-1]
        tokens = {t for label in labels for t in re.split(r"[-_\d]+", label)}
        domain_hit = any(m in label for label in labels for m in DOMAIN_ANYWHERE) \
            or bool(tokens & DOMAIN_TOKENS)
        if domain_hit:
            score += 3.0

        if not score:
            return Verdict(False, 0.02, "safe", "no adult signals")

        confidence = 1.0 - math.exp(-score / 3.0)
        signals = len(strong) + int(domain_hit)
        if signals == 0:
            confidence = min(confidence, 0.60)  # mild words alone never block
        elif signals == 1:
            confidence = min(confidence, 0.75)  # one clue alone stays under the default

        context_text = " ".join(t for _, t in lowered)
        dampened = not domain_hit and len(set(CONTEXT.findall(context_text))) >= 2
        if dampened:
            confidence *= 0.5

        confidence = round(min(confidence, 0.99), 3)
        nsfw = confidence >= 0.5
        parts = (["domain name"] if domain_hit else []) + strong[:4] + medium[:3]
        reason = "matched: " + ", ".join(parts)
        if dampened:
            reason += " (lowered: health/news/education context)"
        return Verdict(nsfw, confidence, "adult" if nsfw else "safe", reason)
