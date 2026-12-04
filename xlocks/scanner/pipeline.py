"""Fetch a site's front page and a few of its images, then judge them together."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from xlocks.classifier.base import Verdict
from xlocks.classifier.engine import Engine
from xlocks.core.config import Config
from xlocks.core.store import Store
from xlocks.proxy.extractor import extract
from xlocks.scanner.fetcher import FetchError, Fetcher
from xlocks.scanner.images import ImageClassifier

log = logging.getLogger("xlocks.scanner")
MIN_IMAGE_BYTES = 4096  # skips icons and tracking pixels
SKIP_EXTENSIONS = (".svg", ".ico")


@dataclass(frozen=True)
class ScanResult:
    block: bool
    confidence: float
    reason: str
    usable: bool = True  # False: nothing could be judged, so only remember briefly


def combine(text: Verdict, scores: list[float], threshold: float) -> tuple[bool, float, str]:
    """Text and images together. Returns (block, confidence, reason)."""
    flag, strong = threshold, max(threshold, 0.95)
    flagged = [s for s in scores if s >= flag]
    share = len(flagged) / len(scores) if scores else 0.0
    mean = sum(flagged) / len(flagged) if flagged else 0.0
    images = f"{len(flagged)} of {len(scores)} images flagged" if scores else "no images checked"

    if text.is_nsfw and text.confidence >= threshold:
        return True, text.confidence, f"{text.backend}: {text.reason}; {images}"
    if (len(flagged) >= 2 and share >= 0.25) or (
            len(flagged) == 1 and len(scores) <= 3 and flagged[0] >= strong):
        return True, mean, f"{images} (avg {mean:.0%}); text: {text.reason}"
    if text.is_nsfw and flagged:  # a weak text signal confirmed by a picture
        return True, max(text.confidence, mean), f"{images}; {text.backend}: {text.reason}"
    return False, text.confidence, f"{images}; {text.backend}: {text.reason}"


class SiteScanner:
    def __init__(self, config: Config, store: Store, fetcher: Fetcher, engine: Engine,
                 images: ImageClassifier | None) -> None:
        self.config, self.store, self.fetcher = config, store, fetcher
        self.engine, self.images = engine, images

    def _front_page(self, key: str):
        errors = []
        for url in (f"https://{key}/", f"https://www.{key}/", f"http://{key}/"):
            if url.startswith("https://www.") and key.startswith("www."):
                continue
            try:
                return self.fetcher.get(url, self.config.scan_max_page_bytes)
            except FetchError as exc:
                errors.append(str(exc))
        raise FetchError("; ".join(dict.fromkeys(errors)) or "unreachable")

    def scan_sync(self, key: str) -> ScanResult:
        """Blocking; run it in a thread."""
        try:
            page = self._front_page(key)
        except FetchError as exc:
            return ScanResult(False, 0.0, f"scan unavailable: {exc}", usable=False)
        if page.status >= 400:
            return ScanResult(False, 0.0, f"scan unavailable: HTTP {page.status}", usable=False)
        if "html" not in page.content_type.lower():
            return ScanResult(False, 0.0, "not a web page", usable=True)

        html = page.body.decode("utf-8", "replace")
        signals = extract(html, key, urlsplit(page.url).path or "/")
        threshold, backend = self.store.threshold(), self.store.backend()
        text = self.engine.classify(signals, backend, threshold)

        scores: list[float] = []
        if self.images is not None:
            candidates = list(signals.image_urls)
            if og := signals.opengraph.get("og:image"):
                candidates.insert(0, og)
            blobs = self._download_images(page.url, candidates)
            if blobs:
                try:
                    scores = [s for s in self.images.score(blobs) if s is not None]
                except Exception as exc:  # model missing or broken: text decides alone
                    log.warning("image classifier failed: %s", exc)
        block, confidence, reason = combine(text, scores, threshold)
        thin = len(signals.text) < 200 and not scores
        return ScanResult(block, confidence, reason, usable=block or not thin)

    def _download_images(self, base: str, candidates: list[str]) -> list[bytes]:
        blobs, seen = [], set()
        for candidate in candidates:
            url = urljoin(base, candidate)
            if url in seen or urlsplit(url).path.lower().endswith(SKIP_EXTENSIONS):
                continue
            seen.add(url)
            if len(blobs) >= self.config.scan_max_images or len(seen) > 3 * self.config.scan_max_images:
                break
            try:
                image = self.fetcher.get(url, self.config.scan_max_image_bytes, accept="image/*")
            except FetchError:
                continue
            if (image.status == 200 and not image.truncated and len(image.body) >= MIN_IMAGE_BYTES
                    and image.content_type.lower().startswith("image/")):
                blobs.append(image.body)
        return blobs
