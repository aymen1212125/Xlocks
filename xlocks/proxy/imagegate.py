"""Check images as they pass through the proxy and hide the ones that look explicit."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from collections import OrderedDict, deque
from urllib.parse import urlsplit

from xlocks.core import domains
from xlocks.core.config import Config
from xlocks.core.store import Store
from xlocks.scanner.images import ImageClassifier

log = logging.getLogger("xlocks.proxy.images")

MIN_BYTES = 4096        # icons and tracking pixels say nothing
WINDOW = 600            # seconds over which one page's images are counted
CACHE_SIZE = 2000
SKIP_TYPES = ("image/svg", "image/x-icon", "image/vnd.microsoft.icon")

PLACEHOLDER = (b'<svg xmlns="http://www.w3.org/2000/svg" width="320" height="200">'
               b'<rect width="100%" height="100%" fill="#222"/><text x="50%" y="50%" fill="#ddd" '
               b'font-family="sans-serif" font-size="16" text-anchor="middle">'
               b'Image hidden by Xlocks</text></svg>')


class ImageGate:
    def __init__(self, config: Config, store: Store, classifier: ImageClassifier) -> None:
        self.config, self.store, self.classifier = config, store, classifier
        self._slots = asyncio.Semaphore(2)
        self._cache: OrderedDict[str, float | None] = OrderedDict()
        self._seen: dict[str, deque[tuple[float, float]]] = {}

    def wants(self, host: str, referer: str, content_type: str, length: int | None) -> str | None:
        """The page this image belongs to, if the image should be examined; otherwise None."""
        if self.store.mode() != "ON" or not content_type.lower().startswith("image/") \
                or content_type.lower().startswith(SKIP_TYPES):
            return None
        if length is not None and not MIN_BYTES <= length <= self.config.scan_max_image_bytes:
            return None
        try:
            page = domains.normalize(urlsplit(referer).hostname or host) if referer \
                else domains.normalize(host)
        except ValueError:
            return None
        # Pages already judged safe (or never inspected) are left alone.
        return page if self.store.decide(page).action == "UNKNOWN" else None

    async def inspect(self, page: str, url: str, body: bytes, client: str = "") -> bool:
        """Score one image. Returns True if it must be replaced by the placeholder."""
        if not MIN_BYTES <= len(body) <= self.config.scan_max_image_bytes:
            return False
        key = hashlib.sha256(body[:65536] + url.encode()).hexdigest()
        if key in self._cache:
            score = self._cache[key]
            self._cache.move_to_end(key)
        else:
            try:
                async with self._slots:
                    score = (await asyncio.to_thread(self.classifier.score, [body]))[0]
            except Exception:
                log.exception("image classifier failed; image passed through")
                return False
            self._cache[key] = score
            if len(self._cache) > CACHE_SIZE:
                self._cache.popitem(last=False)
        if score is None:
            return False
        threshold = self.store.threshold()
        seen = self._seen.setdefault(page, deque(maxlen=200))
        now = time.time()
        seen.append((now, score))
        recent = [s for t, s in seen if now - t < WINDOW]
        flagged = [s for s in recent if s >= threshold]
        if score < threshold:
            return False
        self.store.log_event("image", page, "BLOCK", confidence=score, client=client,
                             reason=f"image scored {score:.0%} "
                                    f"({len(flagged)} of {len(recent)} images flagged)")
        mean = sum(flagged) / len(flagged)
        if (len(flagged) >= 3 and len(flagged) / len(recent) >= 0.25) or (
                len(flagged) >= 2 and mean >= 0.95):
            self._learn(page, mean, f"{len(flagged)} of {len(recent)} images flagged "
                                    f"(avg {mean:.0%})")
        return True

    def _learn(self, page: str, confidence: float, reason: str) -> None:
        learned = domains.learnable_domain(page, self.config.learn_scope)
        if learned is None:
            return  # shared platform or IP address: hide images, never block the whole site
        try:
            self.store.remember(learned, "BLOCK", confidence, f"images: {reason}",
                                self.config.block_ttl)
        except Exception:
            log.exception("could not store image verdict")
