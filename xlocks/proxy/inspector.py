"""All proxy decisions, independent of mitmproxy so they can be tested directly."""

from __future__ import annotations

import asyncio
import logging
import sqlite3
import time
from dataclasses import dataclass
from urllib.parse import unquote_plus

from xlocks.classifier.engine import Engine
from xlocks.core import domains
from xlocks.core.config import Config
from xlocks.core.store import Store
from xlocks.proxy.extractor import PageSignals, extract

log = logging.getLogger("xlocks.proxy")

URL_MIN_LENGTH = 8
MIN_CACHEABLE_TEXT = 200  # do not whitelist a host based on a near-empty page
SAFE_CEILING = 0.30
DEGRADED_ALLOW_TTL = 300


@dataclass(frozen=True)
class Block:
    domain: str
    reason: str
    confidence: float


def _host(value: str) -> str | None:
    try:
        return domains.normalize(value)
    except ValueError:
        return None


def identify(scheme: str, target: str, header_host: str, sni: str | None,
             transparent: bool) -> tuple[str, bool] | None:
    """Work out which site a request really goes to.

    The Host header is chosen by the client. Returns (host, trusted), or None when it
    disagrees with the real destination. Verdicts are only stored when trusted.
    """
    claimed, real = _host(header_host), _host(target)
    if claimed is None or real is None:
        return None
    if scheme == "https" and sni:
        # mitmproxy verifies the server certificate against the SNI.
        name = _host(sni)
        if name is None or claimed != name:
            return None
        return name, transparent or domains.is_ip(real) or real == name
    if transparent:
        # Only the destination IP is known, so a Host name cannot be proven.
        return claimed, False
    return (real, not domains.is_ip(real)) if claimed == real else None


class Inspector:
    def __init__(self, config: Config, store: Store, engine: Engine | None = None) -> None:
        self.config = config
        self.store = store
        self.engine = engine or Engine(config)
        self._slots = asyncio.Semaphore(4)

    def _remember(self, *entry) -> bool:
        """A storage failure must never turn a block into a pass."""
        try:
            self.store.remember(*entry)
        except sqlite3.Error:
            log.exception("could not store verdict")
            return False
        return True

    def should_intercept(self, sni: str | None) -> bool:
        """Decrypt only when there is something to do; otherwise pass TLS through untouched."""
        host = _host(sni) if sni else None
        if host is None or self.store.mode() != "ON":
            return False
        return self.store.decide(host).action in {"UNKNOWN", "BLOCK"}

    def check_request(self, raw_host: str, client: str = "") -> Block | None:
        host = _host(raw_host)
        if host is None or self.store.mode() != "ON":
            return None
        decision = self.store.decide(host)
        if decision.action != "BLOCK":
            return None
        self.store.log_event("proxy", host, "BLOCK", reason=decision.reason,
                             confidence=decision.confidence, client=client)
        return Block(host, decision.reason, decision.confidence)

    def check_url(self, raw_host: str, path_query: str, client: str = "") -> Block | None:
        """Best-effort look at the request path and query before anything is fetched.

        Only explicit words count (two or more strong terms). Opaque IDs, hashes and short
        paths carry no words and pass. Blocks this request only; nothing is learned from a URL.
        """
        host = _host(raw_host)
        if host is None or self.store.mode() != "ON":
            return None
        if self.store.decide(host).action != "UNKNOWN":
            return None
        text = unquote_plus(path_query)[:300]
        if len(text) < URL_MIN_LENGTH:
            return None
        # The words are scored like a page title, because a URL is all we have at this point.
        verdict = self.engine.heuristic.classify(PageSignals(domain=host, title=text))
        if not (verdict.is_nsfw and verdict.confidence >= self.store.threshold()):
            return None
        reason = f"URL words: {verdict.reason}"
        self.store.log_event("url", host, "BLOCK", reason=reason,
                             confidence=verdict.confidence, client=client)
        return Block(host, reason, verdict.confidence)

    def wants_response(self, raw_host: str, method: str, status: int,
                       content_type: str, fetch_dest: str = "") -> bool:
        host = _host(raw_host)
        if host is None or self.store.mode() != "ON" or method != "GET":
            return False
        if not 200 <= status < 300:
            return False
        if content_type.split(";")[0].strip().lower() not in {"text/html", "application/xhtml+xml"}:
            return False
        # Only top-level pages: an ad iframe or XHR fragment must not condemn a domain.
        if fetch_dest and fetch_dest != "document":
            return False
        return self.store.decide(host).action == "UNKNOWN"

    async def inspect(self, raw_host: str, path: str, html: str,
                      client: str = "", status: int = 200,
                      trusted: bool = True) -> Block | None:
        host = _host(raw_host)
        if host is None:
            return None
        started = time.perf_counter()
        threshold, backend = self.store.threshold(), self.store.backend()
        page = extract(html, host, path)
        async with self._slots:
            verdict = await asyncio.to_thread(self.engine.classify, page, backend, threshold)
        latency = (time.perf_counter() - started) * 1000
        # Settings may have changed while a slow model was thinking.
        if self.store.mode() != "ON" or self.store.decide(host).action in {"ALLOW", "BYPASS"}:
            return None
        reason = f"{verdict.backend}: {verdict.reason}"

        if verdict.is_nsfw and verdict.confidence >= threshold:
            learned = domains.learnable_domain(host, self.config.learn_scope) if trusted else None
            if learned and self._remember(learned, "BLOCK", verdict.confidence, reason,
                                          self.config.block_ttl):
                scope = f"blocked domain {learned}"
            else:
                scope = "blocked this page only"
            self.store.log_event("ai", host, "BLOCK", reason=f"{reason}; {scope}",
                                 confidence=verdict.confidence, latency_ms=latency,
                                 client=client)
            return Block(host, reason, verdict.confidence)

        # The two backends report confidence differently: the LLM's is "how sure of is_nsfw".
        clearly_safe = not verdict.is_nsfw and (
            verdict.backend != "heuristic" or verdict.confidence < SAFE_CEILING)
        if (trusted and clearly_safe and status == 200 and len(page.text) >= MIN_CACHEABLE_TEXT
                and not domains.is_shared_platform(host)):
            ttl = DEGRADED_ALLOW_TTL if verdict.degraded else self.config.allow_ttl
            self._remember(host, "ALLOW", verdict.confidence, reason, ttl)
        self.store.log_event("ai", host, "ALLOW", reason=reason, latency_ms=latency,
                             confidence=verdict.confidence, client=client)
        return None
