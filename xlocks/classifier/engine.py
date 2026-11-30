"""Backend selection with safe fallback."""

from __future__ import annotations

import logging
from dataclasses import replace

from xlocks.classifier.base import Verdict
from xlocks.classifier.heuristic import HeuristicClassifier
from xlocks.classifier.ollama import ClassifierError, OllamaClassifier
from xlocks.core.config import Config
from xlocks.proxy.extractor import PageSignals

log = logging.getLogger("xlocks.classifier")


class Engine:
    def __init__(self, config: Config, llm: OllamaClassifier | None = None) -> None:
        self.heuristic = HeuristicClassifier()
        self.llm = llm or OllamaClassifier(
            config.ollama_url, config.ollama_model, config.ollama_timeout)

    def classify(self, page: PageSignals, backend: str, threshold: float) -> Verdict:
        baseline = self.heuristic.classify(page)
        if backend != "ollama":
            return baseline
        # An obvious hit is final, so text injected into a page cannot talk the LLM out of it.
        if baseline.is_nsfw and baseline.confidence >= threshold:
            return baseline
        try:
            return self.llm.classify(page)
        except ClassifierError as exc:
            log.warning("falling back to heuristic: %s", exc)
            return replace(baseline, degraded=True)
