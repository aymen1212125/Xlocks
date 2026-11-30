from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Verdict:
    is_nsfw: bool
    confidence: float  # confidence that the page is NSFW or malicious, 0..1
    category: str
    reason: str
    backend: str = "heuristic"
    degraded: bool = False  # the selected backend failed and the fallback answered
