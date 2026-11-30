"""Download and import open-source blocklists (hosts or one-domain-per-line format)."""

from __future__ import annotations

import urllib.request
from collections.abc import Iterable

from xlocks.core import domains
from xlocks.core.store import Store

SOURCES = {
    # name: (url, smallest plausible number of entries)
    "adult": ("https://raw.githubusercontent.com/StevenBlack/hosts/master/"
              "alternates/porn-only/hosts", 10_000),
    "malware": ("https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts-online.txt", 1),
}
MAX_BYTES = 40_000_000
_SINKS = {"0.0.0.0", "127.0.0.1", "::", "::1"}


def parse(lines: Iterable[str]) -> set[str]:
    found: set[str] = set()
    for line in lines:
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2 and parts[0] in _SINKS:
            candidates = parts[1:]
        elif len(parts) == 1:
            candidates = parts
        else:
            continue
        for item in candidates:
            try:
                name = domains.normalize(item)
            except ValueError:
                continue
            if "." in name and not domains.is_ip(name) \
                    and name not in domains.PUBLIC_SUFFIXES \
                    and name not in domains.SHARED_PLATFORMS \
                    and not name.endswith((".localdomain", ".local")):
                found.add(name)
    return found


def download(url: str) -> set[str]:
    request = urllib.request.Request(url, headers={"User-Agent": "xlocks"})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("list is larger than expected")
    return parse(data.decode("utf-8", "replace").splitlines())


def update(store: Store, names: Iterable[str] | None = None) -> dict[str, int | str]:
    """Refresh lists. A failed or suspiciously small download keeps the previous copy."""
    results: dict[str, int | str] = {}
    for name in names or SOURCES:
        url, minimum = SOURCES[name]
        try:
            items = download(url)
            if len(items) < minimum:
                raise ValueError(f"only {len(items)} entries; keeping the old list")
            results[name] = store.replace_list(name, items)
        except (OSError, ValueError) as exc:
            results[name] = f"failed: {exc}"
    return results
