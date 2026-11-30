from __future__ import annotations

from html import escape

_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Blocked by Xlocks</title>
<style>body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#101418;
color:#e8edf2;font:16px/1.5 system-ui,sans-serif}}main{{max-width:32rem;padding:2rem}}
h1{{color:#ff6b5e}}code{{word-break:break-all}}p{{color:#aab6c2}}</style></head>
<body><main><h1>Blocked by Xlocks</h1><p>Access to <code>{domain}</code> was blocked.</p>
<p>Reason: {reason}<br>Score: {confidence:.0%}</p>
<p>If this is a mistake, ask the network administrator to allow it.</p></main></body></html>"""

HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
}


def render(domain: str, reason: str, confidence: float) -> bytes:
    return _PAGE.format(domain=escape(domain), reason=escape(reason),
                        confidence=confidence).encode("utf-8")
