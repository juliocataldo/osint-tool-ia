"""Markdown sanitizers for text that came from scraped pages or from the LLM.

Scraped content and model output are untrusted. A remote image in rendered
markdown is fetched by the analyst's browser, outside Tor, which leaks the
analyst's IP and the fact that a page was read. Strip images and HTML, and
only let http(s) links through.
"""
import re

_MD_IMG = re.compile(r"!\[[^\]]*\]\([^)]*\)|<img[^>]*>|<[^>]+>", re.IGNORECASE)
_HTTP_LINK = re.compile(r"^https?://[^\s)]+$")


def safe_md(text) -> str:
    return _MD_IMG.sub("[content removed]", str(text or ""))


def safe_link(title, link) -> str:
    title = re.sub(r"[\[\]()]", "", safe_md(title))[:200] or "Untitled"
    link = str(link or "")
    if not _HTTP_LINK.match(link):
        return title
    return f"[{title}]({link})"
