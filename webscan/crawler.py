"""Same-domain HTML crawler.

Parsing uses the standard library ``html.parser`` so the tool has no HTML
dependency beyond ``requests``. The crawler is deliberately small: it follows
``<a>`` links and collects ``<form>`` inputs, staying inside the authorized
scope and the configured depth/page limits.
"""

from __future__ import annotations

from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

from .http import HttpClient, HttpError, RequestLimitReached
from .models import Form, Page, RequestSpec, TargetProfile
from .scope import is_allowed

STATIC_EXT = {
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff",
    ".woff2", ".ttf", ".eot", ".pdf", ".zip", ".tar", ".gz", ".mp4", ".webp",
    ".bmp", ".map",
}
SKIP_SUBSTR = ("logout", "logoff", "signout", "sign-out", "delete", "remove")
SKIP_SCHEMES = {"mailto:", "javascript:", "tel:", "data:"}


class _LinkFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[Form] = []
        self._form: dict | None = None
        self._in_form = False
        self._textarea_name: str | None = None
        self._textarea_buf: list[str] = []
        self._in_select = False
        self._select_name: str | None = None
        self._select_value = ""

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a":
            href = a.get("href")
            if href:
                self.links.append(href)
        elif tag == "form":
            self._form = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "get").upper(),
                "fields": {},
                "hidden": {},
            }
            self._in_form = True
        elif self._in_form and tag == "input":
            name = a.get("name")
            if not name:
                return
            itype = (a.get("type") or "text").lower()
            if itype in ("submit", "reset", "button", "image", "file"):
                return
            value = a.get("value", "")
            if itype == "hidden":
                self._form["hidden"][name] = value
            else:
                self._form["fields"][name] = value
        elif self._in_form and tag == "textarea":
            self._textarea_name = a.get("name")
            self._textarea_buf = []
        elif self._in_form and tag == "select":
            self._select_name = a.get("name")
            self._in_select = True
            self._select_value = ""
        elif self._in_select and tag == "option":
            if self._select_value == "":
                self._select_value = a.get("value", "")

    def handle_data(self, data):
        if self._textarea_name is not None:
            self._textarea_buf.append(data)
        elif self._in_select and self._select_value == "":
            stripped = data.strip()
            if stripped:
                self._select_value = stripped

    def handle_endtag(self, tag):
        if tag == "form":
            if self._form is not None:
                self.forms.append(
                    Form(
                        action=self._form["action"],
                        method=self._form["method"],
                        fields=dict(self._form["fields"]),
                        hidden=dict(self._form["hidden"]),
                        source_url="",
                    )
                )
            self._form = None
            self._in_form = False
        elif tag == "textarea":
            if self._form is not None and self._textarea_name:
                self._form["fields"][self._textarea_name] = "".join(
                    self._textarea_buf
                )
            self._textarea_name = None
            self._textarea_buf = []
        elif tag == "select":
            if self._form is not None and self._select_name:
                self._form["fields"][self._select_name] = self._select_value
            self._in_select = False
            self._select_name = None
            self._select_value = ""


def _normalize(url: str, base_url: str) -> str:
    absolute = urljoin(base_url, url)
    parts = urlsplit(absolute)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def _crawlable(url: str) -> bool:
    lowered = url.lower()
    if any(lowered.startswith(s) for s in SKIP_SCHEMES):
        return False
    path = urlsplit(url).path.lower()
    if path.endswith(tuple(STATIC_EXT)):
        return False
    if any(s in lowered for s in SKIP_SUBSTR):
        return False
    return True


def _is_html(response) -> bool:
    ctype = response.headers.get("content-type", "")
    return "html" in ctype or (not ctype and response.body.lstrip().startswith("<"))


def crawl(http: HttpClient, profile: TargetProfile) -> list[Page]:
    """Breadth-first crawl of the authorized scope."""
    visited: dict[str, bool] = {}
    queue: deque[tuple[str, int]] = deque([(profile.base_url, 0)])
    pages: list[Page] = []

    while queue and len(visited) < profile.max_pages:
        url, depth = queue.popleft()
        normalized = _normalize(url, profile.base_url)
        if normalized in visited:
            continue
        if depth > profile.max_depth:
            continue
        if not is_allowed(normalized, profile):
            continue

        try:
            response = http.request(RequestSpec(method="GET", url=normalized), follow_redirects=True)
        except (HttpError, RequestLimitReached):
            continue

        visited[normalized] = True

        links: list[str] = []
        forms: list[Form] = []
        if _is_html(response):
            parser = _LinkFormParser()
            try:
                parser.feed(response.body)
            except Exception:
                pass  # malformed HTML must not kill the scan
            for href in parser.links:
                abs_url = _normalize(href, response.url)
                if not is_allowed(abs_url, profile) or not _crawlable(abs_url):
                    continue
                links.append(abs_url)
                if abs_url not in visited:
                    queue.append((abs_url, depth + 1))
            for form in parser.forms:
                action = _normalize(form.action, response.url)
                if is_allowed(action, profile):
                    form.action = action
                    form.source_url = response.url
                    forms.append(form)

        pages.append(Page(url=response.url, response=response, links=links, forms=forms))

    return pages
