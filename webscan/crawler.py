"""Same-domain HTML crawler.

Parsing uses ``beautifulsoup4`` (with the stdlib ``html.parser`` backend) so we
get robust handling of malformed markup, ``<base href>``, ``<textarea>`` and
``<select>/<option>`` without pulling in a headless browser. The crawler is
deliberately small: it follows ``<a>`` links and collects ``<form>`` inputs,
staying inside the authorized scope and the configured depth/page limits.
"""

from __future__ import annotations

from collections import deque
from urllib.parse import urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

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
# Input types that are fixed submission fields (sent but never mutated).
FIXED_INPUT_TYPES = {"submit", "reset", "button", "image"}
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _parse_html(body: str, source_url: str) -> tuple[list[str], list[Form]]:
    """Extract links and forms from an HTML document."""
    soup = BeautifulSoup(body, "html.parser")

    # Honour <base href> for relative link resolution.
    base = source_url
    base_tag = soup.find("base", href=True)
    if base_tag is not None:
        base = urljoin(source_url, base_tag["href"])

    links = [a["href"] for a in soup.find_all("a", href=True)]

    forms: list[Form] = []
    for form_tag in soup.find_all("form"):
        action = form_tag.get("action", "")
        method = (form_tag.get("method") or "get").upper()
        fields: dict[str, str] = {}
        hidden: dict[str, str] = {}
        fixed: dict[str, str] = {}
        files: list[str] = []

        for inp in form_tag.find_all("input"):
            name = inp.get("name")
            if not name:
                continue
            itype = (inp.get("type") or "text").lower()
            value = inp.get("value", "")
            if itype in FIXED_INPUT_TYPES:
                fixed[name] = value
            elif itype == "file":
                files.append(name)
            elif itype == "hidden":
                hidden[name] = value
            elif itype in ("radio", "checkbox"):
                # Only the checked option of a radio/checkbox group is active.
                if inp.has_attr("checked"):
                    fields[name] = value
            else:
                fields[name] = value

        for textarea in form_tag.find_all("textarea"):
            name = textarea.get("name")
            if not name:
                continue
            fields[name] = textarea.get_text() or textarea.get("value", "")

        for select in form_tag.find_all("select"):
            name = select.get("name")
            if not name:
                continue
            option = select.find("option", selected=True) or select.find("option")
            if option is None:
                fields[name] = ""
                continue
            value = option.get("value")
            if value is None:
                value = option.get_text(strip=True)
            fields[name] = value

        forms.append(
            Form(
                action=action,
                method=method,
                fields=fields,
                hidden=hidden,
                fixed=fixed,
                files=files,
                source_url=source_url,
            )
        )
    return links, forms


def _normalize(url: str, base_url: str) -> str:
    """Normalize a URL: resolve against base, strip fragment, lowercase host,
    and drop the default port so ``http://h/`` == ``http://h:80/``."""
    absolute = urljoin(base_url, url)
    parts = urlsplit(absolute)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if port == _DEFAULT_PORTS.get(scheme):
        port = None
    netloc = host if port is None else f"{host}:{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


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
    """Breadth-first crawl of the authorized scope.

    On :class:`RequestLimitReached` the crawl stops immediately (``break``,
    never ``continue``) and returns the pages seen so far. The caller detects
    the exhausted budget via ``http.limit_reached`` and reports the scan as
    canceled rather than silently treating the partial crawl as complete.
    """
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
            response = http.request(
                RequestSpec(method="GET", url=normalized), follow_redirects=True
            )
        except HttpError:
            continue  # one dead link must not kill the crawl
        except RequestLimitReached:
            break  # stop immediately instead of spinning on the budget

        visited[normalized] = True
        final_url = _normalize(response.url, profile.base_url)
        if final_url != normalized:
            # The final URL after redirects is also "visited" so we do not
            # fetch the redirect target again from a later link.
            visited[final_url] = True

        links: list[str] = []
        forms: list[Form] = []
        if _is_html(response):
            try:
                parsed_links, parsed_forms = _parse_html(response.body, response.url)
            except Exception:
                parsed_links, parsed_forms = [], []  # malformed HTML must not kill the scan
            for href in parsed_links:
                abs_url = _normalize(href, response.url)
                if not is_allowed(abs_url, profile) or not _crawlable(abs_url):
                    continue
                links.append(abs_url)
                if abs_url not in visited:
                    queue.append((abs_url, depth + 1))
            for form in parsed_forms:
                action = _normalize(form.action, response.url)
                if is_allowed(action, profile):
                    form.action = action
                    form.source_url = response.url
                    forms.append(form)

        pages.append(Page(url=response.url, response=response, links=links, forms=forms))

    return pages
