from webscan.crawler import crawl
from webscan.http import HttpClient


def test_crawler_discovers_pages_and_form(base_url, profile):
    http = HttpClient(profile)
    pages = crawl(http, profile)

    urls = {p.url for p in pages}
    assert any("sqli_bool" in u for u in urls)
    assert any("/xss" in u for u in urls)
    assert any("/safe" in u for u in urls)

    # external link must never be followed
    assert all("evil.example" not in u for u in urls)

    # a form was collected on the root page
    assert any(page.forms for page in pages)


def test_crawler_retains_named_submit_field(base_url, profile):
    http = HttpClient(profile)
    pages = crawl(http, profile)
    root = next(p for p in pages if p.url.rstrip("/") == base_url.rstrip("/"))
    form = next(f for f in root.forms if f.action.endswith("/sqli_bool"))
    # the named submit button is kept as a fixed field, not dropped
    assert "Submit" in form.fixed


def test_crawler_respects_depth(base_url, profile):
    profile.max_depth = 0
    http = HttpClient(profile)
    pages = crawl(http, profile)
    # depth 0 only fetches the root page
    assert len(pages) == 1


def test_crawler_stops_on_budget_exhaustion(base_url, profile):
    profile.max_requests = 1
    http = HttpClient(profile)
    pages = crawl(http, profile)
    # the first (root) request succeeded, then the budget stopped the crawl
    assert len(pages) == 1
    assert http.limit_reached is True
