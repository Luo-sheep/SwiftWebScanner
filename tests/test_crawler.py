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


def test_crawler_respects_depth(base_url, profile):
    profile.max_depth = 0
    http = HttpClient(profile)
    pages = crawl(http, profile)
    # depth 0 only fetches the root page
    assert len(pages) == 1
