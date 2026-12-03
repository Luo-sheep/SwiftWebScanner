"""Build the list of injectable parameters from crawled pages."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .models import Page, ParamPoint

SKIP_PARAM_NAMES = {"submit", "reset", "button", "cancel", "logout", "action"}


def _without_query(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _query_dict(url: str) -> dict[str, str]:
    return {k: v for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)}


def build_param_points(pages: list[Page]) -> list[ParamPoint]:
    """Collect every injectable parameter, de-duplicated by (method, url,
    location, param). Hidden and fixed (submit) form fields are carried in
    base_form/base_query but are never returned as injectable points."""
    points: dict[tuple, ParamPoint] = {}

    for page in pages:
        query = _query_dict(page.url)
        base_no_query = _without_query(page.url)
        for name, value in query.items():
            if not name or name.lower() in SKIP_PARAM_NAMES:
                continue
            point = ParamPoint(
                method="GET",
                url=base_no_query,
                param=name,
                location="query",
                base_query=dict(query),
                base_form={},
                original_value=value,
            )
            points[point.key()] = point

        for form in page.forms:
            action_query = _query_dict(form.action)
            action_url = _without_query(form.action)
            # ``fixed`` (submit/reset/button) fields are sent with every
            # rebuilt request but are never returned as injectable points.
            all_fields = {**form.hidden, **form.fields, **form.fixed}
            for name, value in form.fields.items():
                if not name or name.lower() in SKIP_PARAM_NAMES:
                    continue
                if form.method == "POST":
                    point = ParamPoint(
                        method="POST",
                        url=action_url,
                        param=name,
                        location="form",
                        base_query=dict(action_query),
                        base_form=dict(all_fields),
                        original_value=value,
                    )
                else:
                    point = ParamPoint(
                        method="GET",
                        url=action_url,
                        param=name,
                        location="query",
                        base_query={**action_query, **all_fields},
                        base_form={},
                        original_value=value,
                    )
                points[point.key()] = point

    return list(points.values())
