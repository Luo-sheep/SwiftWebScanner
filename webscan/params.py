"""Build the list of injectable parameters from crawled pages."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .models import JsonPoint, Page, ParamPoint, TargetProfile, UploadPoint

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
                source_url=page.url,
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
                        source_url=form.source_url,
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
                        source_url=form.source_url,
                    )
                points[point.key()] = point

    return list(points.values())


def build_upload_points(pages: list[Page]) -> list[UploadPoint]:
    """Collect every ``<input type="file">`` field, de-duplicated by
    (method, url, field). Hidden/fixed fields are carried in ``base_form`` so a
    rebuilt upload request still submits CSRF tokens etc."""
    points: dict[tuple, UploadPoint] = {}

    for page in pages:
        for form in page.forms:
            if not form.files:
                continue
            action_query = _query_dict(form.action)
            action_url = _without_query(form.action)
            base_form = {**form.hidden, **form.fields, **form.fixed}
            for field in form.files:
                point = UploadPoint(
                    method=form.method,
                    url=action_url,
                    field=field,
                    base_form=dict(base_form),
                    source_url=form.source_url,
                )
                points[point.key()] = point

    return list(points.values())


def build_declared_upload_points(profile: TargetProfile) -> list[UploadPoint]:
    """Build upload points from ``profile.upload_endpoints`` (multipart API
    uploads that a SPA never exposes as an HTML form)."""
    points: dict[tuple, UploadPoint] = {}
    base = profile.base_url.rstrip("/")
    for ep in profile.upload_endpoints:
        method = str(ep.get("method", "POST")).upper()
        path = str(ep.get("path", "")).strip()
        field = str(ep.get("field", "file") or "file").strip()
        if not path or not field:
            continue
        if not path.startswith("/"):
            path = "/" + path
        point = UploadPoint(
            method=method,
            url=base + path,
            field=field,
            base_form={},
            source_url=str(ep.get("source_url", "") or ""),
        )
        points[point.key()] = point
    return list(points.values())


def build_json_points(profile: TargetProfile) -> list[JsonPoint]:
    """Build injectable JSON body points from ``profile.api_endpoints``.

    Each endpoint entry is ``{method, path, json, field[, source_url]}``; the
    ``field`` is the JSON key that active rules mutate. ``source_url`` (optional)
    is the endpoint a stored-value rule reads back after a write.
    """
    points: dict[tuple, JsonPoint] = {}
    base = profile.base_url.rstrip("/")
    for ep in profile.api_endpoints:
        method = str(ep.get("method", "GET")).upper()
        path = str(ep.get("path", "")).strip()
        field = str(ep.get("field", "") or "").strip()
        template = ep.get("json")
        if not path or not field or not isinstance(template, dict):
            continue
        if not path.startswith("/"):
            path = "/" + path
        url = base + path
        point = JsonPoint(
            method=method,
            url=url,
            param=field,
            json_template=dict(template),
            original_value=template.get(field, ""),
            source_url=str(ep.get("source_url", "") or ""),
        )
        points[point.key()] = point
    return list(points.values())
