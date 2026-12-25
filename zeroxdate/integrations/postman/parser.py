"""Postman collection/environment parsing (schema v2.0-v2.1, defensive).

Postman collections are JSON documents. This parser extracts requests
(methods, URLs, headers, bodies, auth) so 0xDATE can import them into the
endpoint inventory and run them through Newman. Environment values are kept
in memory only and are NEVER logged (they frequently contain secrets).
"""

from __future__ import annotations

from typing import Any, Optional
from urllib.parse import urlencode


def _url_to_string(url: Any) -> str:
    """Postman URLs are either strings or objects {raw, protocol, host[], path[], query[]}."""
    if isinstance(url, str):
        return url
    if isinstance(url, dict):
        raw = url.get("raw")
        if raw:
            return str(raw)
        protocol = url.get("protocol", "https")
        host = url.get("host") or []
        if isinstance(host, str):
            host = [host]
        path = url.get("path") or []
        if isinstance(path, str):
            path = [path]
        query = url.get("query") or []
        qs = ""
        if isinstance(query, list):
            pairs = []
            for q in query:
                if isinstance(q, dict):
                    pairs.append((str(q.get("key", "")), str(q.get("value", ""))))
            if pairs:
                qs = "?" + urlencode(pairs)
        return f"{protocol}://{ '.'.join(str(h) for h in host) }/{ '/'.join(str(p) for p in path) }".rstrip("/") + qs
    return ""


def _headers_to_dict(headers: Any) -> dict[str, str]:
    if isinstance(headers, dict):
        return {str(k): str(v) for k, v in headers.items()}
    if isinstance(headers, list):
        out = {}
        for h in headers:
            if isinstance(h, dict):
                out[str(h.get("key", ""))] = str(h.get("value", ""))
        return out
    return {}


def _body_summary(body: Any) -> dict[str, Any]:
    """Return a safe body summary (mode + size + content-type), not full content."""
    if not isinstance(body, dict):
        return {}
    mode = body.get("mode", "")
    summary: dict[str, Any] = {"mode": mode}
    if mode == "raw":
        raw = body.get("raw", "")
        summary["size"] = len(str(raw))
        options = body.get("options", {}) or {}
        raw_lang = (options.get("raw", {}) or {}).get("language", "")
        summary["language"] = raw_lang
    elif mode == "urlencoded" and isinstance(body.get("urlencoded"), list):
        summary["keys"] = [str(u.get("key", "")) for u in body["urlencoded"] if isinstance(u, dict)]
    elif mode == "formdata" and isinstance(body.get("formdata"), list):
        summary["keys"] = [str(u.get("key", "")) for u in body["formdata"] if isinstance(u, dict)]
    return summary


def _auth_summary(auth: Any) -> dict[str, Any]:
    if not isinstance(auth, dict):
        return {}
    auth_type = auth.get("type", "")
    summary = {"type": auth_type}
    if auth_type and auth_type != "noauth":
        # Note configured auth mechanism; never extract/store credential values here.
        summary["configured"] = True
    return summary


def _walk_items(items: Any, out: list[dict[str, Any]], folder: str = "") -> None:
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        if "item" in item:  # folder
            _walk_items(item.get("item"), out, folder=item.get("name", folder))
            continue
        request = item.get("request")
        if request is None:
            continue
        url = _url_to_string(request.get("url"))
        if not url:
            continue
        out.append({
            "name": item.get("name", ""),
            "folder": folder,
            "method": str(request.get("method", "GET")).upper(),
            "url": url,
            "headers": _headers_to_dict(request.get("header")),
            "body": _body_summary(request.get("body")),
            "auth": _auth_summary(request.get("auth")),
        })


def parse_collection(data: Any) -> dict[str, Any]:
    """Parse a Postman collection document into 0xDATE's internal request list."""
    if not isinstance(data, dict):
        return {"name": "", "requests": [], "variables": {}}
    requests: list[dict[str, Any]] = []
    _walk_items(data.get("item"), requests)

    # Collection-level variables (baseUrl etc.) - values may contain secrets,
    # keep only in-memory, never log.
    variables: dict[str, str] = {}
    for var in data.get("variable") or []:
        if isinstance(var, dict) and var.get("key"):
            variables[str(var["key"])] = str(var.get("value", ""))

    info = data.get("info") or {}
    name = ""
    schema = ""
    if isinstance(info, dict):
        name = str(info.get("name", ""))
        schema = str(info.get("schema", ""))

    return {
        "name": name,
        "schema": schema,
        "requests": requests,
        "variables": variables,
    }


def parse_environment(text: str) -> list[dict[str, str]]:
    """Parse a Postman environment file. Values stay in memory; do not log."""
    try:
        import json

        data = json.loads(text)
    except ValueError:
        return []
    values: list[dict[str, str]] = []
    for item in data.get("values") or []:
        if isinstance(item, dict):
            values.append({
                "key": str(item.get("key", "")),
                "value": str(item.get("value", "")),
                "enabled": bool(item.get("enabled", True)),
            })
    return values