"""Deduplication helpers.

URL/endpoint/finding dedup keys come from zeroxdate.models (normalize_url,
endpoint_key, Finding.id). This module merges duplicates while preserving
provenance (sources, discovery notes, timestamps).
"""

from __future__ import annotations

from typing import Iterable, Optional

from zeroxdate.models import Endpoint, Finding, JSFileRecord, normalize_url


def dedupe_strings(values: Iterable[str]) -> list[str]:
    """Order-preserving dedupe of URLs/strings by normalized URL when possible."""
    seen: set[str] = set()
    out: list[str] = []
    for v in values:
        if not v:
            continue
        key = normalize_url(v) if v.startswith(("http://", "https://")) else v.strip()
        if key in seen:
            continue
        seen.add(key)
        out.append(v)
    return out


def dedupe_hosts(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for v in values:
        h = v.strip().lower().rstrip(".")
        if h and h not in seen:
            seen.add(h)
            out.append(h)
    return out


def dedupe_endpoints(endpoints: Iterable[Endpoint]) -> list[Endpoint]:
    """Merge endpoints by (method, normalized URL). Sources are unioned."""
    merged: dict[str, Endpoint] = {}
    for ep in endpoints:
        key = ep.key
        if key in merged:
            existing = merged[key]
            existing.sources = sorted(set(existing.sources) | set(ep.sources), key=lambda s: s.value)
            if ep.status is not None and existing.status is None:
                existing.status = ep.status
                existing.content_type = ep.content_type
                existing.content_length = ep.content_length
                existing.redirect = ep.redirect
            if ep.discovery_notes and ep.discovery_notes not in existing.discovery_notes:
                existing.discovery_notes = (
                    (existing.discovery_notes + "; " + ep.discovery_notes) if existing.discovery_notes
                    else ep.discovery_notes
                )
            existing.priority = max(existing.priority, ep.priority)
            existing.is_api = existing.is_api or ep.is_api
            if ep.params:
                existing.params = {**ep.params, **existing.params}
        else:
            merged[key] = ep
    return sorted(merged.values(), key=lambda e: (-e.priority, e.url))


def dedupe_js_files(files: Iterable[JSFileRecord]) -> list[JSFileRecord]:
    """Dedupe by sha256 when known, else by normalized URL."""
    by_hash: dict[str, JSFileRecord] = {}
    by_url: dict[str, JSFileRecord] = {}
    out: list[JSFileRecord] = []
    for f in files:
        url_key = f.normalized_url
        if url_key in by_url:
            continue
        if f.sha256:
            if f.sha256 in by_hash:
                # Same content under a different URL: keep first, note the dup.
                by_url[url_key] = by_hash[f.sha256]
                continue
            by_hash[f.sha256] = f
        by_url[url_key] = f
        out.append(f)
    return out


# Status precedence for merge decisions (CONFIRMED wins over leads; everything
# else merges into the stronger record).
_STATUS_RANK = {
    "confirmed": 3,
    "lead": 2,
    "manual_review": 1,
    "false_positive": 0,
    "discarded": 0,
}


def dedupe_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Findings carry a deterministic id (category+asset+title hash); dedupe by id."""
    merged: dict[str, Finding] = {}
    for f in findings:
        if f.id in merged:
            existing = merged[f.id]
            f_rank = _STATUS_RANK.get(f.status.value, 0)
            e_rank = _STATUS_RANK.get(existing.status.value, 0)
            if f_rank > e_rank:
                merged[f.id] = f
            else:
                existing.evidence_ids = sorted(set(existing.evidence_ids) | set(f.evidence_ids))
                if f.severity.value >= existing.severity.value:
                    existing.severity = f.severity
        else:
            merged[f.id] = f
    return list(merged.values())


def filter_by_prefix(values: Iterable[str], prefix: str) -> list[str]:
    return [v for v in values if v.startswith(prefix)]


def same_host(url_a: str, url_b: str) -> bool:
    from urllib.parse import urlsplit

    ha = (urlsplit(url_a).hostname or "").lower()
    hb = (urlsplit(url_b).hostname or "").lower()
    return bool(ha) and ha == hb