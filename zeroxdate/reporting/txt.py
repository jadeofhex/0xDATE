"""Clean, sorted, human-readable TXT artifacts.

Per operator direction, every discovery category is exported as a simple
line-oriented TXT file with deterministic sorting — readable in any terminal,
grep-friendly, and stable across runs:

  findings.txt    all findings; CONFIRMED first, then LEADS;
                  sorted by severity rank > category > title
  endpoints.txt   full endpoint inventory; sorted by host > path > method;
                  fixed-width columns
  parameters.txt  parameter discovery; grouped by endpoint (sorted),
                  parameters alphabetical, with heuristic categories
  secrets.txt     JS secret candidates (UNVALIDATED leads);
                  sorted by kind > file > line; values redacted

Sorting is deterministic: no timestamps inside sort keys, stable ties.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from zeroxdate.models import Finding, FindingStatus, Severity

# ---------------------------------------------------------------------------
# Sort keys
# ---------------------------------------------------------------------------

_SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
    Severity.NONE: 5,
}

_STATUS_RANK = {
    FindingStatus.CONFIRMED: 0,
    FindingStatus.LEAD: 1,
    FindingStatus.MANUAL_REVIEW: 2,
    FindingStatus.FALSE_POSITIVE: 3,
    FindingStatus.DISCARDED: 4,
}

_LINE = "=" * 80
_THIN = "-" * 80


def _header(title: str, scan_id: str, target: str, generated: str,
            sort_note: str, extra: Optional[str] = None) -> list[str]:
    lines = [
        _LINE,
        f" 0xDATE — {title}",
        _LINE,
        f" scan:      {scan_id}",
        f" target:    {target}",
        f" generated: {generated}",
    ]
    if extra:
        lines.append(f" {extra}")
    lines += [
        f" sort:      {sort_note}",
        _LINE,
        "",
    ]
    return lines


def _generated_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ---------------------------------------------------------------------------
# findings.txt
# ---------------------------------------------------------------------------


def finding_sort_key(f: Finding) -> tuple:
    return (
        _STATUS_RANK.get(f.status, 9),
        _SEVERITY_RANK.get(f.severity, 9),
        f.category,
        f.title,
    )


def render_findings_txt(findings: list[Finding], scan_id: str, target: str) -> str:
    ordered = sorted(findings, key=finding_sort_key)
    confirmed = [f for f in ordered if f.status == FindingStatus.CONFIRMED]
    leads = [f for f in ordered if f.status == FindingStatus.LEAD]
    other = [f for f in ordered if f.status not in (FindingStatus.CONFIRMED, FindingStatus.LEAD)]

    out = _header(
        "FINDINGS", scan_id, target, _generated_now(),
        "status (confirmed > lead > other) > severity (critical..info) > category > title",
        extra=f" totals:    {len(confirmed)} confirmed | {len(leads)} leads | "
                f"{len(other)} other | {len(ordered)} total",
    )

    # Sorted one-line index (grep-friendly).
    out.append("INDEX  (SEVERITY | STATUS | CATEGORY | TITLE | ENDPOINT)")
    out.append("")
    for f in ordered:
        out.append(f"{f.severity.value.upper():<8} | {f.status.value:<9} | "
                   f"{f.category} | {f.title[:90]} | {f.endpoint or f.asset or '-'}")
    out.append("")

    # Detail blocks in the same sorted order.
    out.append(_THIN)
    out.append("DETAILS  (same order as index)")
    out.append(_THIN)
    out.append("")
    for i, f in enumerate(ordered, 1):
        out.append(f"[{i:03d}] {f.severity.value.upper()} {f.status.value.upper()} — {f.category}")
        out.append(f"  title:       {f.title}")
        if f.asset:
            out.append(f"  asset:       {f.asset}")
        if f.endpoint:
            out.append(f"  endpoint:    {f.endpoint}")
        if f.location:
            out.append(f"  location:    {_wrap(f.location)}")
        if f.access_method:
            out.append(f"  access:      {_wrap(f.access_method)}")
        out.append(f"  confidence:  {f.confidence.value}")
        out.append(f"  tool:        {f.source_tool.value}")
        if f.cvss_vector:
            out.append(f"  cvss:        {f.cvss_vector}")
        if f.description:
            out.append(f"  description: {_wrap(f.description)}")
        if f.technical_details:
            out.append(f"  details:     {_wrap(f.technical_details)}")
        if f.repro_steps:
            out.append("  reproduce:")
            for step in f.repro_steps:
                out.append(f"    - {step}")
        if f.expected_behavior:
            out.append(f"  expected:    {_wrap(f.expected_behavior)}")
        if f.observed_behavior:
            out.append(f"  observed:    {_wrap(f.observed_behavior)}")
        if f.exploitation_notes:
            out.append(f"  exploit:     {_wrap(f.exploitation_notes)}")
        if f.impact:
            out.append(f"  impact:      {_wrap(f.impact)}")
        if f.remediation:
            out.append(f"  remediation: {_wrap(f.remediation)}")
        if f.validator_notes:
            out.append(f"  validation:  {_wrap(f.validator_notes)}")
        if f.references:
            out.append(f"  references:  {', '.join(f.references[:10])}")
        if f.evidence_ids:
            out.append(f"  evidence:    {', '.join(f.evidence_ids)}")
        out.append("")

    if not ordered:
        out.append("(no findings recorded)")
        out.append("")
    return "\n".join(out)


def _wrap(text: str, width: int = 76, indent: str = "             ") -> str:
    """Single-line-safe wrap: keeps TXT output readable without hard wraps
    inside grep-able fields (join long values with ' | ' continuation)."""
    text = " ".join(str(text).split())
    if len(text) <= width:
        return text
    chunks = []
    while text:
        chunks.append(text[:width])
        text = text[width:]
    return ("\n" + indent).join(chunks)


# ---------------------------------------------------------------------------
# endpoints.txt
# ---------------------------------------------------------------------------


def endpoint_sort_key(ep: Any) -> tuple:
    host = (getattr(ep, "host", "") or "").lower()
    path = (getattr(ep, "path", "") or "").lower()
    return (host, path, getattr(ep, "method", "GET"))


def render_endpoints_txt(endpoints: list[Any], scan_id: str, target: str) -> str:
    ordered = sorted(endpoints, key=endpoint_sort_key)
    api_count = sum(1 for e in ordered if getattr(e, "is_api", False))

    out = _header(
        "ENDPOINT INVENTORY", scan_id, target, _generated_now(),
        "host > path > method",
        extra=f" totals:    {len(ordered)} endpoints ({api_count} API)",
    )
    out.append("# format: METHOD  STATUS  CLASS  API  URL  [params]  [sources]")
    out.append("")
    if not ordered:
        out.append("(no endpoints recorded)")
        out.append("")
        return "\n".join(out)

    for ep in ordered:
        method = (getattr(ep, "method", "GET") or "GET").upper()
        status = getattr(ep, "status", None)
        status_s = str(status) if status is not None else "-"
        cls = getattr(getattr(ep, "classification", None), "value", "?")
        api_s = "API" if getattr(ep, "is_api", False) else ""
        url = getattr(ep, "url", "")
        params = getattr(ep, "params", {}) or {}
        params_s = f"params={','.join(sorted(params))}" if params else ""
        sources = sorted({s.value for s in (getattr(ep, "sources", []) or [])})
        sources_s = f"[{', '.join(sources)}]" if sources else ""
        line = f"{method:<6} {status_s:<6} {cls:<5} {api_s:<3} {url}"
        if params_s:
            line += f"  {params_s}"
        if sources_s:
            line += f"  {sources_s}"
        out.append(line)
    out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# parameters.txt
# ---------------------------------------------------------------------------


def render_parameters_txt(endpoints: list[Any], endpoint_intel: dict[str, dict],
                          js_analyses: list[Any], scan_id: str, target: str) -> str:
    out = _header(
        "PARAMETER DISCOVERY", scan_id, target, _generated_now(),
        "endpoint URL > parameter name (alphabetical)",
        extra=" note:      categories are heuristic investigation hints, not verdicts",
    )

    total = 0
    matched_keys: set[str] = set()

    def _param_block(url: str, params: dict, cats: dict) -> None:
        nonlocal total
        names = sorted(set(list(params.keys()) + list(cats.keys())))
        if not names:
            return
        out.append(url)
        width = max(len(n) for n in names) + 2
        for name in names:
            cat_list = cats.get(name, [])
            cat_s = f"  -> {', '.join(cat_list)}" if cat_list else ""
            out.append(f"  {name.ljust(width)}{cat_s}")
            total += 1
        out.append("")

    # Per-endpoint parameters (query params + discovered params from intel).
    for ep in sorted(endpoints, key=endpoint_sort_key):
        key = getattr(ep, "key", "")
        params = dict(getattr(ep, "params", {}) or {})
        intel = endpoint_intel.get(key, {}) or {}
        if intel:
            matched_keys.add(key)
        cats: dict[str, list[str]] = intel.get("param_categories", {}) or {}
        for p in intel.get("discovered_params", []) or []:
            params.setdefault(p, "")
        _param_block(getattr(ep, "url", ""), params, cats)

    # Orphan intel: discovered params whose endpoint key is not in the current
    # inventory (e.g. deduped away). URL is recoverable from the key
    # ("METHOD|url"); still report them — discovery data must not be lost.
    orphans = {k: v for k, v in endpoint_intel.items()
               if k not in matched_keys and (v.get("param_categories") or v.get("discovered_params"))}
    if orphans:
        out.append(_THIN)
        out.append("DISCOVERED PARAMS (endpoint not in current inventory)")
        out.append(_THIN)
        for key in sorted(orphans):
            intel = orphans[key]
            url = key.split("|", 1)[1] if "|" in key else key
            cats = intel.get("param_categories", {}) or {}
            params = {p: "" for p in intel.get("discovered_params", []) or []}
            _param_block(url, params, cats)

    # Parameters observed in JavaScript (not tied to a single endpoint).
    js_params: dict[str, list[str]] = {}
    for a in js_analyses or []:
        for p in getattr(a, "params", []) or []:
            js_params.setdefault(p, []).append(getattr(a, "js_url", ""))
    if js_params:
        out.append(_THIN)
        out.append("PARAMETERS OBSERVED IN JAVASCRIPT (source files)")
        out.append(_THIN)
        for name in sorted(js_params):
            files = sorted({f for f in js_params[name] if f})
            out.append(f"  {name:<24} <- {', '.join(files[:3])}{' ...' if len(files) > 3 else ''}")
            total += 1
        out.append("")

    if total == 0:
        out.append("(no parameters recorded)")
        out.append("")
    out = _replace_sort_line(out, f"endpoint URL > parameter name — {total} parameters total")
    return "\n".join(out)


def _replace_sort_line(lines: list[str], new_sort_note: str) -> list[str]:
    for i, line in enumerate(lines):
        if line.startswith(" sort:"):
            lines[i] = f" sort:      {new_sort_note}"
            break
    return lines


# ---------------------------------------------------------------------------
# secrets.txt
# ---------------------------------------------------------------------------


def secret_sort_key(s: Any) -> tuple:
    return (
        getattr(s, "kind", "") or "",
        getattr(s, "file_url", "") or getattr(s, "local_path", "") or "",
        getattr(s, "line", 0) or 0,
    )


def render_secrets_txt(js_analyses: list[Any], scan_id: str, target: str) -> str:
    secrets = []
    seen: set[str] = set()
    for a in js_analyses or []:
        for s in getattr(a, "secrets", []) or []:
            if s.value_hash and s.value_hash in seen:
                continue
            if s.value_hash:
                seen.add(s.value_hash)
            secrets.append(s)
    ordered = sorted(secrets, key=secret_sort_key)

    out = _header(
        "JS SECRET CANDIDATES (UNVALIDATED LEADS)", scan_id, target, _generated_now(),
        "kind > file > line",
        extra=f" totals:    {len(ordered)} candidates | values REDACTED — validate before reporting",
    )
    out.append("# format: KIND | REDACTED_VALUE | FILE:LINE | TOOL | CONFIDENCE")
    out.append("")
    if not ordered:
        out.append("(no secret candidates recorded)")
        out.append("")
        return "\n".join(out)

    for s in ordered:
        location = getattr(s, "file_url", "") or getattr(s, "local_path", "") or "-"
        line_no = getattr(s, "line", 0) or 0
        loc = f"{location}:{line_no}" if line_no else location
        out.append(f"{getattr(s, 'kind', '?'):<20} | {getattr(s, 'value_redacted', ''):<24} | "
                   f"{loc} | {getattr(getattr(s, 'tool', None), 'value', getattr(s, 'tool', '?'))} | "
                   f"{getattr(getattr(s, 'confidence', None), 'value', getattr(s, 'confidence', '?'))}")
    out.append("")
    out.append("# These are pattern/entropy-based candidates. They are NOT confirmed")
    out.append("# credentials. Validate each against the service (with authorization)")
    out.append("# before reporting. Full detail: javascript/secrets_candidates.json")
    out.append("")
    return "\n".join(out)