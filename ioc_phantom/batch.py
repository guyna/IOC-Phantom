"""Parse and format multi-IOC batch hunts. No network, no GUI."""

from __future__ import annotations

import csv
import io
from pathlib import Path

from ioc_phantom.classify import classify_input

BATCH_CAP = 50
SKIP_FLAGS = {"--cli", "--gui", "--set-pcloud", "--reset-pcloud"}


def parse_batch_text(text: str, *, cap: int = BATCH_CAP) -> dict:
    """Split a paste or file into hunt items.

    Returns ``{"items", "skipped", "truncated"}``.
    ``items`` is a list of ``{raw, kind, value, fresh}`` (deduped, order kept).
    ``skipped`` is ``{line, error}`` for lines that are not a public IOC.
    ``truncated`` counts valid items dropped by ``cap``.
    """
    items: list[dict] = []
    skipped: list[dict] = []
    seen: set[tuple[str, str]] = set()
    truncated = 0

    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        fresh = False
        if line.startswith("!"):
            fresh = True
            line = line[1:].strip()
        if not line:
            continue

        kind, value = classify_input(line)
        if kind is None:
            # one line with several space-separated IOCs — only if every token is valid
            parts = line.split()
            if len(parts) > 1 and all(classify_input(p.lstrip("!"))[0] for p in parts):
                for part in parts:
                    _add_token(part, items, skipped, seen)
                continue
            skipped.append({"line": line, "error": value or "invalid input"})
            continue
        _add_classified(line, kind, value, fresh, items, seen)

    if len(items) > cap:
        truncated = len(items) - cap
        items = items[:cap]
    return {"items": items, "skipped": skipped, "truncated": truncated}


def _add_token(part: str, items: list[dict], skipped: list[dict], seen: set[tuple[str, str]]) -> None:
    fresh = part.startswith("!")
    token = part[1:].strip() if fresh else part
    kind, value = classify_input(token)
    if kind is None:
        skipped.append({"line": token, "error": value or "invalid input"})
        return
    _add_classified(token, kind, value, fresh, items, seen)


def _add_classified(
    raw: str,
    kind: str,
    value: str,
    fresh: bool,
    items: list[dict],
    seen: set[tuple[str, str]],
) -> None:
    key = (kind, value.lower())
    if key in seen:
        return
    seen.add(key)
    items.append({"raw": raw, "kind": kind, "value": value, "fresh": fresh})


def _plain_block(text: str) -> str:
    body = str(text or "").strip()
    for prefix in (
        "## Summary (LLM unavailable — raw source notes)",
        "## Summary (LLM unavailable - raw source notes)",
        "## Summary",
        "SUMMARY",
        "## Recommended action",
        "RECOMMENDED ACTION",
    ):
        if body.lower().startswith(prefix.lower()):
            body = body[len(prefix):].lstrip(":\n ")
            break
    return " ".join(body.split())


def source_metric_text(result: dict) -> str:
    """Short per-source headline for batch export."""
    name = str(result.get("source") or "source")
    if result.get("error") and not result.get("found"):
        return f"{name}: error ({result.get('error')})"
    if not result.get("found"):
        return f"{name}: not found"
    engines = result.get("engines")
    if isinstance(engines, int) and engines > 0:
        mal = result.get("malicious") or 0
        return f"{name}: {mal}/{engines}"
    if name == "AbuseIPDB" and result.get("abuse_score") is not None:
        return f"{name}: {result.get('abuse_score')}/100"
    if name == "URLScan":
        mal = result.get("malicious_scans") or 0
        scans = result.get("scans") or 0
        return f"{name}: {mal} malicious / {scans} scans"
    if name == "Pulsedive" and result.get("risk"):
        return f"{name}: {result.get('risk')}"
    if name == "IPinfo":
        bits = [str(result.get(k)) for k in ("asn", "org", "country") if result.get(k)]
        return f"{name}: {', '.join(bits)}" if bits else f"{name}: found"
    if str(name).startswith("URLhaus") and result.get("url_count") is not None:
        return f"{name}: {result.get('url_count')} download URLs"
    if name == "Shodan" and result.get("org"):
        return f"{name}: {result.get('org')}"
    for key in ("classification", "verdict", "family"):
        val = str(result.get(key) or "").strip()
        if val:
            return f"{name}: {val}"
    pulses = result.get("pulses")
    if isinstance(pulses, int):
        return f"{name}: {pulses} pulses"
    return f"{name}: found"


def format_sources(results: list[dict] | None) -> str:
    parts = [source_metric_text(r) for r in (results or []) if isinstance(r, dict)]
    return "; ".join(parts)


def _vt_score(results: list[dict] | None) -> str:
    for r in results or []:
        if str(r.get("source") or "").startswith("VirusTotal") and r.get("engines"):
            return f"{r.get('malicious') or 0}/{r.get('engines')}"
    return ""


def _abuse_score(results: list[dict] | None) -> str:
    for r in results or []:
        if r.get("source") == "AbuseIPDB" and r.get("abuse_score") is not None:
            return f"{r.get('abuse_score')}/100"
    return ""


def row_from_result(result: dict, *, status: str = "done") -> dict:
    """Compact table row from a ``run_lookup`` payload."""
    score = result.get("score")
    results = list(result.get("results") or [])
    return {
        "indicator": str(result.get("indicator") or ""),
        "kind": str(result.get("kind") or result.get("label") or ""),
        "score": "" if score is None else score,
        "band": str(result.get("band") or "UNKNOWN"),
        "family": str(result.get("family") or ""),
        "status": status,
        "vt": _vt_score(results),
        "abuseipdb": _abuse_score(results),
        "sources": format_sources(results),
        "summary": _plain_block(str(result.get("summary") or "")),
        "action": _plain_block(str(result.get("action") or "")),
        "report": str(result.get("report_path") or ""),
        "error": str(result.get("error") or ""),
    }


def pending_row(item: dict, status: str = "queued") -> dict:
    return {
        "indicator": item.get("value") or item.get("raw") or "",
        "kind": item.get("kind") or "",
        "score": "",
        "band": "",
        "family": "",
        "status": status,
        "vt": "",
        "abuseipdb": "",
        "sources": "",
        "summary": "",
        "action": "",
        "report": "",
        "error": "",
    }


EXPORT_FIELDS = [
    "indicator", "kind", "score", "band", "family", "status",
    "vt", "abuseipdb", "sources", "summary", "action", "report", "error",
]


def format_batch_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=EXPORT_FIELDS, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for row in rows:
        out = {k: row.get(k, "") for k in EXPORT_FIELDS}
        if out.get("score") in ("", None) and row.get("status") == "done":
            out["score"] = "n/a"
        writer.writerow(out)
    return buf.getvalue()


def _md_cell(value: str) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ")


def format_batch_markdown(rows: list[dict], skipped: list[dict] | None = None) -> str:
    lines = [
        "# IOC Phantom batch",
        "",
        "| Indicator | Kind | Score | Band | Family | Status | VT | AbuseIPDB | Sources | Summary |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        score = row.get("score")
        score_s = "n/a" if score in ("", None) else str(score)
        summary = _md_cell(row.get("summary") or "")
        if len(summary) > 240:
            summary = summary[:237] + "..."
        lines.append(
            "| "
            + " | ".join(
                [
                    _md_cell(row.get("indicator") or ""),
                    _md_cell(row.get("kind") or ""),
                    score_s,
                    _md_cell(row.get("band") or ""),
                    _md_cell(row.get("family") or ""),
                    _md_cell(row.get("status") or ""),
                    _md_cell(row.get("vt") or ""),
                    _md_cell(row.get("abuseipdb") or ""),
                    _md_cell(row.get("sources") or ""),
                    summary,
                ]
            )
            + " |"
        )
    for row in rows:
        summary = str(row.get("summary") or "").strip()
        sources = str(row.get("sources") or "").strip()
        action = str(row.get("action") or "").strip()
        if not (summary or sources or action):
            continue
        lines.extend(["", f"## {row.get('indicator')}", ""])
        if sources:
            lines.append(f"**Sources:** {sources}")
            lines.append("")
        if summary:
            lines.append(summary)
            lines.append("")
        if action:
            lines.append(f"**Action:** {action}")
    skipped = skipped or []
    if skipped:
        lines.extend(["", "## Skipped", ""])
        for item in skipped:
            lines.append(f"- `{item.get('line')}` — {item.get('error')}")
    return "\n".join(lines) + "\n"


def combined_brief(rows: list[dict], results: list[dict]) -> str:
    """Short ticket text: one line per finished hunt, then per-IOC briefs if present."""
    out = ["IOC Phantom batch brief", f"Items: {len(rows)}", ""]
    for row in rows:
        score = row.get("score")
        score_s = "n/a" if score in ("", None) else f"{score}/100"
        fam = row.get("family") or "unknown"
        out.append(
            f"- {row.get('indicator')}  {score_s} ({row.get('band') or 'UNKNOWN'})  "
            f"{fam}  [{row.get('status')}]"
        )
    briefs = [str(r.get("brief") or "").strip() for r in results if r.get("brief")]
    if briefs:
        out.append("")
        out.append("---")
        for brief in briefs:
            out.append("")
            out.append(brief)
    return "\n".join(out).strip() + "\n"


def expand_cli_args(args: list[str]) -> tuple[list[str], list[str]]:
    """Turn CLI tokens into IOC strings. A readable file path is loaded as a list.

    Returns ``(ioc_lines, notes)``. Notes are human-readable load messages.
    """
    iocs: list[str] = []
    notes: list[str] = []
    i = 0
    tokens = [a for a in args if a not in SKIP_FLAGS]
    while i < len(tokens):
        tok = tokens[i]
        if tok in {"--file", "-f"}:
            if i + 1 >= len(tokens):
                notes.append("--file needs a path")
                break
            path = Path(tokens[i + 1])
            loaded, note = _read_ioc_file(path)
            notes.append(note)
            iocs.extend(loaded)
            i += 2
            continue
        path = Path(tok)
        if path.is_file() and not _looks_like_ioc(tok):
            loaded, note = _read_ioc_file(path)
            notes.append(note)
            iocs.extend(loaded)
            i += 1
            continue
        iocs.append(tok)
        i += 1
    return iocs, notes


def _looks_like_ioc(token: str) -> bool:
    kind, _value = classify_input(token.lstrip("!"))
    return kind is not None


def _read_ioc_file(path: Path) -> tuple[list[str], str]:
    if not path.is_file():
        return [], f"file not found: {path}"
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        return [], f"cannot read {path}: {exc}"
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    return lines, f"loaded {len(lines)} line(s) from {path}"
