"""Unified serializers for JSON, XSS-safe HTML, and formula-injection-safe CSV."""

from __future__ import annotations

import csv
import io
import json
from typing import Any, Iterable

from jinja2 import Environment, FileSystemLoader, select_autoescape

from scanner.models import CheckResult, ScanRun


CSV_COLUMNS = [
    "check_id",
    "title",
    "resource",
    "auth_context",
    "status",
    "severity",
    "rationale",
    "evidence",
    "explanation",
    "remediation",
]

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> str:
    """Prefix spreadsheet formula starters so exported CSV cannot execute formulas."""
    text = "" if value is None else str(value)
    if text.startswith(FORMULA_PREFIXES):
        return "'" + text
    return text


def result_row(result: CheckResult | dict[str, Any]) -> dict[str, str]:
    """Flatten a check result into CSV/HTML columns, using empty strings when absent."""
    payload = result.to_dict() if isinstance(result, CheckResult) else dict(result)
    row: dict[str, str] = {}
    for column in CSV_COLUMNS:
        if column in {"severity", "rationale"} and payload.get("status") != "fail":
            row[column] = ""
        else:
            row[column] = "" if payload.get(column) is None else str(payload.get(column, "") or "")
    return row


def serialize_json(scan: ScanRun) -> str:
    """Serialize a scan using the exact public JSON schema."""
    return json.dumps(scan.to_api_dict(), indent=2)


def serialize_csv(scan: ScanRun) -> str:
    """Serialize scan results as CSV with formula-injection protection on every cell."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for result in scan.results:
        row = result_row(result)
        writer.writerow({column: sanitize_csv_cell(row[column]) for column in CSV_COLUMNS})
    return buffer.getvalue()


def serialize_html(scan: ScanRun, template_dir: str) -> str:
    """Render a standalone HTML report with Jinja2 autoescaping enabled."""
    env = Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=select_autoescape(enabled_extensions=("html", "xml"), default=True),
    )
    template = env.get_template("report.html")
    rows = [result_row(result) for result in scan.results]
    return template.render(
        scan_id=scan.scan_id,
        status=scan.status,
        target_origin=scan.target_origin,
        mode=scan.mode,
        results=rows,
        error=scan.error,
    )


def api_payload(scan: ScanRun) -> dict[str, Any]:
    """Return the exact GET /api/scans/<scan_id> dictionary."""
    return scan.to_api_dict()


def iter_result_dicts(results: Iterable[CheckResult]) -> list[dict[str, Any]]:
    """Convert check results to public dictionaries."""
    return [result.to_dict() for result in results]
