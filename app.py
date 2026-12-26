"""Flask web UI, JSON API, and HTML/CSV report endpoints for the assessment engine."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any
from uuid import uuid4

from flask import Flask, Response, jsonify, render_template, request

from scanner.engine import run_scan
from scanner.models import ScanConfig, ScanRun
from scanner.reports import serialize_csv, serialize_html


BASE_DIR = Path(__file__).resolve().parent
TEMPLATE_DIR = BASE_DIR / "templates"

app = Flask(__name__, template_folder=str(TEMPLATE_DIR))
app.jinja_env.autoescape = True

_STORE_LOCK = threading.Lock()
_SCANS: dict[str, ScanRun] = {}


def _store_scan(scan: ScanRun) -> None:
    with _STORE_LOCK:
        _SCANS[scan.scan_id] = scan


def _get_scan(scan_id: str) -> ScanRun | None:
    with _STORE_LOCK:
        return _SCANS.get(scan_id)


def _payload_from_request() -> dict[str, Any]:
    if request.is_json:
        data = request.get_json(silent=True) or {}
        if isinstance(data, dict):
            return data
        return {}
    if request.form:
        return request.form.to_dict()
    return {}


def _execute_scan(payload: dict[str, Any]) -> ScanRun:
    config = ScanConfig.from_mapping(payload)
    scan = run_scan(config, scan_id=str(uuid4()))
    _store_scan(scan)
    return scan


@app.get("/")
def index() -> str:
    """Render the scan dashboard with lab defaults."""
    scan_id = request.args.get("scan_id", "")
    scan = _get_scan(scan_id) if scan_id else None
    return render_template(
        "index.html",
        scan=scan.to_api_dict() if scan else None,
        scan_meta=scan.summary() if scan else None,
        error=None,
        form=ScanConfig().public_dict(),
    )


@app.post("/")
def index_submit() -> str:
    """Run a scan from the HTML form and render results on the dashboard."""
    try:
        scan = _execute_scan(_payload_from_request())
        return render_template(
            "index.html",
            scan=scan.to_api_dict(),
            scan_meta=scan.summary(),
            error=None,
            form=ScanConfig.from_mapping(_payload_from_request()).public_dict(),
        )
    except ValueError as exc:
        return (
            render_template(
                "index.html",
                scan=None,
                scan_meta=None,
                error=str(exc),
                form=ScanConfig().public_dict(),
            ),
            400,
        )


@app.post("/api/scans")
def create_scan() -> tuple[Response, int] | Response:
    """Accept JSON or form config, run a scan, and return scan_id plus summary."""
    try:
        scan = _execute_scan(_payload_from_request())
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(scan.summary())


@app.get("/api/scans/<scan_id>")
def get_scan(scan_id: str) -> tuple[Response, int] | Response:
    """Return the exact scan JSON payload."""
    scan = _get_scan(scan_id)
    if scan is None:
        return jsonify({"error": "scan_not_found"}), 404
    return jsonify(scan.to_api_dict())


@app.get("/api/scans/<scan_id>/report.html")
def get_scan_html(scan_id: str) -> tuple[Response, int] | Response:
    """Return an XSS-safe standalone HTML report."""
    scan = _get_scan(scan_id)
    if scan is None:
        return jsonify({"error": "scan_not_found"}), 404
    html = serialize_html(scan, str(TEMPLATE_DIR))
    return Response(html, mimetype="text/html")


@app.get("/api/scans/<scan_id>/report.csv")
def get_scan_csv(scan_id: str) -> tuple[Response, int] | Response:
    """Return a formula-injection-safe CSV export."""
    scan = _get_scan(scan_id)
    if scan is None:
        return jsonify({"error": "scan_not_found"}), 404
    csv_body = serialize_csv(scan)
    return Response(
        csv_body,
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{scan_id}.csv"'},
    )


@app.get("/api/scans/<scan_id>/report.json")
def get_scan_json_download(scan_id: str) -> tuple[Response, int] | Response:
    """Convenience JSON download used by the dashboard."""
    scan = _get_scan(scan_id)
    if scan is None:
        return jsonify({"error": "scan_not_found"}), 404
    return jsonify(scan.to_api_dict())


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
