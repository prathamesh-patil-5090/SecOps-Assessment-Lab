"""Comprehensive pytest coverage for the assessment engine and Flask API."""

from __future__ import annotations

import json
import socket
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from app import app
from scanner.engine import run_scan
from scanner.models import ScanConfig
from scanner.reports import sanitize_csv_cell, serialize_csv, serialize_html


FORMULA_PAYLOAD = "=cmd|' /C calc'!A0"
XSS_PAYLOAD = "<script>alert(1)</script>"
INJECTED_HEADER = FORMULA_PAYLOAD + XSS_PAYLOAD


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class MockLabState:
    """Mutable behavior flags for the in-process assessment lab."""

    def __init__(self, variant: str = "mixed") -> None:
        self.variant = variant
        self.sessions: dict[str, str] = {}
        self.redirect_catalog_to: str | None = None
        self.hang_paths: set[str] = set()
        self.missing_paths: set[str] = set()
        self.catalog_csp: str | None = None
        self.catalog_xfo: str | None = None
        self.inject_formula_header = False
        self.hang_seconds = 2.0


def make_handler(state: MockLabState) -> type[BaseHTTPRequestHandler]:
    mixed = state.variant == "mixed"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            return

        def _maybe_hang(self, path: str) -> bool:
            if path in state.hang_paths:
                time.sleep(state.hang_seconds)
                return True
            return False

        def reply(
            self,
            code: int,
            body: Any,
            headers: list[tuple[str, str]] | None = None,
            kind: str = "application/json",
        ) -> None:
            data = (json.dumps(body) if kind == "application/json" else body).encode()
            self.send_response(code)
            self.send_header("Content-Type", kind)
            for key, value in headers or []:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def role(self) -> str | None:
            cookie = SimpleCookie()
            try:
                cookie.load(self.headers.get("Cookie", ""))
                if "lab_session" in cookie:
                    return state.sessions.get(cookie["lab_session"].value)
            except Exception:
                return None
            return None

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            if self._maybe_hang(path):
                return
            if path in state.missing_paths or path != "/login":
                return self.reply(404, {"error": "not_found"})
            size = min(int(self.headers.get("Content-Length", "0")), 4096)
            form = parse_qs(self.rfile.read(size).decode(errors="replace"))
            user = form.get("username", [""])[0]
            password = form.get("password", [""])[0]
            if (user, password) not in [("analyst", "analyst-lab"), ("admin", "admin-lab")]:
                return self.reply(200, {"authenticated": False})
            token = f"token-{user}-{len(state.sessions)+1}"
            state.sessions[token] = user
            flags = "; Path=/; SameSite=Lax" + ("" if mixed else "; HttpOnly")
            self.reply(200, {"authenticated": True}, [("Set-Cookie", "lab_session=" + token + flags)])

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if self._maybe_hang(path):
                self.reply(200, {"late": True})
                return
            if path in state.missing_paths:
                return self.reply(404, {"error": "not_found"})
            role = self.role()
            if path == "/":
                return self.reply(200, "<h1>Assessment Lab</h1>", kind="text/html")
            if path == "/whoami":
                return self.reply(200 if role else 401, {"role": role})
            if path == "/catalog":
                if state.redirect_catalog_to:
                    self.send_response(302)
                    self.send_header("Location", state.redirect_catalog_to)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                headers = [
                    (
                        "Content-Security-Policy",
                        state.catalog_csp
                        if state.catalog_csp is not None
                        else "frame-ancestors 'none'",
                    ),
                    ("X-Content-Type-Options", "nosniff"),
                ]
                if state.catalog_xfo:
                    headers.append(("X-Frame-Options", state.catalog_xfo))
                if state.inject_formula_header:
                    headers = [
                        ("Content-Security-Policy", INJECTED_HEADER),
                        ("X-Content-Type-Options", "nosniff"),
                        ("X-Frame-Options", INJECTED_HEADER),
                    ]
                return self.reply(200, "<h1>Public catalog</h1>", headers, "text/html")
            if path == "/private/profile":
                if not role:
                    return self.reply(401, {"error": "authentication_required"})
                cache = "public, max-age=60" if mixed else "no-store"
                return self.reply(200, {"profile": "Synthetic profile"}, [("Cache-Control", cache)])
            if path == "/admin":
                if role != "admin" and not (mixed and role == "analyst"):
                    return self.reply(403 if role else 401, {"error": "access_denied"})
                return self.reply(200, {"admin_record": "Synthetic restricted record"})
            if path == "/diagnostics":
                if mixed:
                    return self.reply(500, {"debug_trace": "Synthetic diagnostic trace"})
                return self.reply(500, {"error": "internal_error"})
            return self.reply(404, {"error": "not_found"})

    return Handler


class LabServer:
    """Background HTTP server used by scanner tests."""

    def __init__(self, variant: str = "mixed") -> None:
        self.state = MockLabState(variant=variant)
        self.port = _free_port()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), make_handler(self.state))
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "LabServer":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


@pytest.fixture
def mixed_lab() -> Any:
    server = LabServer("mixed").start()
    try:
        yield server
    finally:
        server.stop()


@pytest.fixture
def secure_lab() -> Any:
    server = LabServer("secure").start()
    try:
        yield server
    finally:
        server.stop()


@pytest.fixture
def client() -> Any:
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


def _config_for(server: LabServer, **overrides: Any) -> ScanConfig:
    payload = {
        "target_origin": server.origin,
        "mode": "full",
        "analyst_username": "analyst",
        "analyst_password": "analyst-lab",
        "admin_username": "admin",
        "admin_password": "admin-lab",
        "timeout": 1.0,
    }
    payload.update(overrides)
    return ScanConfig.from_mapping(payload)


def _by_id(scan: Any) -> dict[str, Any]:
    return {result.check_id: result for result in scan.results}


def _assert_schema(result: Any) -> None:
    payload = result.to_dict() if hasattr(result, "to_dict") else result
    for key in (
        "check_id",
        "title",
        "resource",
        "auth_context",
        "status",
        "evidence",
        "explanation",
        "remediation",
    ):
        assert key in payload
    assert payload["evidence"] is not None
    assert payload["remediation"] is not None
    if payload["status"] == "fail":
        assert payload.get("severity")
        assert payload.get("rationale")
    else:
        assert "severity" not in payload
        assert "rationale" not in payload
        if payload["status"] == "pass":
            assert payload["remediation"] == ""


def test_mixed_variant_expected_outcomes(mixed_lab: LabServer) -> None:
    scan = run_scan(_config_for(mixed_lab))
    results = _by_id(scan)
    assert scan.status == "completed"
    assert [result.check_id for result in scan.results] == [
        "WEB-001",
        "WEB-002",
        "WEB-003",
        "WEB-004",
        "WEB-005",
        "WEB-006",
        "WEB-007",
        "WEB-008",
    ]
    expected = {
        "WEB-001": "pass",
        "WEB-002": "pass",
        "WEB-003": "fail",
        "WEB-004": "pass",
        "WEB-005": "pass",
        "WEB-006": "fail",
        "WEB-007": "fail",
        "WEB-008": "fail",
    }
    for check_id, status in expected.items():
        assert results[check_id].status == status, results[check_id].explanation
        _assert_schema(results[check_id])
    blob = json.dumps(scan.to_api_dict())
    assert "analyst-lab" not in blob
    assert "admin-lab" not in blob
    assert "token-analyst" not in blob
    assert "[REDACTED]" in results["WEB-003"].evidence
    assert "httponly" not in results["WEB-003"].evidence.lower()
    assert "SameSite=Lax" in results["WEB-004"].evidence


def test_secure_variant_expected_outcomes(secure_lab: LabServer) -> None:
    scan = run_scan(_config_for(secure_lab))
    results = _by_id(scan)
    assert scan.status == "completed"
    expected = {
        "WEB-001": "pass",
        "WEB-002": "pass",
        "WEB-003": "pass",
        "WEB-004": "pass",
        "WEB-005": "pass",
        "WEB-006": "pass",
        "WEB-007": "pass",
        "WEB-008": "pass",
    }
    for check_id, status in expected.items():
        assert results[check_id].status == status, results[check_id].explanation
        _assert_schema(results[check_id])
    assert "HttpOnly" in results["WEB-003"].evidence
    blob = json.dumps(scan.to_api_dict())
    assert "analyst-lab" not in blob
    assert "token-analyst" not in blob


def test_public_mode_runs_unauthenticated_subset(mixed_lab: LabServer) -> None:
    scan = run_scan(_config_for(mixed_lab, mode="public"))
    assert [result.check_id for result in scan.results] == [
        "WEB-001",
        "WEB-002",
        "WEB-005",
        "WEB-008",
    ]
    assert all(result.auth_context == "public" for result in scan.results)


def test_failed_login_marks_dependent_checks_inconclusive(mixed_lab: LabServer) -> None:
    scan = run_scan(
        _config_for(
            mixed_lab,
            analyst_password="wrong-password",
            admin_password="also-wrong",
        )
    )
    results = _by_id(scan)
    for check_id in ("WEB-003", "WEB-004", "WEB-006", "WEB-007"):
        assert results[check_id].status == "inconclusive", results[check_id].explanation
        _assert_schema(results[check_id])
    assert results["WEB-001"].status == "pass"
    assert results["WEB-005"].status == "pass"
    blob = json.dumps(scan.to_api_dict())
    assert "wrong-password" not in blob
    assert "also-wrong" not in blob
    assert "analyst-lab" not in blob


def test_missing_resource_preserves_completed_checks_as_partial(mixed_lab: LabServer) -> None:
    mixed_lab.state.missing_paths.add("/diagnostics")
    scan = run_scan(_config_for(mixed_lab))
    results = _by_id(scan)
    assert scan.status == "partial"
    assert results["WEB-001"].status == "pass"
    assert results["WEB-008"].status == "inconclusive"
    assert len(scan.results) == 8


def test_timeout_preserves_completed_checks_as_partial(mixed_lab: LabServer) -> None:
    mixed_lab.state.hang_paths.add("/diagnostics")
    mixed_lab.state.hang_seconds = 2.5
    scan = run_scan(_config_for(mixed_lab, timeout=0.4))
    results = _by_id(scan)
    assert scan.status == "partial"
    assert results["WEB-001"].status == "pass"
    assert results["WEB-008"].status == "error"
    assert len([result for result in scan.results if result.status != "error"]) >= 6


def test_off_origin_redirect_is_blocked(mixed_lab: LabServer) -> None:
    other = LabServer("mixed").start()
    try:
        mixed_lab.state.redirect_catalog_to = other.origin + "/catalog"
        scan = run_scan(_config_for(mixed_lab, mode="public"))
        results = _by_id(scan)
        assert results["WEB-001"].status == "error"
        assert results["WEB-002"].status == "error"
        assert scan.status == "partial"
        assert results["WEB-005"].status == "pass"
    finally:
        other.stop()


def test_unreachable_target_marks_scan_failed() -> None:
    scan = run_scan(
        ScanConfig.from_mapping(
            {
                "target_origin": "http://127.0.0.1:1",
                "mode": "public",
                "timeout": 0.3,
            }
        )
    )
    assert scan.status == "failed"


def test_html_escaping_and_csv_formula_injection(mixed_lab: LabServer, client: Any) -> None:
    mixed_lab.state.inject_formula_header = True
    response = client.post(
        "/api/scans",
        json={"target_origin": mixed_lab.origin, "mode": "public", "timeout": 1.0},
    )
    assert response.status_code == 200
    scan_id = response.get_json()["scan_id"]

    api = client.get(f"/api/scans/{scan_id}")
    assert api.status_code == 200
    payload = api.get_json()
    assert set(payload.keys()) == {"scan_id", "status", "results"}
    web001 = next(item for item in payload["results"] if item["check_id"] == "WEB-001")
    assert FORMULA_PAYLOAD in web001["evidence"]
    assert XSS_PAYLOAD in web001["evidence"]
    _assert_schema(web001)

    html = client.get(f"/api/scans/{scan_id}/report.html")
    assert html.status_code == 200
    html_text = html.get_data(as_text=True)
    assert XSS_PAYLOAD not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert "=cmd|" in html_text or "=cmd|" in html_text.replace("&#39;", "'")

    csv_response = client.get(f"/api/scans/{scan_id}/report.csv")
    assert csv_response.status_code == 200
    csv_text = csv_response.get_data(as_text=True)
    assert sanitize_csv_cell(FORMULA_PAYLOAD).startswith("'")
    # Evidence cells that begin with the formula payload must be quote-prefixed.
    assert ",'=cmd|" in csv_text or csv_text.startswith("'=cmd|") or "\"'=cmd|" in csv_text


def test_csv_sanitizer_prefixes_formula_starters() -> None:
    for value in ("=1+1", "+2", "-3", "@sum", "\tTAB", "\rCR"):
        assert sanitize_csv_cell(value).startswith("'")
    assert sanitize_csv_cell("safe") == "safe"


def test_report_serializers_omit_fail_only_fields_on_pass(secure_lab: LabServer) -> None:
    scan = run_scan(_config_for(secure_lab))
    html = serialize_html(scan, "templates")
    csv_text = serialize_csv(scan)
    assert "WEB-001" in html
    assert "check_id,title,resource,auth_context,status,severity,rationale,evidence,explanation,remediation" in csv_text
    assert "analyst-lab" not in html
    assert "analyst-lab" not in csv_text


def test_dashboard_defaults_and_form_scan(mixed_lab: LabServer, client: Any) -> None:
    page = client.get("/")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert "http://127.0.0.1:8081" in text
    assert "analyst" in text
    posted = client.post(
        "/",
        data={
            "target_origin": mixed_lab.origin,
            "mode": "full",
            "analyst_username": "analyst",
            "analyst_password": "analyst-lab",
            "admin_username": "admin",
            "admin_password": "admin-lab",
            "timeout": "1.0",
        },
    )
    assert posted.status_code == 200
    body = posted.get_data(as_text=True)
    assert "WEB-001" in body
    results_section = body.split("Scan ", 1)[-1]
    assert "analyst-lab" not in results_section
    assert "admin-lab" not in results_section


def test_api_rejects_unknown_scan(client: Any) -> None:
    response = client.get("/api/scans/does-not-exist")
    assert response.status_code == 404
