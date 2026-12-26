"""Dataclasses and schemas for scan configuration, check results, and scan runs."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Mapping
from urllib.parse import urlparse
from uuid import uuid4


VALID_MODES = ("public", "full")
VALID_STATUSES = ("pass", "fail", "inconclusive", "error", "not_applicable")
VALID_SCAN_STATUSES = ("completed", "partial", "failed")


def _as_float(value: Any, default: float) -> float:
    if value is None or value == "":
        return default
    return float(value)


def _as_int(value: Any, default: int) -> int:
    if value is None or value == "":
        return default
    return int(value)


def normalize_origin(origin: str) -> str:
    """Return a canonical origin string (scheme://host:port) without a path."""
    parsed = urlparse(origin.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("target_origin must use http or https")
    if not parsed.hostname:
        raise ValueError("target_origin must include a hostname")
    host = parsed.hostname.lower()
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    default_port = 443 if parsed.scheme == "https" else 80
    if port == default_port:
        netloc = host
    else:
        netloc = f"{host}:{port}"
    return f"{parsed.scheme.lower()}://{netloc}"


@dataclass
class ScanConfig:
    """User-supplied scan configuration with lab-compatible defaults."""

    target_origin: str = "http://127.0.0.1:8081"
    mode: str = "full"
    analyst_username: str = "analyst"
    analyst_password: str = "analyst-lab"
    admin_username: str = "admin"
    admin_password: str = "admin-lab"
    username_field: str = "username"
    password_field: str = "password"
    public_path: str = "/catalog"
    profile_path: str = "/private/profile"
    admin_path: str = "/admin"
    diagnostics_path: str = "/diagnostics"
    login_path: str = "/login"
    whoami_path: str = "/whoami"
    session_cookie_name: str = "lab_session"
    timeout: float = 5.0
    max_redirects: int = 5

    def __post_init__(self) -> None:
        self.target_origin = normalize_origin(self.target_origin)
        self.mode = str(self.mode).strip().lower()
        if self.mode not in VALID_MODES:
            raise ValueError("mode must be 'public' or 'full'")
        if self.timeout <= 0:
            raise ValueError("timeout must be positive")
        if self.max_redirects < 0:
            raise ValueError("max_redirects must be >= 0")
        for attr in (
            "public_path",
            "profile_path",
            "admin_path",
            "diagnostics_path",
            "login_path",
            "whoami_path",
        ):
            path = getattr(self, attr) or "/"
            if not str(path).startswith("/"):
                path = "/" + str(path)
            setattr(self, attr, str(path))

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any] | None) -> "ScanConfig":
        """Build a ScanConfig from JSON or form fields, including nested credentials."""
        payload = dict(data or {})
        credentials = payload.get("credentials") or {}
        if not isinstance(credentials, Mapping):
            credentials = {}

        def pick(*keys: str, default: Any = None) -> Any:
            for key in keys:
                if key in payload and payload[key] not in (None, ""):
                    return payload[key]
                if key in credentials and credentials[key] not in (None, ""):
                    return credentials[key]
            return default

        return cls(
            target_origin=str(pick("target_origin", "origin", default="http://127.0.0.1:8081")),
            mode=str(pick("mode", default="full")),
            analyst_username=str(
                pick("analyst_username", "username", default="analyst")
            ),
            analyst_password=str(
                pick("analyst_password", "password", default="analyst-lab")
            ),
            admin_username=str(pick("admin_username", default="admin")),
            admin_password=str(pick("admin_password", default="admin-lab")),
            username_field=str(pick("username_field", default="username")),
            password_field=str(pick("password_field", default="password")),
            public_path=str(pick("public_path", default="/catalog")),
            profile_path=str(pick("profile_path", default="/private/profile")),
            admin_path=str(pick("admin_path", default="/admin")),
            diagnostics_path=str(pick("diagnostics_path", default="/diagnostics")),
            login_path=str(pick("login_path", default="/login")),
            whoami_path=str(pick("whoami_path", default="/whoami")),
            session_cookie_name=str(pick("session_cookie_name", default="lab_session")),
            timeout=_as_float(pick("timeout"), 5.0),
            max_redirects=_as_int(pick("max_redirects"), 5),
        )

    def secret_values(self) -> tuple[str, ...]:
        """Return credential values that must never appear in outputs."""
        values = [
            self.analyst_password,
            self.admin_password,
        ]
        return tuple(v for v in values if v)

    def public_dict(self) -> dict[str, Any]:
        """Serialize non-secret configuration for UI display."""
        data = asdict(self)
        data.pop("analyst_password", None)
        data.pop("admin_password", None)
        return data


@dataclass
class CheckResult:
    """Single security check outcome using the required result schema."""

    check_id: str
    title: str
    resource: str
    auth_context: str
    status: str
    evidence: str = ""
    explanation: str = ""
    remediation: str = ""
    severity: str | None = None
    rationale: str | None = None

    def __post_init__(self) -> None:
        if self.status not in VALID_STATUSES:
            raise ValueError(f"invalid check status: {self.status}")
        self.evidence = self.evidence or ""
        self.explanation = self.explanation or ""
        if self.status != "fail":
            self.severity = None
            self.rationale = None
            if self.status in {"pass", "inconclusive", "error", "not_applicable"}:
                self.remediation = self.remediation or ""
        else:
            self.remediation = self.remediation or ""
            self.severity = self.severity or "medium"
            self.rationale = self.rationale or ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize using the required public schema, omitting fail-only fields otherwise."""
        payload: dict[str, Any] = {
            "check_id": self.check_id,
            "title": self.title,
            "resource": self.resource,
            "auth_context": self.auth_context,
            "status": self.status,
            "evidence": self.evidence or "",
            "explanation": self.explanation or "",
            "remediation": self.remediation or "",
        }
        if self.status == "fail":
            payload["severity"] = self.severity
            payload["rationale"] = self.rationale
        return payload


@dataclass
class ScanRun:
    """Completed scan record stored by scan_id."""

    scan_id: str
    status: str
    results: list[CheckResult] = field(default_factory=list)
    mode: str = "full"
    target_origin: str = ""
    error: str = ""

    def __post_init__(self) -> None:
        if not self.scan_id:
            self.scan_id = str(uuid4())
        if self.status not in VALID_SCAN_STATUSES:
            raise ValueError(f"invalid scan status: {self.status}")

    def to_api_dict(self) -> dict[str, Any]:
        """Return the exact JSON API payload required by GET /api/scans/<scan_id>."""
        return {
            "scan_id": self.scan_id,
            "status": self.status,
            "results": [result.to_dict() for result in self.results],
        }

    def summary(self) -> dict[str, Any]:
        """Return a compact status rollup for POST /api/scans."""
        counts: dict[str, int] = {}
        for result in self.results:
            counts[result.status] = counts.get(result.status, 0) + 1
        return {
            "scan_id": self.scan_id,
            "status": self.status,
            "mode": self.mode,
            "target_origin": self.target_origin,
            "result_count": len(self.results),
            "counts": counts,
            "error": self.error,
        }


def results_from_dicts(items: Iterable[Mapping[str, Any]]) -> list[CheckResult]:
    """Rebuild CheckResult objects from serialized dictionaries."""
    rebuilt: list[CheckResult] = []
    for item in items:
        rebuilt.append(
            CheckResult(
                check_id=str(item.get("check_id", "")),
                title=str(item.get("title", "")),
                resource=str(item.get("resource", "")),
                auth_context=str(item.get("auth_context", "")),
                status=str(item.get("status", "")),
                evidence=str(item.get("evidence", "") or ""),
                explanation=str(item.get("explanation", "") or ""),
                remediation=str(item.get("remediation", "") or ""),
                severity=item.get("severity"),
                rationale=item.get("rationale"),
            )
        )
    return rebuilt
