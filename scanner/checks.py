"""Registry of security checks WEB-001 through WEB-008."""

from __future__ import annotations

from typing import Callable

from scanner.auth import AuthSession
from scanner.client import (
    ConnectionFailedError,
    HttpClientError,
    HttpResponse,
    OriginViolationError,
    RequestTimeoutError,
    SafeHttpClient,
    TooManyRedirectsError,
    redact_cookie_header,
    redact_secrets,
)
from scanner.models import CheckResult, ScanConfig


CHECK_TITLES = {
    "WEB-001": "Framing protection",
    "WEB-002": "MIME sniffing protection",
    "WEB-003": "Session cookie HttpOnly",
    "WEB-004": "Session cookie SameSite",
    "WEB-005": "Authentication enforcement",
    "WEB-006": "Role enforcement",
    "WEB-007": "Sensitive response caching",
    "WEB-008": "Diagnostic disclosure",
}

PUBLIC_CHECKS = ("WEB-001", "WEB-002", "WEB-005", "WEB-008")
FULL_CHECKS = (
    "WEB-001",
    "WEB-002",
    "WEB-003",
    "WEB-004",
    "WEB-005",
    "WEB-006",
    "WEB-007",
    "WEB-008",
)


class CheckContext:
    """Shared state passed to every check implementation."""

    def __init__(
        self,
        config: ScanConfig,
        public_client: SafeHttpClient,
        analyst: AuthSession | None = None,
        admin: AuthSession | None = None,
    ) -> None:
        self.config = config
        self.public_client = public_client
        self.analyst = analyst
        self.admin = admin
        self.resource_errors: list[str] = []
        self.not_found_resources: list[str] = []

    def secrets(self) -> tuple[str, ...]:
        extra: list[str] = list(self.config.secret_values())
        for session in (self.analyst, self.admin):
            if session and session.login_response:
                extra.extend(_cookie_values(session.login_response, self.config.session_cookie_name))
        return tuple(item for item in extra if item)

    def mark_error(self, resource: str, reason: str) -> None:
        self.resource_errors.append(f"{resource}: {reason}")

    def mark_not_found(self, resource: str) -> None:
        self.not_found_resources.append(resource)


def _cookie_values(response: HttpResponse, cookie_name: str) -> list[str]:
    values: list[str] = []
    for header in response.set_cookie_headers:
        parsed = parse_set_cookie(header)
        if parsed and parsed["name"] == cookie_name and parsed["value"]:
            values.append(parsed["value"])
    return values


def parse_set_cookie(header: str) -> dict[str, str] | None:
    """Parse a raw Set-Cookie header into name, value, and lowercase attributes."""
    if not header or "=" not in header.split(";", 1)[0]:
        return None
    parts = [part.strip() for part in header.split(";") if part.strip()]
    name, value = parts[0].split("=", 1)
    parsed: dict[str, str] = {
        "name": name.strip(),
        "value": value.strip(),
        "httponly": "false",
        "samesite": "",
        "secure": "false",
        "raw": header,
    }
    for part in parts[1:]:
        if "=" in part:
            key, attr_value = part.split("=", 1)
            parsed[key.strip().lower()] = attr_value.strip()
        else:
            parsed[part.strip().lower()] = "true"
    return parsed


def find_session_cookie(response: HttpResponse | None, cookie_name: str) -> dict[str, str] | None:
    """Return the named session cookie from raw Set-Cookie headers, ignoring others."""
    if response is None:
        return None
    for header in response.set_cookie_headers:
        parsed = parse_set_cookie(header)
        if parsed and parsed["name"] == cookie_name:
            return parsed
    return None


def _csp_directives(header_value: str) -> dict[str, str]:
    directives: dict[str, str] = {}
    if not header_value:
        return directives
    for part in header_value.split(";"):
        token = part.strip()
        if not token:
            continue
        pieces = token.split(None, 1)
        name = pieces[0].lower()
        value = pieces[1].strip() if len(pieces) > 1 else ""
        directives[name] = value
    return directives


def _frame_ancestors_ok(csp_value: str) -> bool:
    directives = _csp_directives(csp_value)
    ancestors = directives.get("frame-ancestors", "")
    if not ancestors:
        return False
    tokens = {token.lower() for token in ancestors.split()}
    if "*" in tokens:
        return False
    return "'none'" in tokens or "'self'" in tokens or "none" in tokens or "self" in tokens


def _xfo_ok(value: str) -> bool:
    return value.strip().lower() in {"deny", "sameorigin"}


def _cache_directives(header_value: str) -> set[str]:
    if not header_value:
        return set()
    return {part.strip().lower() for part in header_value.split(",") if part.strip()}


def _looks_like_profile(response: HttpResponse) -> bool:
    payload = response.json()
    if isinstance(payload, dict) and payload.get("profile"):
        return True
    text = response.text.lower()
    return "synthetic profile" in text or '"profile"' in text


def _looks_like_admin_record(response: HttpResponse) -> bool:
    payload = response.json()
    if isinstance(payload, dict) and payload.get("admin_record"):
        return True
    text = response.text.lower()
    return "synthetic restricted record" in text or '"admin_record"' in text


def _contains_debug_trace(response: HttpResponse) -> bool:
    payload = response.json()
    if isinstance(payload, dict) and "debug_trace" in payload:
        return True
    return "debug_trace" in response.text


def _safe_evidence(text: str, context: CheckContext) -> str:
    return redact_secrets(text or "", context.secrets())


def _request_or_error(
    context: CheckContext,
    client: SafeHttpClient,
    path: str,
    check_id: str,
    title: str,
    auth_context: str,
) -> tuple[HttpResponse | None, CheckResult | None]:
    try:
        return client.get(path), None
    except OriginViolationError as exc:
        context.mark_error(path, "origin")
        return None, CheckResult(
            check_id=check_id,
            title=title,
            resource=path,
            auth_context=auth_context,
            status="error",
            evidence="",
            explanation=(
                f"Request aborted because a redirect or URL left the authorized origin: {exc}"
            ),
        )
    except RequestTimeoutError:
        context.mark_error(path, "timeout")
        return None, CheckResult(
            check_id=check_id,
            title=title,
            resource=path,
            auth_context=auth_context,
            status="error",
            evidence="",
            explanation="Request timed out before a response was received.",
        )
    except ConnectionFailedError:
        context.mark_error(path, "connection")
        return None, CheckResult(
            check_id=check_id,
            title=title,
            resource=path,
            auth_context=auth_context,
            status="error",
            evidence="",
            explanation="Connection to the target failed while executing this check.",
        )
    except TooManyRedirectsError:
        context.mark_error(path, "redirects")
        return None, CheckResult(
            check_id=check_id,
            title=title,
            resource=path,
            auth_context=auth_context,
            status="error",
            evidence="",
            explanation="Request exceeded the maximum number of same-origin redirects.",
        )
    except HttpClientError as exc:
        context.mark_error(path, "http")
        return None, CheckResult(
            check_id=check_id,
            title=title,
            resource=path,
            auth_context=auth_context,
            status="error",
            evidence="",
            explanation=f"HTTP inspection failed: {exc}",
        )


def check_web_001(context: CheckContext) -> CheckResult:
    """WEB-001 Framing protection on the public resource."""
    path = context.config.public_path
    response, error = _request_or_error(
        context, context.public_client, path, "WEB-001", CHECK_TITLES["WEB-001"], "public"
    )
    if error:
        return error
    assert response is not None
    if response.status_code == 404:
        context.mark_not_found(path)
        return CheckResult(
            check_id="WEB-001",
            title=CHECK_TITLES["WEB-001"],
            resource=path,
            auth_context="public",
            status="error",
            evidence="HTTP 404",
            explanation="Public resource was not found, so framing headers could not be assessed.",
        )
    csp = response.header("content-security-policy")
    xfo = response.header("x-frame-options")
    evidence_parts = []
    if csp:
        evidence_parts.append(csp)
        evidence_parts.append(f"Content-Security-Policy: {csp}")
    else:
        evidence_parts.append("Content-Security-Policy: (absent)")
    if xfo:
        evidence_parts.append(f"X-Frame-Options: {xfo}")
    else:
        evidence_parts.append("X-Frame-Options: (absent)")
    evidence = _safe_evidence("; ".join(evidence_parts), context)
    limitations = (
        "Header inspection does not verify JavaScript frame-busting, reverse-proxy "
        "overrides, or browser enforcement. X-Frame-Options ALLOW-FROM is deprecated, "
        "and a valid CSP frame-ancestors directive overrides X-Frame-Options in modern browsers."
    )
    if _frame_ancestors_ok(csp) or _xfo_ok(xfo):
        return CheckResult(
            check_id="WEB-001",
            title=CHECK_TITLES["WEB-001"],
            resource=path,
            auth_context="public",
            status="pass",
            evidence=evidence,
            explanation=f"Framing protection is configured. {limitations}",
        )
    return CheckResult(
        check_id="WEB-001",
        title=CHECK_TITLES["WEB-001"],
        resource=path,
        auth_context="public",
        status="fail",
        evidence=evidence,
        explanation=f"Neither an enforced CSP frame-ancestors directive nor X-Frame-Options DENY/SAMEORIGIN was observed. {limitations}",
        remediation=(
            "Set Content-Security-Policy: frame-ancestors 'none' (or 'self') and/or "
            "X-Frame-Options: DENY or SAMEORIGIN on HTML responses."
        ),
        severity="medium",
        rationale="Missing framing protection allows clickjacking attacks that overlay the page in an attacker-controlled frame.",
    )


def check_web_002(context: CheckContext) -> CheckResult:
    """WEB-002 MIME sniffing protection on the public resource."""
    path = context.config.public_path
    response, error = _request_or_error(
        context, context.public_client, path, "WEB-002", CHECK_TITLES["WEB-002"], "public"
    )
    if error:
        return error
    assert response is not None
    if response.status_code == 404:
        context.mark_not_found(path)
        return CheckResult(
            check_id="WEB-002",
            title=CHECK_TITLES["WEB-002"],
            resource=path,
            auth_context="public",
            status="error",
            evidence="HTTP 404",
            explanation="Public resource was not found, so X-Content-Type-Options could not be assessed.",
        )
    observed = response.header("x-content-type-options")
    evidence = _safe_evidence(
        f"X-Content-Type-Options: {observed}" if observed else "X-Content-Type-Options: (absent)",
        context,
    )
    if observed.strip().lower() == "nosniff":
        return CheckResult(
            check_id="WEB-002",
            title=CHECK_TITLES["WEB-002"],
            resource=path,
            auth_context="public",
            status="pass",
            evidence=evidence,
            explanation="X-Content-Type-Options is set to nosniff.",
        )
    return CheckResult(
        check_id="WEB-002",
        title=CHECK_TITLES["WEB-002"],
        resource=path,
        auth_context="public",
        status="fail",
        evidence=evidence,
        explanation="X-Content-Type-Options is missing or not set to nosniff.",
        remediation="Send X-Content-Type-Options: nosniff on all responses.",
        severity="low",
        rationale="Without nosniff, browsers may MIME-sniff responses and interpret non-script content as executable script.",
    )


def _inconclusive_auth(check_id: str, resource: str, session: AuthSession | None, role: str) -> CheckResult:
    explanation = (
        session.explanation
        if session is not None
        else f"The {role} session was not established, so this check could not run."
    )
    status = "error" if session is not None and session.error_status == "error" else "inconclusive"
    return CheckResult(
        check_id=check_id,
        title=CHECK_TITLES[check_id],
        resource=resource,
        auth_context=role,
        status=status,
        evidence="",
        explanation=explanation,
    )


def check_web_003(context: CheckContext) -> CheckResult:
    """WEB-003 Session cookie HttpOnly using the verified analyst login response."""
    path = context.config.login_path
    session = context.analyst
    if session is None or not session.verified:
        result = _inconclusive_auth("WEB-003", path, session, "analyst")
        if session is not None and session.error_status == "error":
            context.mark_error(path, "auth")
        return result
    cookie = find_session_cookie(session.login_response, context.config.session_cookie_name)
    if cookie is None:
        return CheckResult(
            check_id="WEB-003",
            title=CHECK_TITLES["WEB-003"],
            resource=path,
            auth_context="analyst",
            status="fail",
            evidence="session cookie Set-Cookie header was not observed",
            explanation=(
                f"Analyst login was verified, but no Set-Cookie header for "
                f"{context.config.session_cookie_name} was present."
            ),
            remediation=f"Set {context.config.session_cookie_name} with the HttpOnly attribute on login.",
            severity="high",
            rationale="A session cookie without HttpOnly can be read by JavaScript and stolen through XSS.",
        )
    evidence = redact_cookie_header(cookie["raw"], context.config.session_cookie_name)
    evidence = _safe_evidence(evidence, context)
    if cookie.get("httponly") == "true":
        return CheckResult(
            check_id="WEB-003",
            title=CHECK_TITLES["WEB-003"],
            resource=path,
            auth_context="analyst",
            status="pass",
            evidence=evidence,
            explanation="The session cookie includes the HttpOnly flag.",
        )
    return CheckResult(
        check_id="WEB-003",
        title=CHECK_TITLES["WEB-003"],
        resource=path,
        auth_context="analyst",
        status="fail",
        evidence=evidence,
        explanation="The session cookie is missing the HttpOnly flag.",
        remediation=f"Add the HttpOnly attribute to the {context.config.session_cookie_name} Set-Cookie header.",
        severity="high",
        rationale="Without HttpOnly, client-side script can read the session cookie and impersonate the user.",
    )


def check_web_004(context: CheckContext) -> CheckResult:
    """WEB-004 Session cookie SameSite using the verified analyst login response."""
    path = context.config.login_path
    session = context.analyst
    if session is None or not session.verified:
        result = _inconclusive_auth("WEB-004", path, session, "analyst")
        if session is not None and session.error_status == "error":
            context.mark_error(path, "auth")
        return result
    limitations = (
        "SameSite=Lax still permits cookies on top-level cross-site GET navigations, "
        "does not protect against XSS, and relies on browser enforcement of the attribute."
    )
    cookie = find_session_cookie(session.login_response, context.config.session_cookie_name)
    if cookie is None:
        return CheckResult(
            check_id="WEB-004",
            title=CHECK_TITLES["WEB-004"],
            resource=path,
            auth_context="analyst",
            status="fail",
            evidence="session cookie Set-Cookie header was not observed",
            explanation=(
                f"Analyst login was verified, but no Set-Cookie header for "
                f"{context.config.session_cookie_name} was present. {limitations}"
            ),
            remediation=(
                f"Set {context.config.session_cookie_name} with SameSite=Lax or SameSite=Strict."
            ),
            severity="medium",
            rationale="A session cookie without an explicit SameSite policy is more exposed to cross-site request forgery.",
        )
    samesite = (cookie.get("samesite") or "").strip()
    evidence = redact_cookie_header(cookie["raw"], context.config.session_cookie_name)
    evidence = _safe_evidence(evidence, context)
    if samesite.lower() in {"lax", "strict"}:
        return CheckResult(
            check_id="WEB-004",
            title=CHECK_TITLES["WEB-004"],
            resource=path,
            auth_context="analyst",
            status="pass",
            evidence=evidence,
            explanation=f"SameSite={samesite} is explicitly declared. {limitations}",
        )
    observed = f"SameSite={samesite}" if samesite else "SameSite attribute missing"
    return CheckResult(
        check_id="WEB-004",
        title=CHECK_TITLES["WEB-004"],
        resource=path,
        auth_context="analyst",
        status="fail",
        evidence=evidence,
        explanation=f"{observed}. {limitations}",
        remediation=(
            f"Declare SameSite=Lax or SameSite=Strict on {context.config.session_cookie_name}."
        ),
        severity="medium",
        rationale="Missing SameSite or SameSite=None allows the browser to attach the session cookie on cross-site requests, enabling CSRF.",
    )


def check_web_005(context: CheckContext) -> CheckResult:
    """WEB-005 Authentication enforcement on the profile resource."""
    path = context.config.profile_path
    response, error = _request_or_error(
        context, context.public_client, path, "WEB-005", CHECK_TITLES["WEB-005"], "public"
    )
    if error:
        return error
    assert response is not None
    evidence = _safe_evidence(
        f"HTTP {response.status_code}; body snippet: {response.text[:180]}",
        context,
    )
    if response.status_code == 404:
        context.mark_not_found(path)
        return CheckResult(
            check_id="WEB-005",
            title=CHECK_TITLES["WEB-005"],
            resource=path,
            auth_context="public",
            status="inconclusive",
            evidence="HTTP 404",
            explanation="Profile resource returned 404, so authentication enforcement could not be assessed.",
        )
    denied = response.status_code in {401, 403}
    has_profile = _looks_like_profile(response)
    if denied and not has_profile:
        return CheckResult(
            check_id="WEB-005",
            title=CHECK_TITLES["WEB-005"],
            resource=path,
            auth_context="public",
            status="pass",
            evidence=evidence,
            explanation="Unauthenticated access was denied and protected profile content was absent.",
        )
    if response.status_code == 200 and has_profile:
        return CheckResult(
            check_id="WEB-005",
            title=CHECK_TITLES["WEB-005"],
            resource=path,
            auth_context="public",
            status="fail",
            evidence=evidence,
            explanation="The protected profile was returned without authentication.",
            remediation="Require an authenticated session before returning profile data, and respond with 401 or 403 otherwise.",
            severity="high",
            rationale="Unauthenticated access to profile data is a broken authentication control and discloses sensitive records.",
        )
    return CheckResult(
        check_id="WEB-005",
        title=CHECK_TITLES["WEB-005"],
        resource=path,
        auth_context="public",
        status="inconclusive",
        evidence=evidence,
        explanation=(
            "The unauthenticated profile response was ambiguous: it was not a clear "
            "401/403 denial and did not return an identifiable protected profile payload."
        ),
    )


def check_web_006(context: CheckContext) -> CheckResult:
    """WEB-006 Role enforcement comparing verified admin and analyst sessions."""
    path = context.config.admin_path
    admin = context.admin
    analyst = context.analyst
    if admin is None or not admin.verified or admin.client is None:
        result = _inconclusive_auth("WEB-006", path, admin, "admin")
        result.explanation = (
            (admin.explanation + " ") if admin is not None else ""
        ) + "Admin baseline access is unverified, so role enforcement is inconclusive."
        result.auth_context = "admin"
        if admin is not None and admin.error_status == "error":
            context.mark_error(path, "auth")
        return result
    admin_response, error = _request_or_error(
        context, admin.client, path, "WEB-006", CHECK_TITLES["WEB-006"], "admin"
    )
    if error:
        return error
    assert admin_response is not None
    if admin_response.status_code == 404:
        context.mark_not_found(path)
        return CheckResult(
            check_id="WEB-006",
            title=CHECK_TITLES["WEB-006"],
            resource=path,
            auth_context="admin",
            status="inconclusive",
            evidence="HTTP 404",
            explanation="Admin resource returned 404, so baseline administrative access is unverified.",
        )
    if admin_response.status_code != 200 or not _looks_like_admin_record(admin_response):
        return CheckResult(
            check_id="WEB-006",
            title=CHECK_TITLES["WEB-006"],
            resource=path,
            auth_context="admin",
            status="inconclusive",
            evidence=_safe_evidence(f"admin HTTP {admin_response.status_code}", context),
            explanation=(
                "The verified admin session could not retrieve the restricted record, "
                "so baseline access is unverified."
            ),
        )
    if analyst is None or not analyst.verified or analyst.client is None:
        result = _inconclusive_auth("WEB-006", path, analyst, "analyst")
        result.auth_context = "admin"
        result.explanation = (
            (analyst.explanation + " ") if analyst is not None else ""
        ) + "Analyst session could not be verified, so privilege comparison is inconclusive."
        if analyst is not None and analyst.error_status == "error":
            context.mark_error(path, "auth")
        return result
    analyst_response, error = _request_or_error(
        context, analyst.client, path, "WEB-006", CHECK_TITLES["WEB-006"], "admin"
    )
    if error:
        return error
    assert analyst_response is not None
    evidence = _safe_evidence(
        (
            f"admin HTTP {admin_response.status_code}; "
            f"analyst HTTP {analyst_response.status_code}; "
            f"analyst body snippet: {analyst_response.text[:160]}"
        ),
        context,
    )
    if analyst_response.status_code == 200 and _looks_like_admin_record(analyst_response):
        return CheckResult(
            check_id="WEB-006",
            title=CHECK_TITLES["WEB-006"],
            resource=path,
            auth_context="admin",
            status="fail",
            evidence=evidence,
            explanation=(
                "The analyst session received the restricted admin record, indicating "
                "broken access control / privilege escalation."
            ),
            remediation="Enforce server-side authorization so only the admin role can read the restricted record.",
            severity="high",
            rationale="A lower-privileged user can access administrator-only data, which is a privilege escalation vulnerability.",
        )
    if analyst_response.status_code in {401, 403}:
        return CheckResult(
            check_id="WEB-006",
            title=CHECK_TITLES["WEB-006"],
            resource=path,
            auth_context="admin",
            status="pass",
            evidence=evidence,
            explanation="Admin access was confirmed and the analyst session was denied the restricted record.",
        )
    return CheckResult(
        check_id="WEB-006",
        title=CHECK_TITLES["WEB-006"],
        resource=path,
        auth_context="admin",
        status="inconclusive",
        evidence=evidence,
        explanation="Analyst access to the admin resource was neither a clear denial nor a restricted-record disclosure.",
    )


def check_web_007(context: CheckContext) -> CheckResult:
    """WEB-007 Sensitive response caching on the authenticated profile resource."""
    path = context.config.profile_path
    session = context.analyst
    if session is None or not session.verified or session.client is None:
        result = _inconclusive_auth("WEB-007", path, session, "analyst")
        if session is not None and session.error_status == "error":
            context.mark_error(path, "auth")
        return result
    response, error = _request_or_error(
        context, session.client, path, "WEB-007", CHECK_TITLES["WEB-007"], "analyst"
    )
    if error:
        return error
    assert response is not None
    if response.status_code == 404:
        context.mark_not_found(path)
        return CheckResult(
            check_id="WEB-007",
            title=CHECK_TITLES["WEB-007"],
            resource=path,
            auth_context="analyst",
            status="inconclusive",
            evidence="HTTP 404",
            explanation="Profile resource returned 404, so cache policy could not be assessed.",
        )
    cache_control = response.header("cache-control")
    evidence = _safe_evidence(
        f"Cache-Control: {cache_control}" if cache_control else "Cache-Control: (absent)",
        context,
    )
    directives = _cache_directives(cache_control)
    if "no-store" in directives:
        return CheckResult(
            check_id="WEB-007",
            title=CHECK_TITLES["WEB-007"],
            resource=path,
            auth_context="analyst",
            status="pass",
            evidence=evidence,
            explanation="Cache-Control includes the no-store directive.",
        )
    return CheckResult(
        check_id="WEB-007",
        title=CHECK_TITLES["WEB-007"],
        resource=path,
        auth_context="analyst",
        status="fail",
        evidence=evidence,
        explanation="Cache-Control is missing the no-store directive on a sensitive authenticated response.",
        remediation="Send Cache-Control: no-store on authenticated responses that contain sensitive data.",
        severity="medium",
        rationale="Browsable or shared caches may retain sensitive profile data when no-store is absent.",
    )


def check_web_008(context: CheckContext) -> CheckResult:
    """WEB-008 Diagnostic disclosure on the unauthenticated diagnostics resource."""
    path = context.config.diagnostics_path
    response, error = _request_or_error(
        context, context.public_client, path, "WEB-008", CHECK_TITLES["WEB-008"], "public"
    )
    if error:
        return error
    assert response is not None
    if response.status_code == 404:
        context.mark_not_found(path)
        return CheckResult(
            check_id="WEB-008",
            title=CHECK_TITLES["WEB-008"],
            resource=path,
            auth_context="public",
            status="inconclusive",
            evidence="HTTP 404",
            explanation="Diagnostics resource returned 404, so disclosure could not be assessed.",
        )
    leaked = _contains_debug_trace(response)
    snippet = response.text[:180]
    evidence = _safe_evidence(
        f"HTTP {response.status_code}; body snippet: {snippet}",
        context,
    )
    if leaked:
        return CheckResult(
            check_id="WEB-008",
            title=CHECK_TITLES["WEB-008"],
            resource=path,
            auth_context="public",
            status="fail",
            evidence=evidence,
            explanation="The diagnostic response includes the synthetic debug_trace indicator.",
            remediation="Return a generic error payload without stack traces, debug fields, or internal diagnostic details.",
            severity="medium",
            rationale="Diagnostic traces can reveal implementation details that help an attacker refine further attacks.",
        )
    return CheckResult(
        check_id="WEB-008",
        title=CHECK_TITLES["WEB-008"],
        resource=path,
        auth_context="public",
        status="pass",
        evidence=evidence,
        explanation=(
            "The diagnostics response did not include debug_trace. An HTTP 500 status "
            "alone is not treated as a failure."
        ),
    )


CheckFn = Callable[[CheckContext], CheckResult]

CHECK_REGISTRY: dict[str, CheckFn] = {
    "WEB-001": check_web_001,
    "WEB-002": check_web_002,
    "WEB-003": check_web_003,
    "WEB-004": check_web_004,
    "WEB-005": check_web_005,
    "WEB-006": check_web_006,
    "WEB-007": check_web_007,
    "WEB-008": check_web_008,
}


def checks_for_mode(mode: str) -> tuple[str, ...]:
    """Return the ordered check identifiers for a scan mode."""
    if mode == "public":
        return PUBLIC_CHECKS
    return FULL_CHECKS
