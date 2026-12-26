"""Configurable form login and session verification against /whoami."""

from __future__ import annotations

from dataclasses import dataclass

from scanner.client import (
    ConnectionFailedError,
    HttpClientError,
    HttpResponse,
    OriginViolationError,
    RequestTimeoutError,
    SafeHttpClient,
)
from scanner.models import ScanConfig


@dataclass
class AuthSession:
    """Outcome of a form login plus /whoami role verification."""

    role: str
    verified: bool
    explanation: str
    login_response: HttpResponse | None = None
    whoami_response: HttpResponse | None = None
    client: SafeHttpClient | None = None
    error_status: str | None = None


def _json_authenticated(response: HttpResponse) -> bool | None:
    payload = response.json()
    if isinstance(payload, dict) and "authenticated" in payload:
        return bool(payload.get("authenticated"))
    return None


def _json_role(response: HttpResponse) -> str | None:
    payload = response.json()
    if isinstance(payload, dict) and payload.get("role"):
        return str(payload.get("role"))
    return None


def login_and_verify(
    client: SafeHttpClient,
    config: ScanConfig,
    username: str,
    password: str,
    expected_role: str,
) -> AuthSession:
    """Submit form credentials, then confirm the session role via whoami_path.

    Login success requires HTTP JSON authenticated=true AND a subsequent whoami
    response whose role matches expected_role. Failures do not raise; callers
    mark dependent checks inconclusive.
    """
    form = {
        config.username_field: username,
        config.password_field: password,
    }
    try:
        login_response = client.post(
            config.login_path,
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
    except OriginViolationError as exc:
        return AuthSession(
            role=expected_role,
            verified=False,
            explanation=f"Login blocked by origin policy: {exc}",
            client=client,
            error_status="error",
        )
    except RequestTimeoutError:
        return AuthSession(
            role=expected_role,
            verified=False,
            explanation="Login request timed out before a session could be verified.",
            client=client,
            error_status="error",
        )
    except (ConnectionFailedError, HttpClientError) as exc:
        return AuthSession(
            role=expected_role,
            verified=False,
            explanation=f"Login request failed: {exc}",
            client=client,
            error_status="error",
        )

    authenticated = _json_authenticated(login_response)
    if login_response.status_code != 200 or authenticated is not True:
        return AuthSession(
            role=expected_role,
            verified=False,
            explanation=(
                "Form login did not return authenticated=true, so the "
                f"{expected_role} session could not be established."
            ),
            login_response=login_response,
            client=client,
        )

    try:
        whoami_response = client.get(config.whoami_path)
    except OriginViolationError as exc:
        return AuthSession(
            role=expected_role,
            verified=False,
            explanation=f"Session verification blocked by origin policy: {exc}",
            login_response=login_response,
            client=client,
            error_status="error",
        )
    except RequestTimeoutError:
        return AuthSession(
            role=expected_role,
            verified=False,
            explanation="Session verification timed out while calling whoami.",
            login_response=login_response,
            client=client,
            error_status="error",
        )
    except (ConnectionFailedError, HttpClientError) as exc:
        return AuthSession(
            role=expected_role,
            verified=False,
            explanation=f"Session verification failed: {exc}",
            login_response=login_response,
            client=client,
            error_status="error",
        )

    role = _json_role(whoami_response)
    if whoami_response.status_code != 200 or role != expected_role:
        observed = role or f"HTTP {whoami_response.status_code}"
        return AuthSession(
            role=expected_role,
            verified=False,
            explanation=(
                f"Login appeared successful, but {config.whoami_path} did not "
                f"confirm role '{expected_role}' (observed {observed})."
            ),
            login_response=login_response,
            whoami_response=whoami_response,
            client=client,
        )

    return AuthSession(
        role=expected_role,
        verified=True,
        explanation=f"Verified {expected_role} session via form login and {config.whoami_path}.",
        login_response=login_response,
        whoami_response=whoami_response,
        client=client,
    )
