"""Scan orchestrator supporting public and full modes with partial-failure resilience."""

from __future__ import annotations

from uuid import uuid4

from scanner.auth import AuthSession, login_and_verify
from scanner.checks import CHECK_REGISTRY, CheckContext, checks_for_mode
from scanner.client import (
    ConnectionFailedError,
    HttpClientError,
    OriginViolationError,
    RequestTimeoutError,
    SafeHttpClient,
)
from scanner.models import CheckResult, ScanConfig, ScanRun


def _new_client(config: ScanConfig) -> SafeHttpClient:
    return SafeHttpClient(
        authorized_origin=config.target_origin,
        timeout=config.timeout,
        max_redirects=config.max_redirects,
        secrets=config.secret_values(),
    )


def probe_target(config: ScanConfig) -> tuple[bool, str]:
    """Return whether the target origin is reachable enough to start a scan."""
    client = _new_client(config)
    last_error = "Target is completely unreachable."
    try:
        for path in (config.public_path, "/"):
            try:
                client.get(path)
                return True, ""
            except (ConnectionFailedError, RequestTimeoutError) as exc:
                last_error = str(exc)
                continue
            except (OriginViolationError, HttpClientError):
                # The host answered, even if the response was unusable for probing.
                return True, ""
        return False, last_error
    finally:
        client.close()


def _rollup_status(context: CheckContext, results: list[CheckResult], unreachable: bool) -> str:
    if unreachable:
        return "failed"
    if context.resource_errors or context.not_found_resources:
        return "partial"
    if any(result.status == "error" for result in results):
        return "partial"
    return "completed"


def run_scan(config: ScanConfig, scan_id: str | None = None) -> ScanRun:
    """Execute the configured scan and return a ScanRun with isolated HTTP sessions."""
    run_id = scan_id or str(uuid4())
    reachable, probe_error = probe_target(config)
    if not reachable:
        return ScanRun(
            scan_id=run_id,
            status="failed",
            results=[],
            mode=config.mode,
            target_origin=config.target_origin,
            error=probe_error or "Target is completely unreachable.",
        )

    public_client = _new_client(config)
    analyst_client: SafeHttpClient | None = None
    admin_client: SafeHttpClient | None = None
    analyst_session: AuthSession | None = None
    admin_session: AuthSession | None = None
    results: list[CheckResult] = []

    try:
        if config.mode == "full":
            analyst_client = _new_client(config)
            admin_client = _new_client(config)
            analyst_session = login_and_verify(
                analyst_client,
                config,
                config.analyst_username,
                config.analyst_password,
                "analyst",
            )
            admin_session = login_and_verify(
                admin_client,
                config,
                config.admin_username,
                config.admin_password,
                "admin",
            )

        context = CheckContext(
            config=config,
            public_client=public_client,
            analyst=analyst_session,
            admin=admin_session,
        )

        for check_id in checks_for_mode(config.mode):
            check_fn = CHECK_REGISTRY[check_id]
            try:
                result = check_fn(context)
            except Exception as exc:  # noqa: BLE001 - isolate check failures
                result = CheckResult(
                    check_id=check_id,
                    title=check_id,
                    resource="",
                    auth_context="public",
                    status="error",
                    evidence="",
                    explanation=f"Check raised an unexpected error: {exc.__class__.__name__}",
                )
                context.mark_error(check_id, "unexpected")
            results.append(result)

        status = _rollup_status(context, results, unreachable=False)
        return ScanRun(
            scan_id=run_id,
            status=status,
            results=results,
            mode=config.mode,
            target_origin=config.target_origin,
        )
    except (ConnectionFailedError, RequestTimeoutError) as exc:
        if results:
            return ScanRun(
                scan_id=run_id,
                status="partial",
                results=results,
                mode=config.mode,
                target_origin=config.target_origin,
                error=str(exc),
            )
        return ScanRun(
            scan_id=run_id,
            status="failed",
            results=[],
            mode=config.mode,
            target_origin=config.target_origin,
            error=str(exc),
        )
    except Exception as exc:  # noqa: BLE001 - fatal initialization
        return ScanRun(
            scan_id=run_id,
            status="failed" if not results else "partial",
            results=results,
            mode=config.mode,
            target_origin=config.target_origin,
            error=f"Fatal scan initialization error: {exc.__class__.__name__}",
        )
    finally:
        public_client.close()
        if analyst_client is not None:
            analyst_client.close()
        if admin_client is not None:
            admin_client.close()
