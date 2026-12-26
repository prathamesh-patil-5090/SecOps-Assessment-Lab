"""Safe HTTP client with origin enforcement, manual redirects, and secret redaction."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import urljoin, urlparse, urlunparse

import requests


class HttpClientError(Exception):
    """Base error for safe HTTP client failures."""


class OriginViolationError(HttpClientError):
    """Raised when a request or redirect targets a different origin."""


class RequestTimeoutError(HttpClientError):
    """Raised when a request exceeds the configured timeout."""


class ConnectionFailedError(HttpClientError):
    """Raised when the target cannot be reached."""


class TooManyRedirectsError(HttpClientError):
    """Raised when the manual redirect loop exceeds the configured limit."""


def origin_tuple(url: str) -> tuple[str, str, int]:
    """Return (scheme, hostname, port) with default ports filled in."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if parsed.port is not None:
        port = parsed.port
    elif scheme == "https":
        port = 443
    else:
        port = 80
    return scheme, host, port


def redact_cookie_header(raw_header: str, cookie_name: str | None = None) -> str:
    """Redact cookie values while preserving attribute names for inspection evidence."""
    if not raw_header:
        return ""
    parts = [part.strip() for part in raw_header.split(";")]
    if not parts:
        return ""
    name_value = parts[0]
    if "=" in name_value:
        name, _value = name_value.split("=", 1)
        name = name.strip()
        parts[0] = f"{name}=[REDACTED]"
    redacted = [parts[0]]
    for part in parts[1:]:
        if not part:
            continue
        redacted.append(part)
    return "; ".join(redacted)


def redact_secrets(text: str, secrets: tuple[str, ...] | list[str] = ()) -> str:
    """Replace known secret strings in free-form evidence or logs."""
    if not text:
        return ""
    redacted = str(text)
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def extract_set_cookie_headers(response: requests.Response) -> list[str]:
    """Preserve raw Set-Cookie headers, including HttpOnly and SameSite attributes."""
    raw = getattr(response, "raw", None)
    headers = getattr(raw, "headers", None) if raw is not None else None
    if headers is not None:
        if hasattr(headers, "getlist"):
            values = headers.getlist("Set-Cookie") or headers.getlist("set-cookie")
            if values:
                return [str(value) for value in values]
        if hasattr(headers, "get_all"):
            values = headers.get_all("Set-Cookie") or headers.get_all("set-cookie")
            if values:
                return [str(value) for value in values]
    combined = response.headers.get("Set-Cookie")
    if combined:
        return [combined]
    return []


@dataclass
class HttpResponse:
    """Normalized HTTP response used by checks and authentication helpers."""

    url: str
    status_code: int
    headers: dict[str, str]
    set_cookie_headers: list[str]
    body: bytes
    elapsed: float
    redirect_chain: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def header(self, name: str) -> str:
        """Return a response header using case-insensitive lookup."""
        return self.headers.get(name.lower(), "")

    def json(self) -> Any:
        import json

        if not self.body:
            return None
        try:
            return json.loads(self.text)
        except ValueError:
            return None


class SafeHttpClient:
    """HTTP client that never auto-follows redirects and enforces a single origin."""

    def __init__(
        self,
        authorized_origin: str,
        timeout: float = 5.0,
        max_redirects: int = 5,
        secrets: tuple[str, ...] = (),
        max_body_bytes: int = 2_000_000,
    ) -> None:
        self.authorized_origin = authorized_origin.rstrip("/")
        self.authorized_origin_tuple = origin_tuple(self.authorized_origin + "/")
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.secrets = tuple(secrets)
        self.max_body_bytes = max_body_bytes
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.max_redirects = 0

    def close(self) -> None:
        """Release the underlying requests session."""
        self.session.close()

    def absolute_url(self, path_or_url: str) -> str:
        """Resolve a path or URL against the authorized origin."""
        if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
            return path_or_url
        if not path_or_url.startswith("/"):
            path_or_url = "/" + path_or_url
        return self.authorized_origin + path_or_url

    def assert_authorized_origin(self, url: str) -> None:
        """Reject any URL whose scheme, hostname, or port differs from the target."""
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise OriginViolationError(f"URL is not an absolute HTTP(S) origin: {url}")
        if origin_tuple(url) != self.authorized_origin_tuple:
            raise OriginViolationError(
                f"Refusing request outside authorized origin {self.authorized_origin}"
            )

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        data: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        allow_redirects: bool = True,
    ) -> HttpResponse:
        """Issue a request, manually following same-origin redirects only."""
        url = self.absolute_url(path_or_url)
        self.assert_authorized_origin(url)
        current_method = method.upper()
        current_data = data
        redirect_chain: list[str] = []
        hops = 0

        while True:
            self.assert_authorized_origin(url)
            raw_response = self._send(current_method, url, current_data, headers)
            if (
                allow_redirects
                and raw_response.status_code in {301, 302, 303, 307, 308}
                and raw_response.headers.get("Location")
            ):
                location = raw_response.headers.get("Location", "")
                next_url = urljoin(url, location)
                hops += 1
                if hops > self.max_redirects:
                    raise TooManyRedirectsError(
                        f"Exceeded maximum of {self.max_redirects} redirects"
                    )
                try:
                    self.assert_authorized_origin(next_url)
                except OriginViolationError as exc:
                    raise OriginViolationError(
                        "Redirect left the authorized origin and was blocked"
                    ) from exc
                redirect_chain.append(self._safe_url(next_url))
                if raw_response.status_code in {301, 302, 303} and current_method != "HEAD":
                    current_method = "GET"
                    current_data = None
                url = next_url
                continue
            return self._normalize(raw_response, redirect_chain)

    def get(self, path_or_url: str, **kwargs: Any) -> HttpResponse:
        """GET helper."""
        return self.request("GET", path_or_url, **kwargs)

    def post(self, path_or_url: str, **kwargs: Any) -> HttpResponse:
        """POST helper."""
        return self.request("POST", path_or_url, **kwargs)

    def _send(
        self,
        method: str,
        url: str,
        data: Mapping[str, Any] | None,
        headers: Mapping[str, str] | None,
    ) -> requests.Response:
        request_headers = {"User-Agent": "SecOpsAssessmentEngine/1.0"}
        if headers:
            request_headers.update(headers)
        try:
            return self.session.request(
                method=method,
                url=url,
                data=data,
                headers=request_headers,
                timeout=self.timeout,
                allow_redirects=False,
                stream=False,
            )
        except requests.Timeout as exc:
            raise RequestTimeoutError(
                f"Request timed out after {self.timeout} seconds"
            ) from exc
        except requests.ConnectionError as exc:
            raise ConnectionFailedError("Target connection failed") from exc
        except requests.RequestException as exc:
            raise HttpClientError(f"HTTP request failed: {exc.__class__.__name__}") from exc

    def _normalize(
        self, response: requests.Response, redirect_chain: list[str]
    ) -> HttpResponse:
        body = response.content[: self.max_body_bytes]
        header_map = {key.lower(): value for key, value in response.headers.items()}
        set_cookies = extract_set_cookie_headers(response)
        if set_cookies:
            header_map["set-cookie"] = "; ".join(
                redact_cookie_header(item) for item in set_cookies
            )
        return HttpResponse(
            url=self._safe_url(response.url),
            status_code=response.status_code,
            headers=header_map,
            set_cookie_headers=set_cookies,
            body=body,
            elapsed=response.elapsed.total_seconds() if response.elapsed else 0.0,
            redirect_chain=redirect_chain,
        )

    def _safe_url(self, url: str) -> str:
        parsed = urlparse(url)
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", parsed.query, ""))
