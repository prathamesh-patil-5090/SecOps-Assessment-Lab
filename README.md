# Web Application Security Assessment Engine

Reusable Flask assessment engine for the local loopback lab. Checks issue HTTP requests directly with `requests` and serialize reports with Jinja2. No third-party vulnerability scanner is wrapped.

## Tested technical decision

**Decision.** Disable automatic redirects in the HTTP client and re-validate scheme, hostname, and port on every hop, following at most five `Location` targets only when they resolve to the exact authorized origin.

**Hypothesis.** `requests` follows redirects by default. If a target (or a compromised intermediary) returns `Location` pointing at another host or port, a naive client could continue the scan off-origin and potentially forward cookies. Manual same-origin following should keep inspection inside the authorized lab origin and surface the violation as a check `error`.

**Observation.** Automated tests start two loopback servers on different ports. The first responds to `/catalog` with `302` and `Location` set to the second origin. The scanner records WEB-001 and WEB-002 as `error`, leaves later public checks intact, and rolls the scan up to `partial`. Raw `Set-Cookie` inspection still works for same-origin login because redirects are not required for the lab contract. Using `response.raw.headers.getlist("Set-Cookie")` preserves `HttpOnly` and `SameSite`; the `requests` cookie jar is used only to send cookies, not to decide those flags.

**Outcome.** Origin enforcement is applied before every request and every redirect. Off-origin hops raise `OriginViolationError` instead of being followed. This is slower than automatic redirects by a few Python comparisons per hop, which is acceptable for an eight-check lab scan.

**References.**
- [Requests: Redirection and History](https://requests.readthedocs.io/en/latest/user/quickstart/#redirection-and-history)
- [OWASP WSTG: Testing for Client-side URL Redirect](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect)
- [MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie)
- [RFC 9110 §15.4 Redirection](https://www.rfc-editor.org/rfc/rfc9110.html#name-redirection-3xx)

## Limitation

Header and status-code inspection cannot prove browser enforcement, JavaScript frame-busting, reverse-proxy header rewriting, or TLS cookie flags. The local lab is HTTP-only, so `Secure` cookie checks are out of scope. A `pass` means the observed response matched the check policy, not that every browser or cache in the path will honor it.

## Concurrent scans

Scan records live in a process-local dict keyed by UUID. Reads and writes take a `threading.Lock`. Flask runs with `threaded=True`, so two dashboard or API requests can scan at the same time. Each scan allocates isolated `requests.Session` objects for public, analyst, and admin traffic; cookie jars are never shared across roles or scan IDs. The store is not durable and is not coordinated across multiple processes—run a single app process for this lab, or replace the dict with an external store before using more than one worker.

## Adding a new check

1. Implement `check_web_00N(context)` in `scanner/checks.py`. Return a `CheckResult` with the required fields; include `severity` and `rationale` only when `status == "fail"`.
2. Register the function in `CHECK_REGISTRY` and append the identifier to `PUBLIC_CHECKS` and/or `FULL_CHECKS`.
3. If the check needs a verified role, read `context.analyst` or `context.admin` and return `inconclusive` when login or `/whoami` failed.
4. Catch client errors through the existing request helper so timeouts, connection failures, and origin violations become `error` without aborting later checks.
5. Add pytest coverage for pass, fail, and missing-prerequisite cases. Reports pick up new results automatically because JSON, HTML, and CSV serialize `ScanRun.results`.
