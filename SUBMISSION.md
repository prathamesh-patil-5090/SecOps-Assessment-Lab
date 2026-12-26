# Submission instructions

Python 3.10 or newer is required. Commands below assume a Windows shell in the project root `D:\SecOps-Assessment-Lab`. On Unix, use `python3` in place of `python` if that is the local interpreter name.

## 1. Install dependencies

```text
python -m pip install -r requirements.txt
```

## 2. Start the local lab

Mixed (intentional weaknesses) on port 8081:

```text
python challenge\lab.py
```

Secure variant on port 8082, in a second terminal:

```text
python challenge\lab.py --variant secure --port 8082
```

Leave the lab running. It binds to loopback only.

## 3. Start the assessment app

```text
python app.py
```

The UI listens on http://127.0.0.1:5000.

## 4. Run pytest

From the project root, with or without the lab already running (tests start their own mock servers):

```text
python -m pytest -q
```

## 5. Run a scan against the local lab

Browser: open http://127.0.0.1:5000, keep the pre-filled defaults (`http://127.0.0.1:8081`, mode `full`, analyst/analyst-lab, admin/admin-lab), and click **Run scan**.

API:

```text
curl -s -X POST http://127.0.0.1:5000/api/scans -H "Content-Type: application/json" -d "{\"target_origin\":\"http://127.0.0.1:8081\",\"mode\":\"full\",\"analyst_username\":\"analyst\",\"analyst_password\":\"analyst-lab\",\"admin_username\":\"admin\",\"admin_password\":\"admin-lab\"}"
```

Copy `scan_id` from the JSON summary.

Secure lab scan: use `http://127.0.0.1:8082` as `target_origin`.

Public mode: set `"mode":"public"` to run WEB-001, WEB-002, WEB-005, and WEB-008 only.

## 6. Fetch JSON, HTML, and CSV outputs

Replace `<scan_id>` with the value returned by the scan.

```text
curl -s http://127.0.0.1:5000/api/scans/<scan_id>
curl -s http://127.0.0.1:5000/api/scans/<scan_id>/report.html
curl -s http://127.0.0.1:5000/api/scans/<scan_id>/report.csv
```

The dashboard also links to the same three URLs after a scan.

## Known limitations

- In-memory scan storage is lost when the Flask process stops and is not shared across multiple worker processes.
- Checks inspect HTTP responses only; they do not execute a browser, so CSP/`X-Frame-Options`/`SameSite` results do not prove client-side enforcement.
- The supplied lab uses HTTP on loopback. `Secure` cookie attributes and certificate validation are outside the required scope.
- Redirect following is capped at five same-origin hops. Off-origin redirects are blocked and recorded as check errors.
- Scan only the supplied loopback lab. Other hosts are outside this submission's testing scope.
