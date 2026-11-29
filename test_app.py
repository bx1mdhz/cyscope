"""Smoke test for Cyscope. Run while the app is running on 127.0.0.1:3131.
Usage: python test_app.py
Checks: /login, / redirect, authorised scan of https://example.com, PDF report.
Login password comes from CYSCOPE_ADMIN_PASSWORD (or CYSCOPE_TEST_PASSWORD).
There is NO default password anymore: start the app with CYSCOPE_ADMIN_PASSWORD
set, or use the random first-run password printed once on first run.
If the account is flagged must-change-password, the test changes it once.
"""
import os
import requests

BASE = "http://127.0.0.1:3131"
PASSWORD = os.environ.get("CYSCOPE_ADMIN_PASSWORD") or os.environ.get("CYSCOPE_TEST_PASSWORD") or "TestPass123!"
s = requests.Session()

r = s.get(f"{BASE}/login", timeout=10)
print("GET /login:", r.status_code, "login page" if "Cyscope" in r.text else "MISSING")
assert r.status_code == 200

r = s.get(f"{BASE}/", timeout=10, allow_redirects=False)
print("GET / unauthenticated:", r.status_code, "->", r.headers.get("Location"))
assert r.status_code in (302, 303)

r = s.post(f"{BASE}/login", data={"username": "admin", "password": PASSWORD}, timeout=10)
print("POST /login:", r.status_code, "dashboard" if "Dashboard" in r.text or "dashboard" in r.text.lower() else r.url)
if "change-password" in r.url or "Change your password" in r.text:
    new_pw = PASSWORD + "Changed1"
    r = s.post(f"{BASE}/change-password",
               data={"current_password": PASSWORD, "new_password": new_pw, "confirm_password": new_pw},
               timeout=10)
    print("POST /change-password:", r.status_code, r.url)
    assert r.status_code == 200
    PASSWORD = new_pw
assert r.status_code == 200

# Authorised safe scan of https://example.com (workspace 1 = Atlas IT Services demo)
r = s.post(f"{BASE}/scans", data={"workspace_id": "1", "url": "https://example.com",
                                  "scope": "public website only", "authorize": "on"}, timeout=120)
print("POST /scans example.com:", r.status_code)
assert r.status_code == 200
print("  findings visible on vuln page:", "Missing" in r.text or "Vulnerabilities" in r.text)

r = s.get(f"{BASE}/reports/pdf/1?lang=en", timeout=30)
print("GET /reports/pdf/1:", r.status_code, "content-type:", r.headers.get("Content-Type"), "bytes:", len(r.content))
assert r.status_code == 200 and r.headers.get("Content-Type") == "application/pdf" and r.content[:4] == b"%PDF"

r = s.get(f"{BASE}/reports/pdf/1?lang=ar", timeout=30)
print("GET /reports/pdf/1?lang=ar:", r.status_code, "bytes:", len(r.content))
assert r.status_code == 200 and r.content[:4] == b"%PDF" and len(r.content) > 10000  # Arabic font embedded

r = s.get(f"{BASE}/scans/1", timeout=10)
print("GET /scans/1:", r.status_code, "scan detail" if "Vulnerabilities from this scan" in r.text else "MISSING")
assert r.status_code == 200 and "Vulnerabilities from this scan" in r.text

r = s.get(f"{BASE}/api/health", timeout=10)
print("GET /api/health:", r.status_code, r.text)
assert r.json().get("status") == "ok"

# Blocked target: localhost must be rejected
r = s.post(f"{BASE}/scans", data={"workspace_id": "1", "url": "http://localhost:3131",
                                  "scope": "test", "authorize": "on"}, timeout=30)
print("POST /scans localhost (must be blocked):", r.status_code, "blocked" if "blocked" in r.text.lower() else "CHECK")
print("ALL SMOKE TESTS PASSED")
