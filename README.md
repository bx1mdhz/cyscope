# Cyscope — Unified Cybersecurity Risk & Vulnerability Management Platform (Python)

Real, usable Flask + SQLite version. All 8 modules, 21 MVP features, and the
7-step lifecycle: Discover → Detect → Analyse risk → Assign → Track repair →
Rescan & verify → Update posture score.

## Safety — read first
Scanning is **safe / passive only** and only runs on a target you explicitly
authorise in the app (checkbox "I own this asset or have written permission"
+ scope field). Blocked: localhost, private / reserved / loopback IPs,
non-http(s) URLs. No payloads, no exploitation, no brute-force, no SSRF.
Checks: HTTP security headers (incl. Permissions-Policy), TLS certificate
expiry, cookie Secure/HttpOnly flags, open common ports (TCP connect only),
DNS, and exposed files (readme.html, .git/HEAD, wp-config.php, .env — a
finding is recorded ONLY if the file is actually returned with HTTP 200).
Findings report only what was actually observed.

## Real CVE lookup
- The scanner detects the technology from the `Server` / `X-Powered-By`
  headers and the page body (WordPress generator meta, `wp-content`, etc.).
- WordPress: the core version is read from the generator meta, the latest
  version is checked via `api.wordpress.org/core/version-check/1.7/`, and an
  outdated core is flagged. If `CYSCOPE_WPSCAN_TOKEN` is set, the WPScan
  API v3 is queried for version-specific vulnerabilities of the core and of
  detected plugins/themes. Otherwise NVD is used for the detected version.
- Other detected tech (Apache, nginx, PHP, Joomla, Drupal…): the NVD API v2
  (`services.nvd.nist.gov/rest/json/cves/2.0`, `keywordSearch`, 5 results max,
  8 s timeout) is queried for that technology + version. Optional
  `NVD_API_KEY` env var raises the NVD rate limit; no key is required.
- CVE findings are stored in the `vulnerabilities.cve_ref` column and shown
  on the Vulnerabilities page. NVD keyword results are labelled "check it
  applies to your exact version" — keyword search is not a version-exact
  match, so they are possible issues, not confirmed exploits.
- **Offline = no CVE findings.** If NVD / wordpress.org / WPScan cannot be
  reached, the lookup returns nothing and the scan still completes with the
  passive checks above. No CVE is ever invented.
- Env vars: `NVD_API_KEY` (optional), `CYSCOPE_WPSCAN_TOKEN` (optional,
  free token from wpscan.com — only with this are plugin/theme lookups done).

## Install & run
```bash
cd cyscope-python
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:3131
```

## Default login — there is NO default password anymore
- First run: a random 16-character admin password is printed **once** in the
  console (`python app.py` output). Save it — it is never shown again.
  On first login you are forced to change it (current + new password,
  min 8 characters) at `/change-password` before you can reach the dashboard.
  A logged-in user can change it any time from Settings → Change password.
- Or set the password before first run:
  `CYSCOPE_ADMIN_USER` / `CYSCOPE_ADMIN_PASSWORD` (set before first run;
  the user is created on first run).
- Upgrading an old install: if the admin account still uses the old default
  `admin123`, it is detected on startup/login and a password change is forced
  before dashboard access. `admin123` no longer works as a normal login.
- Login rate limiting: 5 failed attempts per IP, then a 5-minute lockout.
- Change the Flask secret with `CYSCOPE_SECRET`. DB path with `CYSCOPE_DB`.

## MFA (TOTP)
Settings → Enable MFA. The secret is shown once — add it to an authenticator
app (Google/Microsoft Authenticator). Login then asks for the 6-digit code.
Requires `pyotp` (in requirements.txt). If pyotp is missing, MFA verification
fails closed and the Settings page says so.

## Demo data (seeded on first run)
- Atlas IT Services — Agadir (MSP, DEMO)
- Boutique Al Amal — small shop, Agadir — DEMO
- Hotel Riad Atlas — DEMO
All demo clients are labelled DEMO. Delete them from Clients if you want a clean start.

## What is wired up
- Login/logout, MFA, audit log (every scan/task/report is logged)
- Workspaces/clients CRUD, assets CRUD (importance 1–5, owner verification)
- Safe scan on an authorised URL → vulnerabilities with CVSS-based risk score
  (CVSS + exposure + exploit availability + asset importance)
- Remediation tasks: assign, deadline, status, proof text; "verified" marks
  the vulnerability fixed and the posture score goes up
- False-positive / accepted-risk marking, scan history + comparison
- **Scans are clickable:** click a scan in Scans to open `/scans/<id>` with only
  that scan's vulnerabilities; Vulnerabilities can also be filtered by scan
  (`/vulnerabilities?scan_id=<id>`). A new scan now lands on its own scan page.
- PDF reports (EN/FR/AR, executive summary) via ReportLab
  - AR reports use DejaVu Sans (Arabic + Latin) with
    arabic-reshaper + python-bidi, so Arabic headings, summary, table headers,
    severity and status render correctly — the old Helvetica font had no
    Arabic glyphs and showed black boxes. The font is bundled in the zip
    download (`fonts/`); on Kali / Linux the app also falls back to the
    system DejaVu fonts, so the GitHub repo does not need binary font files.
- Dashboard posture score (100 − deductions for open findings), CSS-bar charts
- API key (`X-API-Key` → GET /api/vulns), webhooks settings, subscription/usage
- Language switcher EN / FR / AR for main UI labels
- AI Security Assistant: rule-based explanations from the real finding only

## Files
- `app.py` — Flask app, all routes
- `scanner.py` — safe scanner + reference CVE table
- `risk.py` — risk score / severity / posture
- `db.py` — SQLite schema + demo seed
- `i18n.py` — EN/FR/AR strings
- `templates/` — Jinja templates, `static/css/style.css` — dark navy/teal UI
- `test_app.py` — smoke test (run with `python test_app.py` while app runs, or standalone)

## API
- `GET /api/health` → `{"status":"ok"}`
- `GET /api/vulns` with header `X-API-Key: <key from Settings>`
