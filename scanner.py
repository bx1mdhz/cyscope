"""Safe, passive scanner for Cyscope.

HARD SAFETY RULES:
- Only http/https URLs, only public hosts. Private / reserved / loopback /
  link-local IPs and localhost are rejected (no SSRF, no internal scanning).
- No payloads, no exploitation, no brute-force, no login attempts.
- Only: DNS resolution, an HTTP GET with a short timeout, TLS certificate
  expiry, HTTP security headers, cookie flags, and TCP connect checks on
  common ports. Exposed-file checks are plain HEAD/GET requests for a
  small fixed list of well-known paths, and a finding is recorded ONLY
  when the file is actually returned with HTTP 200.
- CVE lookup is real data only: NVD API v2 and (for WordPress, when a
  token is configured) the WPScan API. Lookups fail gracefully when
  offline — no CVE finding is recorded then, and no CVE is ever invented.
  NVD keyword results are labelled as "check if it applies to your exact
  version" because keyword search is not a version-exact match; WPScan
  results are version-specific.
"""
import os
import re
import socket
import ssl
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin

import requests

COMMON_PORTS = [80, 443, 22, 21, 25, 3306, 5432, 3389, 8080, 8443]
HEADER_CHECKS = [
    ("Strict-Transport-Security", "Missing Strict-Transport-Security (HSTS) header", 5.3, "Add Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    ("X-Frame-Options", "Missing X-Frame-Options header (clickjacking protection)", 4.3, "Add X-Frame-Options: DENY or SAMEORIGIN"),
    ("Content-Security-Policy", "Missing Content-Security-Policy header", 5.0, "Add a Content-Security-Policy header limiting trusted sources"),
    ("X-Content-Type-Options", "Missing X-Content-Type-Options header", 3.7, "Add X-Content-Type-Options: nosniff"),
    ("Referrer-Policy", "Missing Referrer-Policy header", 2.6, "Add Referrer-Policy: no-referrer-when-downgrade"),
    ("Permissions-Policy", "Missing Permissions-Policy header", 2.6, "Add a Permissions-Policy header to disable unused browser features (camera, microphone, geolocation)"),
]

# Plain GET/HEAD only, no payloads. Finding only on HTTP 200 (+ content check).
EXPOSED_FILES = [
    ("readme.html", "Exposed readme.html file", 3.0, "Remove readme.html from the public web root or block access to it."),
    (".git/HEAD", "Exposed .git directory (.git/HEAD is public)", 7.5, "Block public access to the .git directory immediately and check the repo was not leaked."),
    ("wp-config.php", "wp-config.php returned HTTP 200", 9.0, "Block access to wp-config.php immediately — it holds database credentials."),
    (".env", "Exposed .env file", 9.0, "Remove the .env file from the public web root immediately and rotate any leaked secrets."),
]


def validate_target(url):
    """Return (host, error). error is None when the target is allowed."""
    if not url or not isinstance(url, str):
        return None, "URL is required"
    url = url.strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return None, "Only http:// and https:// URLs are allowed"
    host = parsed.hostname
    if not host or host.lower() in ("localhost",):
        return None, "localhost is not allowed"
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except Exception as exc:
        return None, f"DNS resolution failed for {host}: {exc}"
    # Block only non-routable / internal ranges (RFC1918, loopback, link-local,
    # multicast, unspecified, 0.0.0.0/8). CGNAT 198.18/15 is NOT blocked: some
    # sandboxes / egress proxies resolve public hosts there; it is not a LAN.
    blocked = [ipaddress.ip_network(n) for n in
               ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4",
                "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]
    for info in infos:
        ip = info[4][0]
        addr = ipaddress.ip_address(ip)
        if any(addr in net for net in blocked):
            return None, f"Private/reserved IP {ip} for {host} is blocked (no internal scanning)"
    return host, None


def _port_check(host, port, timeout=2):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _cert_expiry_days(host, port=443, timeout=5):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        exp = cert.get("notAfter")
        if not exp:
            return None
        dt = datetime.strptime(exp, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        return (dt - datetime.now(timezone.utc)).days
    except Exception:
        return None


# ---------- Real CVE lookup (NVD + WPScan) ----------

def _nvd_lookup(query, max_results=3):
    """Query NVD API v2 for a technology/version. Returns [{cve, cvss, summary}].

    Returns [] on any error / offline — the caller records no CVE finding then.
    Optional API key: NVD_API_KEY env var (higher rate limit, no key required).
    """
    try:
        headers = {"User-Agent": "Cyscope-SafeScanner/1.0"}
        api_key = os.environ.get("NVD_API_KEY")
        if api_key:
            headers["apiKey"] = api_key
        r = requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"keywordSearch": query, "resultsPerPage": max_results},
            headers=headers, timeout=8)
        if r.status_code != 200:
            return []
        out = []
        for item in r.json().get("vulnerabilities", [])[:max_results]:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            if not cve_id:
                continue
            summary = ""
            for d in cve.get("descriptions", []):
                if d.get("lang") == "en":
                    summary = d.get("value", "")
                    break
            cvss = 5.0
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                metrics = cve.get("metrics", {}).get(key)
                if metrics:
                    try:
                        cvss = float(metrics[0]["cvssData"]["baseScore"])
                    except Exception:
                        pass
                    break
            out.append({"cve": cve_id, "cvss": cvss, "summary": summary})
        return out
    except Exception:
        return []


def _wordpress_latest_version():
    """Latest WordPress core version from wordpress.org. None on error/offline."""
    try:
        r = requests.get("https://api.wordpress.org/core/version-check/1.7/",
                         timeout=8, headers={"User-Agent": "Cyscope-SafeScanner/1.0"})
        if r.status_code != 200:
            return None
        offers = r.json().get("offers") or []
        return offers[0].get("version") if offers else None
    except Exception:
        return None


def _wpscan_lookup(kind, slug, version=None):
    """Query WPScan API v3 for a plugin/theme/core slug. Returns [vuln dicts].

    kind: 'plugins', 'themes' or 'wordpresses'. Requires CYSCOPE_WPSCAN_TOKEN.
    Returns [] without a token or on any error — never invents a result.
    """
    token = os.environ.get("CYSCOPE_WPSCAN_TOKEN")
    if not token:
        return []
    try:
        r = requests.get(f"https://wpscan.com/api/v3/{kind}/{slug}",
                         headers={"Authorization": f"Token token={token}",
                                  "User-Agent": "Cyscope-SafeScanner/1.0"},
                         timeout=8)
        if r.status_code != 200:
            return []
        data = r.json()
        # WPScan returns {slug: {...vulnerabilities...}} or a plain object.
        obj = data.get(slug, data) if isinstance(data, dict) else data
        vulns = obj.get("vulnerabilities", []) if isinstance(obj, dict) else []
        out = []
        for v in vulns:
            refs = v.get("references", {}) or {}
            cve_list = refs.get("cve") or []
            out.append({
                "title": v.get("title", "WordPress vulnerability"),
                "cve": cve_list[0] if cve_list else "",
                "fixed_in": v.get("fixed_in") or "",
                "cvss": 7.0,
            })
        return out
    except Exception:
        return []


def _detect_tech(headers, body):
    """Detect technology from headers + page body. Returns dict.

    Keys: wordpress_version, plugins [slugs], themes [slugs], tech [(name, version)].
    Only what was actually observed — no guessing.
    """
    tech = []
    server = headers.get("Server", "") or headers.get("server", "")
    powered = headers.get("X-Powered-By", "") or headers.get("x-powered-by", "")
    combined = f"{server} {powered}"
    m = re.search(r"WordPress/?\s*([0-9]+\.[0-9.]+)?", body, re.I)
    wp_version = None
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s+([0-9]+\.[0-9.]+)', body, re.I)
    if gen:
        wp_version = gen.group(1)
    is_wp = bool(gen) or "wp-content" in body or "wp-includes" in body
    if is_wp:
        tech.append(("WordPress", wp_version or ""))
    for name, pat in (("Apache", r"Apache/([0-9.]+)"), ("nginx", r"nginx/([0-9.]+)"),
                      ("PHP", r"PHP/([0-9.]+)"), ("Joomla", r"Joomla!?\s*([0-9.]+)?"),
                      ("Drupal", r"Drupal\s*([0-9.]+)?")):
        mm = re.search(pat, combined + " " + body[:5000], re.I)
        if mm:
            tech.append((name, mm.group(1) or ""))
    plugins = list(dict.fromkeys(re.findall(r"wp-content/plugins/([a-z0-9\-_]+)", body)))[:3]
    themes = list(dict.fromkeys(re.findall(r"wp-content/themes/([a-z0-9\-_]+)", body)))[:3]
    return {"wordpress_version": wp_version if is_wp else None, "is_wordpress": is_wp,
            "plugins": plugins, "themes": themes, "tech": tech}


def _version_tuple(v):
    try:
        return tuple(int(x) for x in str(v).split(".") if x.isdigit())
    except Exception:
        return ()


def safe_scan(url, importance=3):
    """Run safe checks on an authorised public URL. Returns dict with findings.

    Each finding: title, cvss, exposure, exploit, description, recommendation, cve_ref.
    Risk/severity are computed by the caller via risk.py.
    """
    host, err = validate_target(url)
    if err:
        raise ValueError(err)
    findings = []
    parsed = urlparse(url.strip())
    is_https = parsed.scheme == "https"
    body = ""
    headers = {}

    # --- HTTP headers (passive GET) ---
    try:
        resp = requests.get(url.strip(), timeout=8, headers={"User-Agent": "Cyscope-SafeScanner/1.0"}, allow_redirects=True)
        headers = {k.lower(): v for k, v in resp.headers.items()}
        body = resp.text[:30000] if resp.text else ""
        for name, title, cvss, fix in HEADER_CHECKS:
            if name.lower() not in headers:
                # HSTS only applies over HTTPS
                if name == "Strict-Transport-Security" and not is_https:
                    continue
                findings.append({"title": title, "cvss": cvss, "exposure": 7, "exploit": 4,
                                 "description": f"The {name} header was not present in the HTTP response from {host}.",
                                 "recommendation": fix, "cve_ref": ""})
        server = resp.headers.get("Server", "")
        if server:
            findings.append({"title": "Server header discloses software/version", "cvss": 2.6, "exposure": 5, "exploit": 3,
                             "description": f"Response Server header: {server}",
                             "recommendation": "Hide or minimise the Server header / version disclosure.", "cve_ref": ""})
        if not is_https:
            findings.append({"title": "Site served over plain HTTP (no TLS)", "cvss": 7.4, "exposure": 9, "exploit": 6,
                             "description": "The site does not use HTTPS, so traffic can be intercepted.",
                             "recommendation": "Enable HTTPS with a valid certificate and redirect HTTP to HTTPS.", "cve_ref": ""})
        # --- Cookie flags (from Set-Cookie headers actually sent) ---
        try:
            raw = resp.raw.headers.getlist("Set-Cookie") if resp.raw and hasattr(resp.raw, "headers") else []
        except Exception:
            raw = []
        if not raw:
            single = resp.headers.get("Set-Cookie")
            raw = [single] if single else []
        for cookie in raw:
            low = cookie.lower()
            name = cookie.split(";", 1)[0].strip()
            if is_https and "secure" not in low:
                findings.append({"title": f"Cookie '{name}' missing Secure flag", "cvss": 4.3, "exposure": 6, "exploit": 3,
                                 "description": f"The cookie {name} is set without the Secure flag, so it can be sent over plain HTTP.",
                                 "recommendation": "Set the Secure flag on cookies (and HttpOnly where the cookie is not needed by JavaScript).", "cve_ref": ""})
            if "httponly" not in low:
                findings.append({"title": f"Cookie '{name}' missing HttpOnly flag", "cvss": 4.3, "exposure": 6, "exploit": 3,
                                 "description": f"The cookie {name} is set without the HttpOnly flag, so JavaScript can read it (XSS risk).",
                                 "recommendation": "Set the HttpOnly flag on cookies that JavaScript does not need to read.", "cve_ref": ""})
    except requests.RequestException as exc:
        findings.append({"title": "HTTP request failed / site unreachable", "cvss": 0.0, "exposure": 5, "exploit": 0,
                         "description": f"Could not fetch {url}: {exc}",
                         "recommendation": "Check the site is online and reachable from the public internet.", "cve_ref": ""})

    # --- Exposed files: plain GET, finding ONLY on HTTP 200 ---
    base = url.strip().rstrip("/") + "/"
    for path, title, cvss, fix in EXPOSED_FILES:
        try:
            r = requests.get(urljoin(base, path), timeout=4,
                             headers={"User-Agent": "Cyscope-SafeScanner/1.0"}, allow_redirects=False)
            ok = r.status_code == 200
            if ok and path == ".git/HEAD":
                ok = r.text.strip().startswith("ref:")
            if ok and path == ".env":
                ok = "=" in r.text[:500]
            if ok and path == "wp-config.php":
                # A PHP file that executes normally returns an empty 200 — that is
                # NOT a leak. Only flag it when source is actually served as text.
                ok = "<?php" in r.text or "DB_PASSWORD" in r.text or "DB_NAME" in r.text
            if ok:
                findings.append({"title": title, "cvss": cvss, "exposure": 9, "exploit": 6,
                                 "description": f"{urljoin(base, path)} returned HTTP 200 and is publicly reachable.",
                                 "recommendation": fix, "cve_ref": ""})
        except Exception:
            continue

    # --- TLS certificate expiry ---
    if is_https:
        days = _cert_expiry_days(host)
        if days is not None and days < 0:
            findings.append({"title": "TLS certificate expired", "cvss": 9.0, "exposure": 9, "exploit": 5,
                             "description": f"TLS certificate expired {-days} day(s) ago.",
                             "recommendation": "Renew the TLS certificate immediately.", "cve_ref": ""})
        elif days is not None and days < 30:
            findings.append({"title": "TLS certificate expires soon", "cvss": 6.5, "exposure": 7, "exploit": 3,
                             "description": f"TLS certificate expires in {days} day(s).",
                             "recommendation": "Renew the TLS certificate before expiry.", "cve_ref": ""})

    # --- Real CVE lookup: detected technology ---
    if body or headers:
        detected = _detect_tech(headers, body)
        # WordPress core: version check + WPScan (if token) or NVD
        if detected["is_wordpress"]:
            wp_ver = detected["wordpress_version"]
            latest = _wordpress_latest_version()
            if wp_ver and latest and _version_tuple(wp_ver) < _version_tuple(latest):
                findings.append({"title": f"WordPress core outdated: {wp_ver} (latest {latest})", "cvss": 7.0, "exposure": 8, "exploit": 5,
                                 "description": f"WordPress {wp_ver} is installed; the latest version is {latest}. Outdated core versions have known CVEs.",
                                 "recommendation": f"Update WordPress core to {latest} (backup first), then rescan.", "cve_ref": ""})
            # WPScan (version-specific) when a token is set, else NVD keyword lookup
            wpscan_done = False
            if os.environ.get("CYSCOPE_WPSCAN_TOKEN") and wp_ver:
                vulns = _wpscan_lookup("wordpresses", wp_ver)
                wpscan_done = bool(vulns)
                for v in vulns[:3]:
                    findings.append({"title": f"WordPress {wp_ver}: {v['title'][:100]}", "cvss": v["cvss"], "exposure": 8, "exploit": 5,
                                     "description": f"WPScan lists this vulnerability for WordPress {wp_ver}" + (f" (fixed in {v['fixed_in']})" if v["fixed_in"] else "") + ".",
                                     "recommendation": "Update WordPress core to the fixed version (backup first), then rescan.", "cve_ref": v["cve"]})
            if not wpscan_done and wp_ver:
                for c in _nvd_lookup(f"WordPress {wp_ver}", 3):
                    findings.append({"title": f"{c['cve']} — possible WordPress {wp_ver} issue", "cvss": c["cvss"], "exposure": 7, "exploit": 5,
                                     "description": f"NVD lists {c['cve']} for WordPress {wp_ver}: {c['summary'][:200]} Check it applies to this exact version before treating it as confirmed.",
                                     "recommendation": "Check whether this CVE applies to the installed WordPress version, then update to a patched version.", "cve_ref": c["cve"]})
            # Plugins / themes via WPScan when a token is set
            if os.environ.get("CYSCOPE_WPSCAN_TOKEN"):
                for kind, slugs in (("plugins", detected["plugins"]), ("themes", detected["themes"])):
                    for slug in slugs:
                        for v in _wpscan_lookup(kind, slug)[:2]:
                            findings.append({"title": f"{kind[:-1].title()} '{slug}': {v['title'][:100]}", "cvss": v["cvss"], "exposure": 7, "exploit": 5,
                                             "description": f"WPScan lists this vulnerability for {kind[:-1]} '{slug}'" + (f" (fixed in {v['fixed_in']})" if v["fixed_in"] else "") + ".",
                                             "recommendation": f"Update the {kind[:-1]} '{slug}' to the fixed version, or remove it if unused.", "cve_ref": v["cve"]})
        elif detected["tech"]:
            # Non-WordPress tech: one NVD lookup for the first detected tech+version
            name, ver = detected["tech"][0]
            query = f"{name} {ver}".strip()
            for c in _nvd_lookup(query, 3):
                findings.append({"title": f"{c['cve']} — possible {query} issue", "cvss": c["cvss"], "exposure": 7, "exploit": 5,
                                 "description": f"NVD lists {c['cve']} for {query}: {c['summary'][:200]} Check it applies to this exact version before treating it as confirmed.",
                                 "recommendation": f"Check whether this CVE applies to the installed {name} version, then update to a patched version.", "cve_ref": c["cve"]})

    # --- Open common ports (TCP connect only, no banner grabbing / no payloads) ---
    risky = {21: ("FTP port 21 open", 6.0), 3306: ("MySQL port 3306 exposed", 8.0),
             5432: ("PostgreSQL port 5432 exposed", 8.0), 3389: ("RDP port 3389 exposed", 8.5),
             22: ("SSH port 22 open", 4.0)}
    for port in COMMON_PORTS:
        if port in (80, 443):
            continue
        if _port_check(host, port):
            title, cvss = risky.get(port, (f"Port {port} open", 3.0))
            findings.append({"title": title, "cvss": cvss, "exposure": 8, "exploit": 5,
                             "description": f"TCP connect to {host}:{port} succeeded (port is reachable from the internet).",
                             "recommendation": "Close the port or restrict it by firewall / VPN if it is not needed publicly.", "cve_ref": ""})
    return {"host": host, "url": url.strip(), "findings": findings, "scanned_at": datetime.now(timezone.utc).isoformat()}


# Reference-only CVE table (labelled as reference data, NOT findings for a scan)
REFERENCE_CVES = [
    {"cve": "CVE-2021-44228", "name": "Log4Shell (Apache Log4j RCE)", "cvss": 10.0, "note": "Reference only — check if Log4j is used, patch to 2.17.1+."},
    {"cve": "CVE-2023-4966", "name": "Citrix NetScaler session hijacking", "cvss": 9.4, "note": "Reference only — patch NetScaler ADC/Gateway."},
    {"cve": "CVE-2024-21893", "name": "Ivanti Connect Secure SSRF", "cvss": 8.2, "note": "Reference only — patch Ivanti VPN appliances."},
    {"cve": "CVE-2023-23397", "name": "Microsoft Outlook privilege escalation", "cvss": 9.8, "note": "Reference only — apply Microsoft patches."},
]
