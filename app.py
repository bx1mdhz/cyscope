"""Cyscope — Unified Cybersecurity Risk & Vulnerability Management Platform.
Flask + SQLite. Run: python app.py  -> http://127.0.0.1:3131
NO default password: on first run a random 16-char admin password is printed
ONCE to the console and must be changed on first login. Or set it before
first run via CYSCOPE_ADMIN_USER / CYSCOPE_ADMIN_PASSWORD env vars.
Scanning is safe/passive only and requires explicit owner authorisation in the UI.
"""
import os
import secrets
import time
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, jsonify, g
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_db, init_db, audit_log
from risk import risk_score, severity_for, posture_score
from scanner import safe_scan, validate_target, REFERENCE_CVES
from i18n import t

try:
    import pyotp
    HAS_PYOTP = True
except Exception:
    pyotp = None
    HAS_PYOTP = False

app = Flask(__name__)
app.secret_key = os.environ.get("CYSCOPE_SECRET", secrets.token_hex(32))


@app.before_request
def _db():
    g.db = get_db()


@app.teardown_appcontext
def _close(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def login_required(f):
    @wraps(f)
    def w(*a, **kw):
        if "user" not in session:
            return redirect(url_for("login"))
        # A user flagged must-change-password may only visit change-password.
        try:
            row = g.db.execute("SELECT must_change_password FROM users WHERE username=?", (session["user"],)).fetchone()
            if row and row["must_change_password"]:
                return redirect(url_for("change_password"))
        except Exception:
            pass
        return f(*a, **kw)
    return w


# --- Login rate limiting: 5 failed attempts per IP, then 5-minute lockout (in memory) ---
_FAILED_LOGINS = {}  # ip -> [count, locked_until_epoch]
_MAX_FAILED = 5
_LOCKOUT_SECONDS = 300


def _login_locked(ip):
    entry = _FAILED_LOGINS.get(ip)
    if not entry:
        return False
    count, locked_until = entry
    if locked_until and time.time() < locked_until:
        return True
    if locked_until and time.time() >= locked_until:
        _FAILED_LOGINS.pop(ip, None)
    return False


def _record_failed_login(ip):
    count, _ = _FAILED_LOGINS.get(ip, (0, 0))
    count += 1
    locked_until = time.time() + _LOCKOUT_SECONDS if count >= _MAX_FAILED else 0
    _FAILED_LOGINS[ip] = [count, locked_until]


def _clear_failed_logins(ip):
    _FAILED_LOGINS.pop(ip, None)


def lang():
    return session.get("lang", "en")


@app.context_processor
def inject():
    return {"T": lambda k: t(lang(), k), "lang": lang()}


def open_vulns(workspace_id=None):
    q = "SELECT * FROM vulnerabilities WHERE status IN ('open','accepted') "
    args = []
    if workspace_id:
        q += "AND workspace_id=? "
        args.append(workspace_id)
    return g.db.execute(q, args).fetchall()


def workspace_posture(ws_id):
    return posture_score([dict(r) for r in open_vulns(ws_id)])


# ---------- Auth ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        if _login_locked(ip):
            flash("Too many failed login attempts. Try again in 5 minutes.", "error")
            return render_template("login.html")
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        row = g.db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        if row and check_password_hash(row["password_hash"], p):
            _clear_failed_logins(ip)
            # Old default password, or a first-run generated password:
            # force a change before any dashboard access.
            must_change = False
            try:
                must_change = bool(row["must_change_password"])
            except Exception:
                must_change = False
            if not must_change and check_password_hash(row["password_hash"], "admin123"):
                must_change = True
                g.db.execute("UPDATE users SET must_change_password=1 WHERE username=?", (u,))
                g.db.commit()
            if must_change:
                session["must_change_user"] = u
                flash("You must change your password before continuing.", "error")
                return redirect(url_for("change_password"))
            if row["mfa_enabled"]:
                session["mfa_user"] = u
                return redirect(url_for("mfa"))
            session["user"] = u
            audit_log(u, "login", "User logged in")
            return redirect(url_for("dashboard"))
        _record_failed_login(ip)
        flash("Invalid username or password", "error")
    return render_template("login.html")


@app.route("/change-password", methods=["GET", "POST"])
def change_password():
    """Forced on first login / old-default-password accounts, and for any logged-in user.

    Current + new password (min 8 chars), hashed with werkzeug, audit-logged,
    and clears the must-change flag.
    """
    u = session.get("must_change_user") or session.get("user")
    if not u:
        return redirect(url_for("login"))
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        row = g.db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        if not row or not check_password_hash(row["password_hash"], current):
            flash("Current password is wrong.", "error")
            return render_template("change_password.html")
        if len(new) < 8:
            flash("New password must be at least 8 characters.", "error")
            return render_template("change_password.html")
        if new != confirm:
            flash("New passwords do not match.", "error")
            return render_template("change_password.html")
        if new == current:
            flash("New password must be different from the current one.", "error")
            return render_template("change_password.html")
        g.db.execute("UPDATE users SET password_hash=?, must_change_password=0 WHERE username=?",
                     (generate_password_hash(new), u))
        g.db.commit()
        audit_log(u, "password.change", "Password changed, must-change flag cleared")
        session.pop("must_change_user", None)
        session["user"] = u
        flash("Password changed. Please log in with your new password if asked.", "ok")
        return redirect(url_for("dashboard"))
    return render_template("change_password.html")


@app.route("/mfa", methods=["GET", "POST"])
def mfa():
    u = session.get("mfa_user")
    if not u:
        return redirect(url_for("login"))
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        row = g.db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        ok = False
        if HAS_PYOTP and row and row["mfa_secret"]:
            ok = pyotp.TOTP(row["mfa_secret"]).verify(code, valid_window=1)
        if ok:
            session["user"] = u
            session.pop("mfa_user", None)
            return redirect(url_for("dashboard"))
        flash("Invalid MFA code", "error")
    return render_template("mfa.html", has_pyotp=HAS_PYOTP)


@app.route("/logout")
def logout():
    audit_log(session.get("user", "?"), "logout", "")
    session.clear()
    return redirect(url_for("login"))


@app.route("/lang/<code>")
def set_lang(code):
    if code in ("en", "fr", "ar"):
        session["lang"] = code
    return redirect(request.referrer or url_for("dashboard"))


# ---------- Dashboard ----------
@app.route("/")
@login_required
def dashboard():
    wss = g.db.execute("SELECT * FROM workspaces ORDER BY id").fetchall()
    vulns = g.db.execute("SELECT * FROM vulnerabilities ORDER BY risk_score DESC LIMIT 10").fetchall()
    tasks = g.db.execute("SELECT * FROM tasks ORDER BY deadline LIMIT 10").fetchall()
    scans = g.db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 5").fetchall()
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in open_vulns():
        counts[v["severity"].lower()] = counts.get(v["severity"].lower(), 0) + 1
    posture = workspace_posture(None)
    return render_template("dashboard.html", workspaces=wss, vulns=vulns, tasks=tasks, scans=scans,
                           counts=counts, posture=posture, total_open=sum(counts.values()))


# ---------- Workspaces / clients ----------
@app.route("/clients", methods=["GET", "POST"])
@login_required
def clients():
    if request.method == "POST":
        g.db.execute("INSERT INTO workspaces(name,type,city,contact) VALUES(?,?,?,?)",
                     (request.form["name"], request.form.get("type", "client"),
                      request.form.get("city", ""), request.form.get("contact", "")))
        g.db.commit()
        audit_log(session["user"], "workspace.create", request.form["name"])
        return redirect(url_for("clients"))
    wss = g.db.execute("SELECT * FROM workspaces ORDER BY id").fetchall()
    out = []
    for w in wss:
        d = dict(w)
        d["posture"] = workspace_posture(w["id"])
        d["assets"] = g.db.execute("SELECT COUNT(*) c FROM assets WHERE workspace_id=?", (w["id"],)).fetchone()["c"]
        out.append(d)
    return render_template("clients.html", workspaces=out)


@app.route("/clients/<int:wid>/delete", methods=["POST"])
@login_required
def delete_client(wid):
    g.db.execute("DELETE FROM workspaces WHERE id=?", (wid,))
    g.db.commit()
    audit_log(session["user"], "workspace.delete", str(wid))
    return redirect(url_for("clients"))


# ---------- Assets ----------
@app.route("/assets", methods=["GET", "POST"])
@login_required
def assets():
    if request.method == "POST":
        g.db.execute("INSERT INTO assets(workspace_id,name,url,host,asset_type,importance,owner_verified) VALUES(?,?,?,?,?,?,?)",
                     (request.form["workspace_id"], request.form["name"], request.form["url"].strip(),
                      request.form["url"].strip(), request.form.get("asset_type", "website"),
                      int(request.form.get("importance", 3)), 1 if request.form.get("owner_verified") else 0))
        g.db.commit()
        audit_log(session["user"], "asset.create", request.form["name"])
        return redirect(url_for("assets"))
    items = g.db.execute("SELECT a.*, w.name ws FROM assets a LEFT JOIN workspaces w ON w.id=a.workspace_id ORDER BY a.id DESC").fetchall()
    wss = g.db.execute("SELECT * FROM workspaces").fetchall()
    return render_template("assets.html", assets=items, workspaces=wss)


@app.route("/assets/<int:aid>/delete", methods=["POST"])
@login_required
def delete_asset(aid):
    g.db.execute("DELETE FROM assets WHERE id=?", (aid,))
    g.db.commit()
    return redirect(url_for("assets"))


# ---------- Scan ----------
@app.route("/scans", methods=["GET", "POST"])
@login_required
def scans():
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        ws_id = int(request.form.get("workspace_id"))
        asset_id = request.form.get("asset_id") or None
        # Authorisation is mandatory in the UI (checkbox + scope)
        if not request.form.get("authorize"):
            flash("You must confirm you own this asset or have written permission to scan it.", "error")
            return redirect(url_for("scans"))
        scope = request.form.get("scope", "").strip()
        host, err = validate_target(url)
        if err:
            flash(f"Scan blocked: {err}", "error")
            return redirect(url_for("scans"))
        asset = None
        if asset_id:
            asset = g.db.execute("SELECT * FROM assets WHERE id=?", (asset_id,)).fetchone()
        importance = asset["importance"] if asset else 3
        before = workspace_posture(ws_id)
        try:
            result = safe_scan(url, importance)
        except ValueError as exc:
            flash(f"Scan blocked: {exc}", "error")
            return redirect(url_for("scans"))
        cur = g.db.execute("INSERT INTO scans(workspace_id,asset_id,target,status,findings_count,posture_before) VALUES(?,?,?,?,?,?)",
                           (ws_id, asset_id, url, "completed", len(result["findings"]), before))
        scan_id = cur.lastrowid
        for f in result["findings"]:
            rs = risk_score(f["cvss"], f["exposure"], f["exploit"], importance)
            g.db.execute("INSERT INTO vulnerabilities(scan_id,asset_id,workspace_id,title,severity,cvss,exposure,exploit,risk_score,status,description,recommendation,cve_ref) VALUES(?,?,?,?,?,?,?,?,?, 'open',?,?,?)",
                         (scan_id, asset_id, ws_id, f["title"], severity_for(rs), f["cvss"], f["exposure"], f["exploit"], rs, f["description"], f["recommendation"], f.get("cve_ref", "")))
        after = workspace_posture(ws_id)
        g.db.execute("UPDATE scans SET posture_after=? WHERE id=?", (after, scan_id))
        g.db.commit()
        audit_log(session["user"], "scan.run", f"{url} scope={scope} findings={len(result['findings'])}")
        flash(f"Scan complete: {len(result['findings'])} finding(s) on {host}. Posture {before} -> {after}.", "ok")
        return redirect(url_for("scan_detail", scan_id=scan_id))
    items = g.db.execute("SELECT s.*, w.name ws FROM scans s LEFT JOIN workspaces w ON w.id=s.workspace_id ORDER BY s.id DESC").fetchall()
    wss = g.db.execute("SELECT * FROM workspaces").fetchall()
    assets = g.db.execute("SELECT * FROM assets").fetchall()
    return render_template("scans.html", scans=items, workspaces=wss, assets=assets)


@app.route("/scans/compare")
@login_required
def compare_scans():
    items = g.db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 10").fetchall()
    return render_template("compare.html", scans=items)


@app.route("/scans/<int:scan_id>")
@login_required
def scan_detail(scan_id):
    """One scan, clicked from the Scans list — shows only this scan's vulnerabilities."""
    scan = g.db.execute("SELECT s.*, w.name ws FROM scans s LEFT JOIN workspaces w ON w.id=s.workspace_id WHERE s.id=?", (scan_id,)).fetchone()
    if not scan:
        flash("Scan not found.", "error")
        return redirect(url_for("scans"))
    vulns = g.db.execute("SELECT * FROM vulnerabilities WHERE scan_id=? ORDER BY risk_score DESC", (scan_id,)).fetchall()
    return render_template("scan_detail.html", scan=scan, vulns=vulns)


# ---------- Vulnerabilities ----------
@app.route("/vulnerabilities")
@login_required
def vulnerabilities():
    scan_id = request.args.get("scan_id", type=int)
    if scan_id:
        scan = g.db.execute("SELECT s.*, w.name ws FROM scans s LEFT JOIN workspaces w ON w.id=s.workspace_id WHERE s.id=?", (scan_id,)).fetchone()
        items = g.db.execute("SELECT v.*, w.name ws FROM vulnerabilities v LEFT JOIN workspaces w ON w.id=v.workspace_id WHERE v.scan_id=? ORDER BY v.risk_score DESC", (scan_id,)).fetchall()
    else:
        scan = None
        items = g.db.execute("SELECT v.*, w.name ws FROM vulnerabilities v LEFT JOIN workspaces w ON w.id=v.workspace_id ORDER BY v.risk_score DESC").fetchall()
    scans = g.db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 20").fetchall()
    return render_template("vulnerabilities.html", vulns=items, reference_cves=REFERENCE_CVES, scan=scan, scan_id=scan_id, scans=scans)


@app.route("/vulnerabilities/<int:vid>/status", methods=["POST"])
@login_required
def vuln_status(vid):
    status = request.form.get("status")
    if status in ("open", "fixed", "false_positive", "accepted"):
        g.db.execute("UPDATE vulnerabilities SET status=? WHERE id=?", (status, vid))
        g.db.commit()
        audit_log(session["user"], f"vuln.{status}", f"vuln {vid}")
    scan_id = request.args.get("scan_id", type=int) or request.form.get("scan_id", type=int)
    if scan_id:
        return redirect(url_for("vulnerabilities", scan_id=scan_id))
    return redirect(request.referrer or url_for("vulnerabilities"))


@app.route("/vulnerabilities/<int:vid>/explain")
@login_required
def explain(vid):
    """AI Security Assistant (rule-based, from the real finding only — never invents)."""
    v = g.db.execute("SELECT * FROM vulnerabilities WHERE id=?", (vid,)).fetchone()
    if not v:
        return redirect(url_for("vulnerabilities"))
    lang_code = lang()
    if lang_code == "fr":
        text = (f"Que signifie ce résultat ? {v['title']} (risque {v['risk_score']}/10, {v['severity']}). "
                f"Pourquoi c'est important : {v['description']} Comment corriger : {v['recommendation']} "
                f"Après la correction, demandez un nouveau scan pour vérifier.")
    elif lang_code == "ar":
        text = (f"ماذا يعني هذا؟ {v['title']} (الخطر {v['risk_score']}/10). "
                f"لماذا هو مهم: {v['description']} كيف تصلحه: {v['recommendation']} "
                f"بعد الإصلاح، اطلب فحصاً جديداً للتحقق.")
    else:
        text = (f"What does this mean? {v['title']} (risk {v['risk_score']}/10, {v['severity']}). "
                f"Why it matters: {v['description']} How to fix it: {v['recommendation']} "
                f"After fixing, run a rescan to verify the fix.")
    return render_template("explain.html", vuln=v, text=text)


# ---------- Remediation ----------
@app.route("/remediation", methods=["GET", "POST"])
@login_required
def remediation():
    if request.method == "POST":
        g.db.execute("INSERT INTO tasks(vuln_id,workspace_id,assignee,deadline,status) VALUES(?,?,?,?, 'todo')",
                     (request.form["vuln_id"], request.form["workspace_id"], request.form.get("assignee", ""), request.form.get("deadline", "")))
        g.db.commit()
        audit_log(session["user"], "task.create", f"vuln {request.form['vuln_id']}")
        return redirect(url_for("remediation"))
    tasks = g.db.execute("SELECT t.*, v.title vtitle, v.risk_score, v.severity FROM tasks t LEFT JOIN vulnerabilities v ON v.id=t.vuln_id ORDER BY t.id DESC").fetchall()
    vulns = g.db.execute("SELECT * FROM vulnerabilities WHERE status='open' ORDER BY risk_score DESC").fetchall()
    wss = g.db.execute("SELECT * FROM workspaces").fetchall()
    return render_template("remediation.html", tasks=tasks, vulns=vulns, workspaces=wss)


@app.route("/tasks/<int:tid>/update", methods=["POST"])
@login_required
def update_task(tid):
    status = request.form.get("status")
    proof = request.form.get("proof", "")
    if status in ("todo", "in_progress", "done", "verified"):
        g.db.execute("UPDATE tasks SET status=?, proof=? WHERE id=?", (status, proof, tid))
        if status == "verified":
            row = g.db.execute("SELECT vuln_id FROM tasks WHERE id=?", (tid,)).fetchone()
            if row:
                g.db.execute("UPDATE vulnerabilities SET status='fixed' WHERE id=?", (row["vuln_id"],))
        g.db.commit()
        audit_log(session["user"], f"task.{status}", f"task {tid}")
    return redirect(url_for("remediation"))


# ---------- Reports (PDF) ----------
@app.route("/reports")
@login_required
def reports():
    wss = g.db.execute("SELECT * FROM workspaces").fetchall()
    return render_template("reports.html", workspaces=wss)


@app.route("/reports/pdf/<int:wid>")
@login_required
def report_pdf(wid):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.lib.colors import HexColor
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet
    ws = g.db.execute("SELECT * FROM workspaces WHERE id=?", (wid,)).fetchone()
    if not ws:
        return "Workspace not found", 404
    vulns = g.db.execute("SELECT * FROM vulnerabilities WHERE workspace_id=? ORDER BY risk_score DESC", (wid,)).fetchall()
    open_v = [v for v in vulns if v["status"] in ("open", "accepted")]
    posture = workspace_posture(wid)
    lang_code = request.args.get("lang", lang())
    titles = {"en": ("Cyscope Security Report", "Executive Summary", "Findings"),
              "fr": ("Rapport de sécurité Cyscope", "Résumé exécutif", "Résultats"),
              "ar": ("تقرير أمن Cyscope", "ملخص تنفيذي", "النتائج")}
    title, exec_t, find_t = titles.get(lang_code, titles["en"])
    summaries = {
        "en": "This report summarises the security posture of the client based on safe, authorised checks only. "
              "Fix the highest-risk findings first, then rescan to verify each fix.",
        "fr": "Ce rapport résume la posture de sécurité du client, basée uniquement sur des vérifications sûres et autorisées. "
              "Corrigez d'abord les résultats les plus risqués, puis refaites un scan pour vérifier chaque correction.",
        "ar": "هذا التقرير يلخص الوضع الأمني للعميل بناء على فحوصات آمنة ومصرح بها فقط. "
              "أصلح النتائج الأعلى خطرا أولا، ثم أعد الفحص للتحقق من كل إصلاح.",
    }
    summary = summaries.get(lang_code, summaries["en"])
    footers = {
        "en": "Cyscope — Unified Cybersecurity Risk & Vulnerability Management Platform (DEMO data where labelled).",
        "fr": "Cyscope — Plateforme unifiée de gestion des risques et vulnérabilités cybersécurité (données DÉMO le cas échéant).",
        "ar": "سيسكوب — منصة موحدة لإدارة مخاطر وثغرات الأمن السيبراني (بيانات تجريبية حيث تم وضع علامة).",
    }
    footer = footers.get(lang_code, footers["en"])
    headers = {
        "en": ["#", "Finding", "Risk", "Severity", "Status"],
        "fr": ["#", "Résultat", "Risque", "Gravité", "Statut"],
        "ar": ["#", "النتيجة", "الخطر", "الخطورة", "الحالة"],
    }
    severity_ar = {"Critical": "حرجة", "High": "عالية", "Medium": "متوسطة", "Low": "منخفضة"}
    status_ar = {"open": "مفتوحة", "fixed": "تم الإصلاح", "accepted": "مقبولة", "false_positive": "إيجابية كاذبة"}
    path = f"/tmp/cyscope-report-{wid}.pdf"
    styles = getSampleStyleSheet()
    navy = HexColor("#0F2A44")
    # --- Arabic: Helvetica has no Arabic glyphs (black boxes). Use the
    # bundled Noto Naskh Arabic font + reshaping + bidi, so Arabic renders.
    is_ar = lang_code == "ar"
    font = "Helvetica"
    font_bold = "Helvetica-Bold"
    if is_ar:
        try:
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.ttfonts import TTFont
            base = os.path.dirname(os.path.abspath(__file__))
            # Bundled fonts first (in the zip), then the system DejaVu fonts
            # that ship with Kali / Debian / Ubuntu — so the repo does not
            # need to carry binary font files, and Arabic still renders.
            candidates = [
                (os.path.join(base, "fonts", "DejaVuSans.ttf"),
                 os.path.join(base, "fonts", "DejaVuSans-Bold.ttf")),
                ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                 "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
                ("/usr/share/fonts/dejavu/DejaVuSans.ttf",
                 "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf"),
            ]
            for regular, bold in candidates:
                if os.path.exists(regular) and os.path.exists(bold):
                    pdfmetrics.registerFont(TTFont("DejaVuSans", regular))
                    pdfmetrics.registerFont(TTFont("DejaVuSans-Bold", bold))
                    font, font_bold = "DejaVuSans", "DejaVuSans-Bold"
                    break
        except Exception:
            pass

    def _ar(text):
        """Reshape + reorder Arabic text for ReportLab; leave Latin-only text alone
        (bidi on pure English titles would mangle them)."""
        if not is_ar or not text:
            return text
        if not any("\u0600" <= ch <= "\u06ff" for ch in str(text)):
            return text
        try:
            import arabic_reshaper
            from bidi.algorithm import get_display
            return get_display(arabic_reshaper.reshape(str(text)))
        except Exception:
            return text

    def _style(name, size=11, leading=15, align=2 if is_ar else 0):
        from reportlab.lib.enums import TA_RIGHT, TA_LEFT
        s = styles[name].clone(f"{name}-ar" if is_ar else f"{name}-x")
        s.fontName = font_bold if name in ("Title", "Heading1") else font
        s.fontSize = size
        s.leading = leading
        s.alignment = TA_RIGHT if is_ar else TA_LEFT
        return s

    title_s, body_s, head_s = _style("Title", 18, 22), _style("BodyText", 11, 15), _style("Heading1", 14, 18)
    doc = SimpleDocTemplate(path, pagesize=A4, topMargin=18 * mm, bottomMargin=15 * mm, leftMargin=18 * mm, rightMargin=18 * mm)
    if is_ar:
        score_line = f"نتيجة الوضع الأمني: {posture}/100  |  نتائج مفتوحة: {len(open_v)}  |  مجموع النتائج: {len(vulns)}"
    elif lang_code == "fr":
        score_line = f"Score de posture : {posture}/100  |  Résultats ouverts : {len(open_v)}  |  Total des résultats : {len(vulns)}"
    else:
        score_line = f"Posture score: {posture}/100  |  Open findings: {len(open_v)}  |  Total findings: {len(vulns)}"
    story = [Paragraph(_ar(f"{title} — {ws['name']}"), title_s), Spacer(1, 6 * mm),
             Paragraph(_ar(score_line), body_s),
             Spacer(1, 4 * mm), Paragraph(_ar(exec_t), head_s),
             Paragraph(_ar(summary), body_s),
             Spacer(1, 4 * mm), Paragraph(_ar(find_t), head_s)]
    header_s = _style("BodyText", 9, 12)
    header_s.fontName = font_bold
    header_s.textColor = HexColor("#FFFFFF")
    rows = [[Paragraph(_ar(h), header_s) for h in headers.get(lang_code, headers["en"])]]
    for i, v in enumerate(vulns, 1):
        sev = severity_ar.get(v["severity"], v["severity"]) if is_ar else v["severity"]
        st = status_ar.get(v["status"], v["status"]) if is_ar else v["status"]
        rows.append([Paragraph(str(i), body_s),
                     Paragraph(_ar(v["title"][:80]), body_s),
                     Paragraph(str(v["risk_score"]), body_s),
                     Paragraph(_ar(sev), body_s),
                     Paragraph(_ar(st), body_s)])
    if len(rows) == 1:
        rows.append([Paragraph("-", body_s), Paragraph(_ar("لا توجد نتائج مسجلة بعد" if is_ar else "No findings recorded yet"), body_s),
                     Paragraph("-", body_s), Paragraph("-", body_s), Paragraph("-", body_s)])
    tbl = Table(rows, repeatRows=1)
    tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), navy), ("TEXTCOLOR", (0, 0), (-1, 0), HexColor("#FFFFFF")),
                             ("GRID", (0, 0), (-1, -1), 0.5, HexColor("#D0D5DD")), ("FONTSIZE", (0, 0), (-1, -1), 9),
                             ("FONTNAME", (0, 0), (-1, -1), font),
                             ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.append(tbl)
    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph(_ar(footer), body_s))
    doc.build(story)
    audit_log(session["user"], "report.pdf", f"workspace {wid} lang={lang_code}")
    return send_file(path, as_attachment=True, download_name=f"cyscope-report-{wid}.pdf", mimetype="application/pdf")


# ---------- Settings: MFA, API keys, webhooks, subscription ----------
@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        kind = request.form.get("kind")
        if kind == "api_key":
            key = "cys_" + secrets.token_hex(16)
            g.db.execute("INSERT INTO api_keys(name,key_value) VALUES(?,?)", (request.form.get("name", "default"), key))
        elif kind == "webhook":
            g.db.execute("INSERT INTO webhooks(url,event) VALUES(?,?)", (request.form.get("url"), request.form.get("event", "scan.completed")))
        elif kind == "mfa_enable":
            row = g.db.execute("SELECT * FROM users WHERE username=?", (session["user"],)).fetchone()
            secret = row["mfa_secret"] or (pyotp.random_base32() if HAS_PYOTP else secrets.token_hex(10))
            g.db.execute("UPDATE users SET mfa_secret=?, mfa_enabled=1 WHERE username=?", (secret, session["user"]))
            flash(f"MFA enabled. Secret: {secret} — add it to your authenticator app. pyotp available: {HAS_PYOTP}", "ok")
        elif kind == "mfa_disable":
            g.db.execute("UPDATE users SET mfa_enabled=0 WHERE username=?", (session["user"],))
        g.db.commit()
        return redirect(url_for("settings"))
    keys = g.db.execute("SELECT * FROM api_keys").fetchall()
    hooks = g.db.execute("SELECT * FROM webhooks").fetchall()
    subs = dict(g.db.execute("SELECT key, value FROM settings").fetchall())
    user = g.db.execute("SELECT * FROM users WHERE username=?", (session["user"],)).fetchone()
    return render_template("settings.html", api_keys=keys, webhooks=hooks, subs=subs, user=user, has_pyotp=HAS_PYOTP)


@app.route("/audit")
@login_required
def audit():
    rows = g.db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100").fetchall()
    return render_template("audit.html", rows=rows)


@app.route("/api/health")
def health():
    return jsonify({"status": "ok", "app": "cyscope", "version": "1.0"})


@app.route("/api/vulns")
def api_vulns():
    key = request.headers.get("X-API-Key", "")
    row = g.db.execute("SELECT * FROM api_keys WHERE key_value=?", (key,)).fetchone()
    if not row:
        return jsonify({"error": "invalid API key"}), 401
    rows = g.db.execute("SELECT id,title,severity,risk_score,status FROM vulnerabilities").fetchall()
    return jsonify([dict(r) for r in rows])


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=3131, debug=False)
