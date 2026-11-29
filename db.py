"""SQLite storage for Cyscope. No external DB needed."""
import os
import secrets
import sqlite3
import string
from werkzeug.security import check_password_hash, generate_password_hash

DB_PATH = os.environ.get("CYSCOPE_DB", os.path.join(os.path.dirname(__file__), "cyscope.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, mfa_secret TEXT, mfa_enabled INTEGER DEFAULT 0, is_admin INTEGER DEFAULT 0, must_change_password INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS workspaces(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, type TEXT DEFAULT 'client', city TEXT DEFAULT '', contact TEXT DEFAULT '', created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS assets(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL, host TEXT DEFAULT '', asset_type TEXT DEFAULT 'website', importance INTEGER DEFAULT 3, owner_verified INTEGER DEFAULT 0, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL, asset_id INTEGER, target TEXT NOT NULL, status TEXT DEFAULT 'completed', findings_count INTEGER DEFAULT 0, posture_before INTEGER, posture_after INTEGER, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS vulnerabilities(id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, asset_id INTEGER, workspace_id INTEGER NOT NULL, title TEXT NOT NULL, severity TEXT, cvss REAL DEFAULT 0, exposure INTEGER DEFAULT 5, exploit INTEGER DEFAULT 3, risk_score REAL DEFAULT 0, status TEXT DEFAULT 'open', description TEXT DEFAULT '', recommendation TEXT DEFAULT '', cve_ref TEXT DEFAULT '', created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY AUTOINCREMENT, vuln_id INTEGER NOT NULL, workspace_id INTEGER NOT NULL, assignee TEXT DEFAULT '', deadline TEXT DEFAULT '', status TEXT DEFAULT 'todo', proof TEXT DEFAULT '', created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT DEFAULT '', action TEXT NOT NULL, detail TEXT DEFAULT '', created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS api_keys(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, key_value TEXT NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS webhooks(id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL, event TEXT DEFAULT 'scan.completed', created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
"""


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_user_columns(conn):
    """Migration: add must_change_password to users tables created before it existed."""
    cols = [r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
    if "must_change_password" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER DEFAULT 0")
        conn.commit()


def _random_password(length=16):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def init_db():
    conn = get_db()
    conn.executescript(SCHEMA)
    conn.commit()
    _ensure_user_columns(conn)
    # Admin account: NO default password anymore.
    # - If CYSCOPE_ADMIN_PASSWORD is set, use it (must-change = 0).
    # - Otherwise, on first run only, generate a random 16-char password,
    #   print it ONCE to the console, and force a change on first login.
    user = os.environ.get("CYSCOPE_ADMIN_USER", "admin")
    row = conn.execute("SELECT * FROM users WHERE username=?", (user,)).fetchone()
    if not row:
        env_pw = os.environ.get("CYSCOPE_ADMIN_PASSWORD")
        if env_pw:
            pw, must_change = env_pw, 0
        else:
            pw = _random_password(16)
            must_change = 1
            print("=" * 70)
            print("Cyscope first run — admin account created.")
            print(f"Username: {user}")
            print(f"Password (shown ONCE, save it now): {pw}")
            print("You will be forced to change this password on first login.")
            print("=" * 70)
        conn.execute("INSERT INTO users(username,password_hash,is_admin,must_change_password) VALUES(?,?,1,?)",
                     (user, generate_password_hash(pw), must_change))
        conn.commit()
    else:
        # Existing DB: if the account still uses the old default admin123,
        # it is no longer usable as-is — force a password change.
        try:
            if check_password_hash(row["password_hash"], "admin123"):
                conn.execute("UPDATE users SET must_change_password=1 WHERE username=?", (user,))
                conn.commit()
                print("Cyscope: admin account still uses the old default password — "
                      "a password change is required on next login.")
        except Exception:
            pass
    seed_demo(conn)
    conn.close()


def seed_demo(conn):
    """Seed DEMO data once: Atlas IT Services (Agadir) + a small shop + a hotel."""
    if conn.execute("SELECT COUNT(*) c FROM workspaces").fetchone()["c"]:
        return
    ws = [
        ("Atlas IT Services — DEMO", "msp", "Agadir", "demo@atlas-it.example"),
        ("Boutique Al Amal — Small Shop, Agadir — DEMO", "client", "Agadir", "shop@example.ma"),
        ("Hotel Riad Atlas — DEMO", "client", "Agadir", "hotel@example.ma"),
    ]
    ids = []
    for name, typ, city, contact in ws:
        cur = conn.execute("INSERT INTO workspaces(name,type,city,contact) VALUES(?,?,?,?)", (name, typ, city, contact))
        ids.append(cur.lastrowid)
    # Demo assets (fictional, owner_verified=1 only as demo data)
    conn.execute("INSERT INTO assets(workspace_id,name,url,host,asset_type,importance,owner_verified) VALUES(?,?,?,?,?,?,1)",
                 (ids[1], "Shop website (demo)", "https://example.com", "example.com", "website", 4))
    conn.execute("INSERT INTO assets(workspace_id,name,url,host,asset_type,importance,owner_verified) VALUES(?,?,?,?,?,?,1)",
                 (ids[2], "Hotel booking site (demo)", "https://example.com", "example.com", "website", 4))
    conn.execute("INSERT INTO settings(key,value) VALUES('subscription_plan','Pro — DEMO'),('usage_limit','100 scans / month') ON CONFLICT(key) DO NOTHING")
    conn.commit()
    conn.execute("INSERT INTO audit(username,action,detail) VALUES('system','seed','Demo data seeded: Atlas IT Services, shop + hotel in Agadir')")
    conn.commit()


def audit_log(username, action, detail=""):
    conn = get_db()
    conn.execute("INSERT INTO audit(username,action,detail) VALUES(?,?,?)", (username, action, detail))
    conn.commit()
    conn.close()
