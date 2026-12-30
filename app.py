"""NiloyCloud Panel — Python cloud workspace / hosting control panel.

Combines three references:
  1. Railway-RDP  -> Docker desktop (VNC/noVNC) + terminal runtime structure
  2. Onlyfree/ALPM -> premium dark/orange panel UI, sidebar, cards, mobile nav
  3. Niloy441/Vpn  -> Python (Flask) core engine: per-user workspaces,
                      run/stop/restart files, logs, activity tracking

Honest scope: this runs *workspaces/processes inside one container*.
Free hosts (Render/Railway) do not provide KVM virtual machines, so this
is a cloud workspace / bot-and-app hosting panel, not a real VPS.
"""
import hashlib, os, re, json, time, shlex, shutil, signal, sqlite3, secrets
import subprocess, threading, zipfile, io, socket
from datetime import datetime, timezone
from functools import wraps
from flask import (Flask, render_template, request, session, redirect,
                   url_for, jsonify, send_file, abort, flash, g)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask_sock import Sock

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", os.path.join(BASE_DIR, "data"))
DB_PATH = os.environ.get("DB_PATH", os.path.join(DATA_DIR, "panel.db"))
WS_ROOT = os.path.join(DATA_DIR, "workspaces")
os.makedirs(WS_ROOT, exist_ok=True)
os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "false").lower() == "true",
    MAX_CONTENT_LENGTH=int(os.environ.get("MAX_UPLOAD_MB", "50")) * 1024 * 1024,
)
sock = Sock(app)
ALLOW_TERMINAL = os.environ.get("ALLOW_TERMINAL", "true").lower() == "true"
ALLOW_REGISTER = os.environ.get("ALLOW_REGISTER", "true").lower() == "true"
DEFAULT_MAX_WS = int(os.environ.get("DEFAULT_MAX_WORKSPACES", "-1"))  # -1 = unlimited

processes = {}          # workspace_id -> subprocess.Popen
desktop_procs = {}      # workspace_id -> [Popen, ...]
desktop_started = {}    # workspace_id -> (user_id, epoch)
bot_started = {}        # workspace_id -> (user_id, epoch)
term_cwd = {}           # (user_id, workspace_id) -> relative cwd
lock = threading.Lock()


# ---------------------------------------------------------------- database
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        suspended INTEGER NOT NULL DEFAULT 0,
        max_workspaces INTEGER NOT NULL DEFAULT -1,
        bot_minutes_limit INTEGER NOT NULL DEFAULT 0,
        bot_minutes_used REAL NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS workspaces(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id),
        name TEXT NOT NULL,
        main_file TEXT NOT NULL DEFAULT 'main.py',
        start_command TEXT NOT NULL DEFAULT 'python3 main.py',
        status TEXT NOT NULL DEFAULT 'stopped',
        pid INTEGER,
        created_at TEXT NOT NULL,
        last_started TEXT);
    CREATE TABLE IF NOT EXISTS env_vars(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
        key TEXT NOT NULL, value TEXT NOT NULL,
        UNIQUE(workspace_id, key));
    CREATE TABLE IF NOT EXISTS settings(
        key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS api_keys(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        key_hash TEXT UNIQUE NOT NULL,
        key_prefix TEXT NOT NULL,
        label TEXT DEFAULT '',
        user_id INTEGER REFERENCES users(id),
        active INTEGER NOT NULL DEFAULT 1,
        minutes_limit INTEGER NOT NULL DEFAULT 0,
        minutes_used REAL NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        last_used TEXT);
    CREATE TABLE IF NOT EXISTS audit(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, action TEXT NOT NULL,
        details TEXT DEFAULT '', created_at TEXT NOT NULL);
    """)
    admin_user = os.environ.get("ADMIN_USERNAME", "").strip()
    admin_pass = os.environ.get("ADMIN_PASSWORD", "")
    if admin_user and admin_pass:
        row = conn.execute("SELECT id FROM users WHERE username=?", (admin_user,)).fetchone()
        if not row:
            conn.execute(
                "INSERT INTO users(username,password_hash,role,max_workspaces,created_at)"
                " VALUES(?,?,'admin',?,?)",
                (admin_user, generate_password_hash(admin_pass), -1, now()))
    for table, col, ddl in (
            ("api_keys", "minutes_limit", "INTEGER NOT NULL DEFAULT 0"),
            ("api_keys", "minutes_used", "REAL NOT NULL DEFAULT 0"),
            ("users", "bot_minutes_limit", "INTEGER NOT NULL DEFAULT 0"),
            ("users", "bot_minutes_used", "REAL NOT NULL DEFAULT 0")):
        cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
        if cols and col not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
    conn.commit()
    conn.close()


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def audit(user_id, action, details=""):
    db().execute("INSERT INTO audit(user_id,action,details,created_at) VALUES(?,?,?,?)",
                 (user_id, action, details, now()))
    db().commit()


# ---------------------------------------------------------------- auth / csrf

def get_setting(key, default=None):
    try:
        row = db().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    except Exception:
        return default
    return row["value"] if row else default


def set_setting(key, value):
    db().execute("INSERT INTO settings(key,value) VALUES(?,?)"
                 " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key, str(value)))
    db().commit()


def allow_register():
    v = get_setting("allow_register")
    return ALLOW_REGISTER if v is None else v == "1"


def allow_terminal():
    v = get_setting("allow_terminal")
    return ALLOW_TERMINAL if v is None else v == "1"



def has_rdp_access(user):
    """RDP is API-key gated: admin always; users only with an active key
    the admin gave them (assigned or redeemed)."""
    if not user:
        return False
    if user["role"] == "admin":
        return True
    row = db().execute(
        "SELECT id FROM api_keys WHERE user_id=? AND active=1", (user["id"],)).fetchone()
    return row is not None


def rdp_time_info(user):
    """Admin-set RDP time allowance from the user's API key.
    minutes_limit 0 = unlimited. Returns dict or None for admin."""
    if not user or user["role"] == "admin":
        return {"unlimited": True, "limit_min": 0, "used_min": 0, "left_min": None}
    row = db().execute(
        "SELECT * FROM api_keys WHERE user_id=? AND active=1"
        " ORDER BY minutes_limit DESC LIMIT 1", (user["id"],)).fetchone()
    if not row:
        return None
    limit = row["minutes_limit"] or 0
    used = row["minutes_used"] or 0
    return {"unlimited": limit <= 0, "limit_min": limit,
            "used_min": round(used, 1),
            "left_min": None if limit <= 0 else round(max(limit - used, 0), 1),
            "key_id": row["id"]}


def charge_rdp_time(ws_id):
    started = desktop_started.pop(ws_id, None)
    if not started:
        return
    user_id, epoch = started
    minutes = max((time.time() - epoch) / 60.0, 0)
    db().execute(
        "UPDATE api_keys SET minutes_used=minutes_used+?"
        " WHERE id=(SELECT id FROM api_keys WHERE user_id=? AND active=1"
        " ORDER BY minutes_limit DESC LIMIT 1)", (minutes, user_id))
    db().commit()


def bot_time_info(user):
    """Admin-set bot runtime allowance. 0 = lifetime/unlimited."""
    if not user or user["role"] == "admin":
        return {"unlimited": True, "limit_min": 0, "used_min": 0, "left_min": None}
    limit = user["bot_minutes_limit"] or 0
    used = user["bot_minutes_used"] or 0
    session = sum((time.time() - epoch) / 60.0
                  for uid, epoch in bot_started.values() if uid == user["id"])
    return {"unlimited": limit <= 0, "limit_min": limit,
            "used_min": round(used + session, 1),
            "left_min": None if limit <= 0 else round(max(limit - used - session, 0), 1)}


def charge_bot_time(ws_id):
    started = bot_started.pop(ws_id, None)
    if not started:
        return
    user_id, epoch = started
    minutes = max((time.time() - epoch) / 60.0, 0)
    db().execute("UPDATE users SET bot_minutes_used=bot_minutes_used+? WHERE id=?",
                 (minutes, user_id))
    db().commit()


def enforce_bot_time(user):
    """Auto-stop the user's bots when their admin-given time is finished."""
    info = bot_time_info(user)
    if info["unlimited"] or info["left_min"] > 0:
        return False
    for ws_id, (uid, _epoch) in list(bot_started.items()):
        if uid == user["id"]:
            stop_process(ws_id)
            db().execute("UPDATE workspaces SET status='stopped', pid=NULL WHERE id=?",
                         (ws_id,))
    db().commit()
    return True


def key_hash(raw):
    return hashlib.sha256(raw.strip().encode()).hexdigest()


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    return db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


@app.context_processor
def inject():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return {"me": current_user(), "csrf": session["csrf"],
            "brand": get_setting("brand", os.environ.get("BRAND_NAME", "NiloyCloud"))}


# ---------------------------------------------------------------- bot shield
# Blocks AI crawlers / bots from entering or copying the panel:
# known AI/bot user-agents, robots.txt + noindex, login rate-limit with
# lockout, and a honeypot field bots fill but humans never see.
BOT_UA = ("gptbot", "chatgpt", "oai-searchbot", "claudebot", "claude-web",
          "anthropic", "ccbot", "google-extended", "googleother", "bingbot",
          "bytespider", "petalbot", "amazonbot", "applebot-extended",
          "meta-externalagent", "facebookbot", "perplexitybot", "youbot",
          "cohere", "ai2bot", "diffbot", "omgili", "timpibot", "scrapy",
          "python-requests", "curl/", "wget/", "headlesschrome",
          "phantomjs", "selenium", "puppeteer", "playwright", "httpx", "aiohttp",
          "go-http-client", "java/", "libwww", "spider", "crawler", "ahrefs",
          "semrush", "mj12bot", "dotbot", "dataforseo", "serpstat")
login_attempts = {}   # ip -> [timestamps of failed logins]


@app.before_request
def bot_shield():
    ua = (request.headers.get("User-Agent") or "").lower()
    if not ua or any(bot in ua for bot in BOT_UA):
        return ("Access denied: automated / AI access is not allowed.",
                403, {"X-Robots-Tag": "noindex, nofollow, noai, noimageai"})


@app.after_request
def shield_headers(resp):
    resp.headers["X-Robots-Tag"] = "noindex, nofollow, noai, noimageai"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@app.route("/robots.txt")
def robots_txt():
    return ("User-agent: *\nDisallow: /\n"
            "User-agent: GPTBot\nDisallow: /\n"
            "User-agent: ClaudeBot\nDisallow: /\n"
            "User-agent: CCBot\nDisallow: /\n"
            "User-agent: Google-Extended\nDisallow: /\n",
            200, {"Content-Type": "text/plain"})


def login_locked(ip):
    now_ts = time.time()
    hits = [t for t in login_attempts.get(ip, []) if now_ts - t < 900]
    login_attempts[ip] = hits
    return len(hits) >= 8


def note_failed_login(ip):
    login_attempts.setdefault(ip, []).append(time.time())


@app.before_request
def csrf_check():
    if request.method == "POST":
        token = request.headers.get("X-CSRF-Token") or request.form.get("csrf", "")
        if not session.get("csrf") or not secrets.compare_digest(token, session["csrf"]):
            if request.path.startswith("/api/"):
                return jsonify(ok=False, msg="CSRF token mismatch, reload the page"), 400
            flash("Session expired, please try again.", "error")
            return redirect(request.referrer or url_for("login"))


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        user = current_user()
        if not user:
            if request.path.startswith("/api/"):
                return jsonify(ok=False, msg="Login first"), 401
            return redirect(url_for("login"))
        if user["suspended"]:
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify(ok=False, msg="Account suspended"), 403
            flash("Your account is suspended. Contact the admin.", "error")
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*a, **kw):
        if current_user()["role"] != "admin" or not session.get("admin_verified"):
            abort(403)
        return fn(*a, **kw)
    return wrapper


# ---------------------------------------------------------------- helpers
def ws_dir(user_id, ws_id):
    path = os.path.join(WS_ROOT, str(user_id), str(ws_id))
    os.makedirs(path, exist_ok=True)
    return path


def get_ws(ws_id):
    user = current_user()
    row = db().execute("SELECT * FROM workspaces WHERE id=?", (ws_id,)).fetchone()
    if not row or (row["user_id"] != user["id"] and user["role"] != "admin"):
        abort(404)
    return row


def sync_status(row):
    proc = processes.get(row["id"])
    running = bool(proc and proc.poll() is None)
    status = "running" if running else "stopped"
    if row["status"] != status:
        db().execute("UPDATE workspaces SET status=?, pid=? WHERE id=?",
                     (status, proc.pid if running else None, row["id"]))
        db().commit()
        row = db().execute("SELECT * FROM workspaces WHERE id=?", (row["id"],)).fetchone()
    return row


def dir_size_mb(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return round(total / (1024 * 1024), 2)


def host_metrics():
    mem_total = mem_avail = 0
    try:
        with open("/proc/meminfo") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    mem_total = int(line.split()[1]) // 1024
                elif line.startswith("MemAvailable:"):
                    mem_avail = int(line.split()[1]) // 1024
    except OSError:
        pass
    disk = shutil.disk_usage(DATA_DIR)
    net_rx = net_tx = 0
    try:
        with open("/proc/net/dev") as fh:
            for line in fh.readlines()[2:]:
                parts = line.split()
                if parts and not parts[0].startswith("lo"):
                    net_rx += int(parts[1]); net_tx += int(parts[9])
    except (OSError, ValueError, IndexError):
        pass
    return {
        "net_rx_mb": round(net_rx / 1048576, 2),
        "net_tx_mb": round(net_tx / 1048576, 2),
        "cpu_cores": os.cpu_count() or 1,
        "load": round(os.getloadavg()[0], 2) if hasattr(os, "getloadavg") else 0,
        "mem_total_mb": mem_total,
        "mem_used_mb": max(mem_total - mem_avail, 0),
        "disk_total_gb": round(disk.total / 1e9, 1),
        "disk_used_gb": round(disk.used / 1e9, 1),
    }


def safe_join(base, rel):
    rel = (rel or "").replace("\\", "/").lstrip("/")
    target = os.path.normpath(os.path.join(base, rel))
    if target != base and not target.startswith(base + os.sep):
        abort(400, "Invalid path")
    return target


def log_path(user_id, ws_id):
    return os.path.join(ws_dir(user_id, ws_id), ".panel.log")


def append_log(user_id, ws_id, text):
    with open(log_path(user_id, ws_id), "a", encoding="utf-8", errors="ignore") as fh:
        fh.write(text)


def capture_output(ws_id, user_id, proc, registry=True):
    try:
        for line in iter(proc.stdout.readline, b""):
            append_log(user_id, ws_id, line.decode("utf-8", errors="ignore"))
    except Exception:
        pass
    finally:
        append_log(user_id, ws_id, f"\n[{now()}] process stopped (exit {proc.poll()})\n")
        if registry:
            with lock:
                if processes.get(ws_id) is proc:
                    processes.pop(ws_id, None)


# ---------------------------------------------------------------- pages
@app.route("/health")
def health():
    return jsonify(ok=True, service="niloycloud-panel", time=now())


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if request.form.get("website"):   # honeypot: only bots fill this
            return "Access denied.", 403
        ip = request.headers.get("X-Forwarded-For", request.remote_addr or "?").split(",")[0].strip()
        if login_locked(ip):
            flash("Too many failed logins. Try again after 15 minutes.", "error")
            return render_template("login.html", allow_register=allow_register()), 429
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            if user["suspended"]:
                flash("Your account is suspended.", "error")
            else:
                session.clear()
                session["user_id"] = user["id"]
                session["csrf"] = secrets.token_hex(16)
                audit(user["id"], "auth:login", request.remote_addr or "")
                return redirect(url_for("dashboard"))
        else:
            note_failed_login(ip)
            flash("Wrong username or password.", "error")
    return render_template("login.html", allow_register=allow_register())


@app.route("/register", methods=["GET", "POST"])
def register():
    if not allow_register():
        flash("Registration is closed.", "error")
        return redirect(url_for("login"))
    if request.method == "POST":
        if request.form.get("website"):
            return "Access denied.", 403
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
            flash("Username: 3-32 characters, letters/numbers/_ . - only.", "error")
        elif len(password) < 6:
            flash("Password must be at least 6 characters.", "error")
        elif db().execute("SELECT id FROM users WHERE username=?", (username,)).fetchone():
            flash("Username already taken.", "error")
        else:
            count = db().execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
            role = "admin" if count == 0 else "user"   # first account = admin
            cur = db().execute(
                "INSERT INTO users(username,password_hash,role,max_workspaces,created_at)"
                " VALUES(?,?,?,?,?)",
                (username, generate_password_hash(password), role,
                 -1 if role == "admin" else int(get_setting('default_limit', DEFAULT_MAX_WS)), now()))
            db().commit()
            session.clear()
            session["user_id"] = cur.lastrowid
            session["csrf"] = secrets.token_hex(16)
            audit(cur.lastrowid, "auth:register", role)
            flash("Welcome! " + ("You are the admin (first account)." if role == "admin" else ""), "ok")
            return redirect(url_for("dashboard"))
    return render_template("register.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    audit(session.get("user_id"), "auth:logout")
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    user = current_user()
    rows = db().execute("SELECT * FROM workspaces WHERE user_id=? ORDER BY id DESC",
                        (user["id"],)).fetchall()
    rows = [sync_status(r) for r in rows]
    running = sum(1 for r in rows if r["status"] == "running")
    storage = sum(dir_size_mb(ws_dir(user["id"], r["id"])) for r in rows)
    recent = db().execute("SELECT * FROM audit WHERE user_id=? ORDER BY id DESC LIMIT 8",
                          (user["id"],)).fetchall()
    return render_template("dashboard.html", workspaces=rows, running=running,
                           storage_mb=round(storage, 2), metrics=host_metrics(),
                           recent=recent)


@app.route("/servers")
@login_required
def servers():
    user = current_user()
    rows = db().execute("SELECT * FROM workspaces WHERE user_id=? ORDER BY id DESC",
                        (user["id"],)).fetchall()
    items = []
    for r in rows:
        r = sync_status(r)
        items.append({"row": r, "size_mb": dir_size_mb(ws_dir(user["id"], r["id"]))})
    return render_template("servers.html", items=items)


@app.route("/workspace/<int:ws_id>")
@login_required
def workspace_page(ws_id):
    row = sync_status(get_ws(ws_id))
    envs = db().execute("SELECT * FROM env_vars WHERE workspace_id=? ORDER BY key",
                        (ws_id,)).fetchall()
    return render_template("workspace.html", ws=row, envs=envs,
                           size_mb=dir_size_mb(ws_dir(row["user_id"], ws_id)),
                           desktop=desktop_capability(), allow_terminal=allow_terminal(),
                           rdp_access=has_rdp_access(current_user()),
                           rdp_time=rdp_time_info(current_user()),
                           bot_time=bot_time_info(current_user()))


@app.route("/activity")
@login_required
def activity():
    user = current_user()
    rows = db().execute("SELECT * FROM audit WHERE user_id=? ORDER BY id DESC LIMIT 100",
                        (user["id"],)).fetchall()
    return render_template("activity.html", rows=rows)


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    user = current_user()
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        if not check_password_hash(user["password_hash"], current):
            flash("Current password is wrong.", "error")
        elif len(new) < 6:
            flash("New password must be at least 6 characters.", "error")
        else:
            db().execute("UPDATE users SET password_hash=? WHERE id=?",
                         (generate_password_hash(new), user["id"]))
            db().commit()
            audit(user["id"], "auth:password-change")
            flash("Password changed.", "ok")
    return render_template("settings.html")


@app.route("/niloy", methods=["GET", "POST"])
def admin():
    # Admin panel lives ONLY at /niloy. It is never linked from the user
    # panel. Non-admins (and logged-out visitors) only see an admin login.
    user = current_user()
    if request.method == "POST":
        if request.form.get("website"):
            return "Access denied.", 403
        ip = request.headers.get("X-Forwarded-For", request.remote_addr or "?").split(",")[0].strip()
        if login_locked(ip):
            flash("Too many failed logins. Try again after 15 minutes.", "error")
            return render_template("admin_login.html"), 429
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        row = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if row and row["role"] == "admin" and check_password_hash(row["password_hash"], password):
            session.clear()
            session["user_id"] = row["id"]
            session["admin_verified"] = True
            session["csrf"] = secrets.token_hex(16)
            audit(row["id"], "admin:login", request.remote_addr or "")
            return redirect(url_for("admin"))
        note_failed_login(ip)
        flash("Wrong admin username or password.", "error")
        return render_template("admin_login.html")
    # Separate security: being logged into the USER panel never opens the
    # admin panel. /niloy always needs its own admin login first.
    if not user or user["role"] != "admin" or not session.get("admin_verified"):
        return render_template("admin_login.html")
    users = db().execute(
        "SELECT u.*, (SELECT COUNT(*) FROM workspaces w WHERE w.user_id=u.id) ws_count"
        " FROM users u ORDER BY u.id").fetchall()
    all_ws = db().execute(
        "SELECT w.*, u.username FROM workspaces w JOIN users u ON u.id=w.user_id"
        " ORDER BY w.id DESC").fetchall()
    all_ws = [sync_status(r) for r in all_ws]
    logs = db().execute(
        "SELECT a.*, u.username FROM audit a LEFT JOIN users u ON u.id=a.user_id"
        " ORDER BY a.id DESC LIMIT 50").fetchall()
    api_keys = db().execute(
        "SELECT k.*, u.username FROM api_keys k LEFT JOIN users u ON u.id=k.user_id"
        " ORDER BY k.id DESC").fetchall()
    stats = {
        "users": len(users), "servers": len(all_ws),
        "running": sum(1 for w in all_ws if w["status"] == "running"),
        "suspended": sum(1 for u in users if u["suspended"]),
    }
    settings = {
        "allow_register": allow_register(),
        "allow_terminal": allow_terminal(),
        "default_limit": int(get_setting("default_limit", DEFAULT_MAX_WS)),
        "brand": get_setting("brand", "NiloyCloud"),
    }
    return render_template("admin.html", users=users, all_ws=all_ws, logs=logs,
                           metrics=host_metrics(), stats=stats, settings=settings, api_keys=api_keys)


@app.route("/niloy/api/users/<int:user_id>", methods=["POST"])
@admin_required
def admin_user_action(user_id):
    data = request.get_json(force=True, silent=True) or {}
    action = data.get("action")
    me = current_user()
    if user_id == me["id"] and action in ("suspend", "delete"):
        return jsonify(ok=False, msg="You cannot suspend/delete yourself"), 400
    if action == "suspend":
        db().execute("UPDATE users SET suspended=1-suspended WHERE id=?", (user_id,))
    elif action == "limit":
        db().execute("UPDATE users SET max_workspaces=? WHERE id=?",
                     (int(data.get("value", -1)), user_id))
    elif action == "role":
        db().execute("UPDATE users SET role=? WHERE id=?",
                     ("admin" if data.get("value") == "admin" else "user", user_id))
    elif action == "bot_minutes":
        db().execute("UPDATE users SET bot_minutes_limit=? WHERE id=?",
                     (max(int(data.get("value") or 0), 0), user_id))
    elif action == "bot_days":
        db().execute("UPDATE users SET bot_minutes_limit=? WHERE id=?",
                     (max(int(data.get("value") or 0), 0) * 1440, user_id))
    elif action == "bot_reset":
        db().execute("UPDATE users SET bot_minutes_used=0 WHERE id=?", (user_id,))
    elif action == "password":
        pw = str(data.get("value") or "")
        if len(pw) < 6:
            return jsonify(ok=False, msg="Password minimum 6 characters"), 400
        db().execute("UPDATE users SET password_hash=? WHERE id=?",
                     (generate_password_hash(pw), user_id))
    elif action == "delete":
        for r in db().execute("SELECT id FROM workspaces WHERE user_id=?", (user_id,)).fetchall():
            stop_process(r["id"])
            shutil.rmtree(ws_dir(user_id, r["id"]), ignore_errors=True)
        db().execute("DELETE FROM workspaces WHERE user_id=?", (user_id,))
        db().execute("DELETE FROM users WHERE id=?", (user_id,))
    else:
        return jsonify(ok=False, msg="Unknown action"), 400
    db().commit()
    audit(me["id"], f"admin:{action}", f"user {user_id}")
    return jsonify(ok=True, msg="Done")


@app.route("/niloy/api/users", methods=["POST"])
@admin_required
def admin_create_user():
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get("username") or "").strip()
    password = str(data.get("password") or "")
    if len(username) < 3 or len(password) < 6:
        return jsonify(ok=False, msg="Username min 3, password min 6 characters"), 400
    if db().execute("SELECT id FROM users WHERE username=?", (username,)).fetchone():
        return jsonify(ok=False, msg="Username already exists"), 400
    role = "admin" if data.get("role") == "admin" else "user"
    limit = int(data.get("limit", -1))
    db().execute("INSERT INTO users(username,password_hash,role,max_workspaces,created_at)"
                 " VALUES(?,?,?,?,?)",
                 (username, generate_password_hash(password), role, limit, now()))
    db().commit()
    audit(current_user()["id"], "admin:create-user", username)
    return jsonify(ok=True, msg=f"User {username} created")


@app.route("/niloy/api/settings", methods=["POST"])
@admin_required
def admin_settings():
    data = request.get_json(force=True, silent=True) or {}
    if "allow_register" in data:
        set_setting("allow_register", "1" if data["allow_register"] else "0")
    if "allow_terminal" in data:
        set_setting("allow_terminal", "1" if data["allow_terminal"] else "0")
    if "default_limit" in data:
        set_setting("default_limit", int(data["default_limit"]))
    if "brand" in data and str(data["brand"]).strip():
        set_setting("brand", str(data["brand"]).strip()[:40])
    audit(current_user()["id"], "admin:settings", "")
    return jsonify(ok=True, msg="Settings saved")


@app.route("/niloy/api/keys", methods=["POST"])
@admin_required
def admin_create_key():
    data = request.get_json(force=True, silent=True) or {}
    label = (data.get("label") or "").strip()[:60]
    user_id = data.get("user_id") or None
    if user_id:
        user_id = int(user_id)
        if not db().execute("SELECT id FROM users WHERE id=?", (user_id,)).fetchone():
            return jsonify(ok=False, msg="User not found"), 400
    minutes = max(int(data.get("minutes") or 0), 0)
    raw = "nc_rdp_" + secrets.token_urlsafe(24)
    db().execute("INSERT INTO api_keys(key_hash,key_prefix,label,user_id,minutes_limit,created_at)"
                 " VALUES(?,?,?,?,?,?)",
                 (key_hash(raw), raw[:14] + "...", label, user_id, minutes, now()))
    db().commit()
    audit(current_user()["id"], "admin:create-key", label)
    # Raw key shown ONCE to admin; only its hash is stored.
    return jsonify(ok=True, msg="API key created - copy it now, it will not be shown again",
                   api_key=raw)


@app.route("/niloy/api/keys/<int:key_id>", methods=["POST"])
@admin_required
def admin_key_action(key_id):
    data = request.get_json(force=True, silent=True) or {}
    action = data.get("action")
    if action == "toggle":
        db().execute("UPDATE api_keys SET active=1-active WHERE id=?", (key_id,))
    elif action == "assign":
        uid = data.get("user_id") or None
        db().execute("UPDATE api_keys SET user_id=? WHERE id=?",
                     (int(uid) if uid else None, key_id))
    elif action == "minutes":
        db().execute("UPDATE api_keys SET minutes_limit=? WHERE id=?",
                     (max(int(data.get("value") or 0), 0), key_id))
    elif action == "add_minutes":
        db().execute("UPDATE api_keys SET minutes_limit=minutes_limit+? WHERE id=?",
                     (max(int(data.get("value") or 0), 0), key_id))
    elif action == "reset_time":
        db().execute("UPDATE api_keys SET minutes_used=0 WHERE id=?", (key_id,))
    elif action == "delete":
        db().execute("DELETE FROM api_keys WHERE id=?", (key_id,))
    else:
        return jsonify(ok=False, msg="Unknown action"), 400
    db().commit()
    audit(current_user()["id"], f"admin:key-{action}", str(key_id))
    return jsonify(ok=True, msg="Done")


@app.route("/api/rdp/redeem", methods=["POST"])
@login_required
def redeem_rdp_key():
    raw = str((request.get_json(force=True, silent=True) or {}).get("api_key") or "")
    row = db().execute("SELECT * FROM api_keys WHERE key_hash=? AND active=1",
                       (key_hash(raw),)).fetchone()
    if not row:
        return jsonify(ok=False, msg="Invalid or revoked API key"), 400
    me = current_user()
    if row["user_id"] and row["user_id"] != me["id"]:
        return jsonify(ok=False, msg="This key belongs to another user"), 403
    db().execute("UPDATE api_keys SET user_id=?, last_used=? WHERE id=?",
                 (me["id"], now(), row["id"]))
    db().commit()
    audit(me["id"], "rdp:redeem-key", row["label"] or "")
    return jsonify(ok=True, msg="RDP unlocked! You can now start the desktop.")


@app.route("/api/rdp/access")
def rdp_access_api():
    """Programmatic check: send header X-API-Key: nc_rdp_..."""
    raw = request.headers.get("X-API-Key", "")
    row = db().execute(
        "SELECT k.*, u.username FROM api_keys k LEFT JOIN users u ON u.id=k.user_id"
        " WHERE k.key_hash=? AND k.active=1", (key_hash(raw),)).fetchone() if raw else None
    if not row:
        return jsonify(ok=False, rdp=False, msg="Invalid or revoked API key"), 401
    db().execute("UPDATE api_keys SET last_used=? WHERE id=?", (now(), row["id"]))
    db().commit()
    return jsonify(ok=True, rdp=True, username=row["username"], label=row["label"])


# ---------------------------------------------------------------- workspace CRUD + power
@app.route("/api/workspaces", methods=["POST"])
@login_required
def create_workspace():
    user = current_user()
    data = request.get_json(force=True, silent=True) or {}
    name = (data.get("name") or "").strip()[:60]
    if not name:
        return jsonify(ok=False, msg="Name is required"), 400
    count = db().execute("SELECT COUNT(*) c FROM workspaces WHERE user_id=?",
                         (user["id"],)).fetchone()["c"]
    if user["max_workspaces"] >= 0 and count >= user["max_workspaces"]:
        return jsonify(ok=False, msg=f"Limit reached ({user['max_workspaces']} servers). Ask admin."), 403
    main_file = secure_filename(data.get("main_file") or "main.py") or "main.py"
    start_command = (data.get("start_command") or f"python3 {main_file}").strip()[:200]
    cur = db().execute(
        "INSERT INTO workspaces(user_id,name,main_file,start_command,created_at)"
        " VALUES(?,?,?,?,?)", (user["id"], name, main_file, start_command, now()))
    db().commit()
    ws_id = cur.lastrowid
    folder = ws_dir(user["id"], ws_id)
    main_path = os.path.join(folder, main_file)
    if not os.path.exists(main_path):
        with open(main_path, "w", encoding="utf-8") as fh:
            fh.write('print("Hello from your NiloyCloud workspace!")\n'
                     'import time\nwhile True:\n    print("running...", flush=True)\n    time.sleep(10)\n')
    with open(os.path.join(folder, "requirements.txt"), "a", encoding="utf-8") as fh:
        pass
    audit(user["id"], "workspace:create", name)
    return jsonify(ok=True, id=ws_id, msg="Workspace created")


def stop_process(ws_id):
    charge_bot_time(ws_id)
    proc = processes.get(ws_id)
    if proc and proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            proc.wait(timeout=5)
        except Exception:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                pass
    with lock:
        processes.pop(ws_id, None)


def start_process(row):
    stop_process(row["id"])
    folder = ws_dir(row["user_id"], row["id"])
    env = os.environ.copy()
    for e in db().execute("SELECT key,value FROM env_vars WHERE workspace_id=?", (row["id"],)):
        env[e["key"]] = e["value"]
    pkgs = os.path.join(folder, ".packages")
    env["PYTHONPATH"] = pkgs + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUNBUFFERED"] = "1"
    env["WORKSPACE_ID"] = str(row["id"])
    try:
        argv = shlex.split(row["start_command"])
    except ValueError:
        return None, "Invalid start command"
    if not argv:
        return None, "Start command is empty"
    append_log(row["user_id"], row["id"], f"\n[{now()}] starting: {row['start_command']}\n")
    try:
        proc = subprocess.Popen(argv, cwd=folder, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                start_new_session=True)
    except Exception as exc:
        return None, f"Launch error: {exc}"
    with lock:
        processes[row["id"]] = proc
    bot_started[row["id"]] = (row["user_id"], time.time())
    threading.Thread(target=capture_output, args=(row["id"], row["user_id"], proc),
                     daemon=True).start()
    db().execute("UPDATE workspaces SET status='running', pid=?, last_started=? WHERE id=?",
                 (proc.pid, now(), row["id"]))
    db().commit()
    return proc, "Started"


@app.route("/api/workspaces/<int:ws_id>/power", methods=["POST"])
@login_required
def workspace_power(ws_id):
    row = get_ws(ws_id)
    action = (request.get_json(force=True, silent=True) or {}).get("action")
    user = current_user()
    if action in ("start", "restart"):
        owner = db().execute("SELECT * FROM users WHERE id=?",
                             (row["user_id"],)).fetchone()
        if enforce_bot_time(owner):
            return jsonify(ok=False, msg="Bot time finished. "
                           "Ask the admin for permission / more time."), 403
    if action == "start":
        proc, msg = start_process(row)
        if not proc:
            return jsonify(ok=False, msg=msg), 400
    elif action == "stop":
        stop_process(ws_id)
        db().execute("UPDATE workspaces SET status='stopped', pid=NULL WHERE id=?", (ws_id,))
        db().commit()
        msg = "Stopped"
    elif action == "restart":
        stop_process(ws_id)
        time.sleep(0.5)
        proc, msg = start_process(row)
        if not proc:
            return jsonify(ok=False, msg=msg), 400
        msg = "Restarted"
    else:
        return jsonify(ok=False, msg="Unknown action"), 400
    audit(user["id"], f"workspace:{action}", row["name"])
    return jsonify(ok=True, msg=msg)


@app.route("/api/workspaces/<int:ws_id>/update", methods=["POST"])
@login_required
def workspace_update(ws_id):
    row = get_ws(ws_id)
    data = request.get_json(force=True, silent=True) or {}
    name = (data.get("name") or row["name"]).strip()[:60]
    main_file = secure_filename(data.get("main_file") or row["main_file"]) or row["main_file"]
    start_command = (data.get("start_command") or row["start_command"]).strip()[:200]
    db().execute("UPDATE workspaces SET name=?, main_file=?, start_command=? WHERE id=?",
                 (name, main_file, start_command, ws_id))
    db().commit()
    audit(current_user()["id"], "workspace:update", name)
    return jsonify(ok=True, msg="Saved")


@app.route("/api/workspaces/<int:ws_id>/delete", methods=["POST"])
@login_required
def workspace_delete(ws_id):
    row = get_ws(ws_id)
    stop_process(ws_id)
    stop_desktop(ws_id)
    shutil.rmtree(ws_dir(row["user_id"], ws_id), ignore_errors=True)
    db().execute("DELETE FROM env_vars WHERE workspace_id=?", (ws_id,))
    db().execute("DELETE FROM workspaces WHERE id=?", (ws_id,))
    db().commit()
    audit(current_user()["id"], "workspace:delete", row["name"])
    return jsonify(ok=True, msg="Deleted")


@app.route("/api/workspaces/<int:ws_id>/logs")
@login_required
def workspace_logs(ws_id):
    row = get_ws(ws_id)
    path = log_path(row["user_id"], ws_id)
    text = ""
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="ignore") as fh:
            text = fh.read()[-60000:]
    return jsonify(ok=True, logs=text or "No logs yet. Start the workspace.",
                   status=sync_status(row)["status"])


@app.route("/api/workspaces/<int:ws_id>/logs/clear", methods=["POST"])
@login_required
def workspace_logs_clear(ws_id):
    row = get_ws(ws_id)
    open(log_path(row["user_id"], ws_id), "w").close()
    return jsonify(ok=True, msg="Logs cleared")


@app.route("/api/workspaces/<int:ws_id>/install", methods=["POST"])
@login_required
def workspace_install(ws_id):
    row = get_ws(ws_id)
    folder = ws_dir(row["user_id"], ws_id)
    req = os.path.join(folder, "requirements.txt")
    if not os.path.exists(req) or os.path.getsize(req) == 0:
        return jsonify(ok=False, msg="requirements.txt is empty"), 400
    append_log(row["user_id"], ws_id, f"\n[{now()}] installing requirements...\n")
    proc = subprocess.Popen(
        [shutil.which("python3") or "python3", "-m", "pip", "install",
         "--target", os.path.join(folder, ".packages"), "-r", req],
        cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        start_new_session=True)
    threading.Thread(target=capture_output, args=(ws_id, row["user_id"], proc, False),
                     daemon=True).start()
    audit(current_user()["id"], "workspace:install", row["name"])
    return jsonify(ok=True, msg="Installing in background — watch Logs")


# ---------------------------------------------------------------- env vars
@app.route("/api/workspaces/<int:ws_id>/env", methods=["POST"])
@login_required
def env_save(ws_id):
    get_ws(ws_id)
    data = request.get_json(force=True, silent=True) or {}
    key = (data.get("key") or "").strip()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
        return jsonify(ok=False, msg="Invalid variable name"), 400
    db().execute("INSERT INTO env_vars(workspace_id,key,value) VALUES(?,?,?)"
                 " ON CONFLICT(workspace_id,key) DO UPDATE SET value=excluded.value",
                 (ws_id, key, data.get("value", "")))
    db().commit()
    return jsonify(ok=True, msg="Saved (restart workspace to apply)")


@app.route("/api/workspaces/<int:ws_id>/env/delete", methods=["POST"])
@login_required
def env_delete(ws_id):
    get_ws(ws_id)
    key = (request.get_json(force=True, silent=True) or {}).get("key", "")
    db().execute("DELETE FROM env_vars WHERE workspace_id=? AND key=?", (ws_id, key))
    db().commit()
    return jsonify(ok=True, msg="Deleted")


# ---------------------------------------------------------------- files
@app.route("/api/workspaces/<int:ws_id>/files")
@login_required
def files_list(ws_id):
    row = get_ws(ws_id)
    base = ws_dir(row["user_id"], ws_id)
    rel = request.args.get("path", "")
    folder = safe_join(base, rel)
    if not os.path.isdir(folder):
        return jsonify(ok=False, msg="Folder not found"), 404
    items = []
    for name in sorted(os.listdir(folder), key=lambda n: (not os.path.isdir(os.path.join(folder, n)), n.lower())):
        if name in (".packages",):
            continue
        full = os.path.join(folder, name)
        items.append({"name": name, "dir": os.path.isdir(full),
                      "size": os.path.getsize(full) if os.path.isfile(full) else 0,
                      "path": os.path.join(rel, name) if rel else name})
    return jsonify(ok=True, path=rel, items=items)


@app.route("/api/workspaces/<int:ws_id>/files/read")
@login_required
def files_read(ws_id):
    row = get_ws(ws_id)
    target = safe_join(ws_dir(row["user_id"], ws_id), request.args.get("path", ""))
    if not os.path.isfile(target):
        return jsonify(ok=False, msg="File not found"), 404
    if os.path.getsize(target) > 1024 * 1024:
        return jsonify(ok=False, msg="File too large to edit (1 MB limit)"), 400
    with open(target, encoding="utf-8", errors="replace") as fh:
        return jsonify(ok=True, content=fh.read())


@app.route("/api/workspaces/<int:ws_id>/files/save", methods=["POST"])
@login_required
def files_save(ws_id):
    row = get_ws(ws_id)
    data = request.get_json(force=True, silent=True) or {}
    target = safe_join(ws_dir(row["user_id"], ws_id), data.get("path", ""))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(data.get("content", ""))
    audit(current_user()["id"], "file:save", data.get("path", ""))
    return jsonify(ok=True, msg="Saved")


@app.route("/api/workspaces/<int:ws_id>/files/create", methods=["POST"])
@login_required
def files_create(ws_id):
    row = get_ws(ws_id)
    data = request.get_json(force=True, silent=True) or {}
    target = safe_join(ws_dir(row["user_id"], ws_id), data.get("path", ""))
    if os.path.exists(target):
        return jsonify(ok=False, msg="Already exists"), 400
    if data.get("kind") == "folder":
        os.makedirs(target)
    else:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        open(target, "a").close()
    return jsonify(ok=True, msg="Created")


@app.route("/api/workspaces/<int:ws_id>/files/rename", methods=["POST"])
@login_required
def files_rename(ws_id):
    row = get_ws(ws_id)
    data = request.get_json(force=True, silent=True) or {}
    base = ws_dir(row["user_id"], ws_id)
    src = safe_join(base, data.get("path", ""))
    dst = safe_join(base, data.get("new_path", ""))
    if not os.path.exists(src):
        return jsonify(ok=False, msg="Not found"), 404
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    os.rename(src, dst)
    return jsonify(ok=True, msg="Renamed")


@app.route("/api/workspaces/<int:ws_id>/files/delete", methods=["POST"])
@login_required
def files_delete(ws_id):
    row = get_ws(ws_id)
    data = request.get_json(force=True, silent=True) or {}
    target = safe_join(ws_dir(row["user_id"], ws_id), data.get("path", ""))
    if target == ws_dir(row["user_id"], ws_id):
        return jsonify(ok=False, msg="Cannot delete workspace root"), 400
    if os.path.isdir(target):
        shutil.rmtree(target)
    elif os.path.exists(target):
        os.remove(target)
    audit(current_user()["id"], "file:delete", data.get("path", ""))
    return jsonify(ok=True, msg="Deleted")


@app.route("/api/workspaces/<int:ws_id>/files/upload", methods=["POST"])
@login_required
def files_upload(ws_id):
    row = get_ws(ws_id)
    base = ws_dir(row["user_id"], ws_id)
    rel = request.form.get("path", "")
    folder = safe_join(base, rel)
    os.makedirs(folder, exist_ok=True)
    saved = []
    for f in request.files.getlist("files"):
        name = secure_filename(f.filename or "")
        if not name:
            continue
        dest = os.path.join(folder, name)
        f.save(dest)
        saved.append(name)
        if name.lower().endswith(".zip") and request.form.get("extract") == "1":
            with zipfile.ZipFile(dest) as zf:
                for member in zf.namelist():
                    target = safe_join(folder, member)
                    if member.endswith("/"):
                        os.makedirs(target, exist_ok=True)
                    else:
                        os.makedirs(os.path.dirname(target), exist_ok=True)
                        with zf.open(member) as src, open(target, "wb") as out:
                            shutil.copyfileobj(src, out)
            os.remove(dest)
    audit(current_user()["id"], "file:upload", ", ".join(saved))
    return jsonify(ok=True, msg=f"Uploaded: {', '.join(saved) or 'nothing'}")


@app.route("/api/workspaces/<int:ws_id>/files/download")
@login_required
def files_download(ws_id):
    row = get_ws(ws_id)
    target = safe_join(ws_dir(row["user_id"], ws_id), request.args.get("path", ""))
    if os.path.isfile(target):
        return send_file(target, as_attachment=True)
    if os.path.isdir(target):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for root, _dirs, files in os.walk(target):
                if ".packages" in root:
                    continue
                for name in files:
                    full = os.path.join(root, name)
                    zf.write(full, os.path.relpath(full, target))
        buf.seek(0)
        return send_file(buf, as_attachment=True,
                         download_name=f"{row['name']}.zip", mimetype="application/zip")
    abort(404)


# ---------------------------------------------------------------- terminal
@app.route("/api/workspaces/<int:ws_id>/terminal", methods=["POST"])
@login_required
def terminal_run(ws_id):
    if not allow_terminal():
        return jsonify(ok=False, msg="Terminal disabled by admin"), 403
    row = get_ws(ws_id)
    user = current_user()
    command = ((request.get_json(force=True, silent=True) or {}).get("command") or "").strip()
    base = ws_dir(row["user_id"], ws_id)
    rel_cwd = term_cwd.get((user["id"], ws_id), "")
    if not command:
        return jsonify(ok=True, output="", cwd=rel_cwd or "~")
    if command == "clear":
        return jsonify(ok=True, output="\x1b[2J", cwd=rel_cwd or "~")
    if command == "cd" or command.startswith("cd "):
        dest = command[2:].strip() or ""
        new_rel = os.path.normpath(os.path.join(rel_cwd, dest)) if dest else ""
        if new_rel == ".":
            new_rel = ""
        target = safe_join(base, new_rel)
        if os.path.isdir(target):
            term_cwd[(user["id"], ws_id)] = new_rel
            return jsonify(ok=True, output="", cwd=new_rel or "~")
        return jsonify(ok=True, output=f"cd: no such folder: {dest}\n", cwd=rel_cwd or "~")
    env = os.environ.copy()
    env["PYTHONPATH"] = os.path.join(base, ".packages") + os.pathsep + env.get("PYTHONPATH", "")
    try:
        result = subprocess.run(command, shell=True, cwd=safe_join(base, rel_cwd),
                                env=env, capture_output=True, text=True, timeout=25)
        output = (result.stdout or "") + (result.stderr or "")
    except subprocess.TimeoutExpired:
        output = "[command timed out after 25s]\n"
    audit(user["id"], "terminal:run", command[:120])
    return jsonify(ok=True, output=output, cwd=rel_cwd or "~")


# ---------------------------------------------------------------- desktop (VNC/noVNC)
def desktop_capability():
    tools = {name: bool(shutil.which(name)) for name in
             ("Xvnc", "startxfce4", "xfce4-session")}
    return {"supported": tools["Xvnc"] and (tools["startxfce4"] or tools["xfce4-session"]),
            "tools": tools,
            "running": any(p.poll() is None for procs in desktop_procs.values() for p in procs)}


def desktop_ports(ws_id):
    return 90 + (ws_id % 9), 5900 + (ws_id % 9)   # display, vnc port


def seed_windows_desktop(folder):
    """Make the XFCE desktop look and feel like Windows: Windows-10 theme +
    icons, blue hero wallpaper, bottom taskbar with Start button, system
    tray + clock, This PC / Home / Recycle Bin desktop icons."""
    cfg = os.path.join(folder, ".config", "xfce4", "xfconf", "xfce-perchannel-xml")
    os.makedirs(cfg, exist_ok=True)
    pics = os.path.join(folder, "Pictures")
    os.makedirs(pics, exist_ok=True)
    wallpaper = os.path.join(pics, "windows-wallpaper.jpg")
    src_wall = os.path.join(BASE_DIR, "assets", "windows-wallpaper.jpg")
    if os.path.exists(src_wall) and not os.path.exists(wallpaper):
        shutil.copy(src_wall, wallpaper)
    logo = os.path.join(BASE_DIR, "assets", "windows-logo.png")
    whisker = any(os.path.exists(p) for p in (
        "/usr/lib/x86_64-linux-gnu/xfce4/panel/plugins/libwhiskermenu.so",
        "/usr/lib/aarch64-linux-gnu/xfce4/panel/plugins/libwhiskermenu.so",
        "/usr/lib/xfce4/panel/plugins/libwhiskermenu.so"))
    start_plugin = "whiskermenu" if whisker else "applicationsmenu"
    files = {
      "xsettings.xml": f"""<?xml version="1.0" encoding="UTF-8"?>
<channel name="xsettings" version="1.0">
  <property name="Net" type="empty">
    <property name="ThemeName" type="string" value="Windows-10"/>
    <property name="IconThemeName" type="string" value="Windows-10"/>
  </property>
  <property name="Gtk" type="empty">
    <property name="FontName" type="string" value="DejaVu Sans 10"/>
    <property name="MonospaceFontName" type="string" value="DejaVu Sans Mono 10"/>
  </property>
</channel>
""",
      "xfwm4.xml": """<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfwm4" version="1.0">
  <property name="general" type="empty">
    <property name="theme" type="string" value="Windows-10"/>
    <property name="title_alignment" type="string" value="left"/>
    <property name="button_layout" type="string" value="O|HMC"/>
    <property name="workspace_count" type="int" value="1"/>
  </property>
</channel>
""",
      "xfce4-desktop.xml": f"""<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfce4-desktop" version="1.0">
  <property name="backdrop" type="empty">
    <property name="screen0" type="empty">
      <property name="monitor0" type="empty">
        <property name="workspace0" type="empty">
          <property name="last-image" type="string" value="{wallpaper}"/>
          <property name="image-style" type="int" value="5"/>
        </property>
      </property>
      <property name="monitorVNC-0" type="empty">
        <property name="workspace0" type="empty">
          <property name="last-image" type="string" value="{wallpaper}"/>
          <property name="image-style" type="int" value="5"/>
        </property>
      </property>
    </property>
  </property>
  <property name="desktop-icons" type="empty">
    <property name="style" type="int" value="2"/>
    <property name="icon-size" type="int" value="48"/>
    <property name="file-icons" type="empty">
      <property name="show-home" type="bool" value="true"/>
      <property name="show-filesystem" type="bool" value="true"/>
      <property name="show-trash" type="bool" value="true"/>
      <property name="show-removable" type="bool" value="false"/>
    </property>
  </property>
</channel>
""",
      "xfce4-panel.xml": f"""<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfce4-panel" version="1.0">
  <property name="configver" type="int" value="2"/>
  <property name="panels" type="array">
    <value type="int" value="1"/>
    <property name="panel-1" type="empty">
      <property name="position" type="string" value="p=10;x=0;y=0"/>
      <property name="length" type="uint" value="100"/>
      <property name="position-locked" type="bool" value="true"/>
      <property name="size" type="uint" value="42"/>
      <property name="icon-size" type="uint" value="24"/>
      <property name="dark-mode" type="bool" value="true"/>
      <property name="plugin-ids" type="array">
        <value type="int" value="1"/><value type="int" value="2"/>
        <value type="int" value="3"/><value type="int" value="4"/>
        <value type="int" value="5"/><value type="int" value="6"/>
      </property>
    </property>
  </property>
  <property name="plugins" type="empty">
    <property name="plugin-1" type="string" value="{start_plugin}">
      <property name="button-icon" type="string" value="{logo}"/>
      <property name="show-button-title" type="bool" value="false"/>
      <property name="button-title" type="string" value=""/>
    </property>
    <property name="plugin-2" type="string" value="tasklist">
      <property name="show-labels" type="bool" value="true"/>
      <property name="grouping" type="uint" value="0"/>
    </property>
    <property name="plugin-3" type="string" value="separator">
      <property name="expand" type="bool" value="true"/>
      <property name="style" type="uint" value="0"/>
    </property>
    <property name="plugin-4" type="string" value="systray"/>
    <property name="plugin-5" type="string" value="clock">
      <property name="digital-time-format" type="string" value="%I:%M %p"/>
      <property name="digital-date-format" type="string" value="%d/%m/%Y"/>
    </property>
    <property name="plugin-6" type="string" value="showdesktop"/>
  </property>
</channel>
""",
    }
    marker = os.path.join(cfg, ".windows-look-v2")
    if not os.path.exists(marker):
        for name, content in files.items():
            with open(os.path.join(cfg, name), "w", encoding="utf-8") as fh:
                fh.write(content)
        gtk_dir = os.path.join(folder, ".config", "gtk-3.0")
        os.makedirs(gtk_dir, exist_ok=True)
        with open(os.path.join(gtk_dir, "settings.ini"), "w", encoding="utf-8") as fh:
            fh.write("[Settings]\ngtk-theme-name=Windows-10\n"
                     "gtk-icon-theme-name=Windows-10\ngtk-font-name=DejaVu Sans 10\n")
        open(marker, "w").close()


def stop_desktop(ws_id):
    charge_rdp_time(ws_id)
    for proc in desktop_procs.pop(ws_id, []):
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            pass


@app.route("/api/workspaces/<int:ws_id>/metrics")
@login_required
def api_ws_metrics(ws_id):
    row = sync_status(get_ws(ws_id))
    m = host_metrics()
    uptime = 0
    if row["status"] == "running" and row["last_started"]:
        try:
            started = datetime.strptime(row["last_started"], "%Y-%m-%d %H:%M:%S")
            started = started.replace(tzinfo=timezone.utc)
            uptime = max(int((datetime.now(timezone.utc) - started).total_seconds()), 0)
        except ValueError:
            uptime = 0
    owner = db().execute("SELECT * FROM users WHERE id=?",
                         (row["user_id"],)).fetchone()
    if enforce_bot_time(owner):
        row = sync_status(get_ws(ws_id))
    binfo = bot_time_info(owner)
    m.update({"ok": True, "status": row["status"], "uptime_sec": uptime,
              "bot_time_left_min": binfo["left_min"],
              "bot_time_limit_min": binfo["limit_min"],
              "ws_size_mb": round(dir_size_mb(ws_dir(row["user_id"], ws_id)), 2)})
    return jsonify(m)


@app.route("/api/workspaces/<int:ws_id>/desktop", methods=["POST"])
@login_required
def desktop_action(ws_id):
    row = get_ws(ws_id)
    action = (request.get_json(force=True, silent=True) or {}).get("action")
    cap = desktop_capability()
    if action == "stop":
        stop_desktop(ws_id)
        return jsonify(ok=True, msg="Desktop stopped")
    if action == "status":
        procs = desktop_procs.get(ws_id, [])
        running = bool(procs) and all(p.poll() is None for p in procs)
        tinfo = rdp_time_info(current_user())
        session_min = 0
        if ws_id in desktop_started:
            session_min = (time.time() - desktop_started[ws_id][1]) / 60.0
        left = None
        if tinfo and not tinfo["unlimited"]:
            left = round(max(tinfo["left_min"] - session_min, 0), 1)
            if running and left <= 0:
                stop_desktop(ws_id)
                running = False
        return jsonify(ok=True, supported=cap["supported"], running=running,
                       time_left_min=left,
                       time_limit_min=(tinfo or {}).get("limit_min", 0))
    if action != "start":
        return jsonify(ok=False, msg="Unknown action"), 400
    if not has_rdp_access(current_user()):
        return jsonify(ok=False, msg="RDP locked: you need an API key from the admin."), 403
    tinfo = rdp_time_info(current_user())
    if tinfo and not tinfo["unlimited"] and tinfo["left_min"] <= 0:
        return jsonify(ok=False, msg="RDP time finished. Ask the admin for more time."), 403
    if not cap["supported"]:
        return jsonify(ok=False, supported=False,
                       msg="Desktop tools missing on this host. Deploy with the "
                           "included Dockerfile (XFCE + VNC built in)."), 400
    existing = desktop_procs.get(ws_id, [])
    if existing and all(p.poll() is None for p in existing):
        return jsonify(ok=True, supported=True, running=True, msg="Desktop already running")
    if existing:  # half-dead desktop (black screen) -> clean restart
        stop_desktop(ws_id)
        time.sleep(0.5)
    display, vnc_port = desktop_ports(ws_id)
    folder = ws_dir(row["user_id"], ws_id)
    seed_windows_desktop(folder)
    env = os.environ.copy()
    env.update({"DISPLAY": f":{display}", "HOME": folder,
                "XDG_CONFIG_HOME": os.path.join(folder, ".config"),
                "XDG_CACHE_HOME": os.path.join(folder, ".cache")})
    procs = [subprocess.Popen(
        ["Xvnc", f":{display}", "-geometry", "1024x600", "-depth", "16",
         "-rfbport", str(vnc_port), "-SecurityTypes", "None",
         "-AlwaysShared", "-AcceptKeyEvents", "-AcceptPointerEvents"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True, env=env)]
    for _ in range(30):                      # wait until VNC port accepts
        try:
            with socket.create_connection(("127.0.0.1", vnc_port), timeout=0.3):
                break
        except OSError:
            time.sleep(0.2)
    session_cmd = "startxfce4" if shutil.which("startxfce4") else "xfce4-session"
    if shutil.which("dbus-run-session"):
        argv = ["dbus-run-session", "--", session_cmd]
    elif shutil.which("dbus-launch"):
        argv = ["dbus-launch", "--exit-with-session", session_cmd]
    else:
        argv = [session_cmd]
    log_fh = open(os.path.join(folder, ".desktop.log"), "ab")
    procs.append(subprocess.Popen(
        argv, cwd=folder, stdout=log_fh, stderr=subprocess.STDOUT,
        start_new_session=True, env=env))
    time.sleep(2.5)  # let the session come up before the browser connects
    if any(p.poll() is not None for p in procs):
        stop_desktop(ws_id)
        return jsonify(ok=False, supported=True, running=False,
                       msg="Desktop session failed to start. Press Start RDP again."), 500
    desktop_procs[ws_id] = procs
    desktop_started[ws_id] = (current_user()["id"], time.time())
    audit(current_user()["id"], "desktop:start", row["name"])
    return jsonify(ok=True, supported=True, running=True, msg="Desktop started")


@sock.route("/api/workspaces/<int:ws_id>/desktop/ws")
def desktop_ws(ws, ws_id):
    """Bridge browser WebSocket <-> VNC TCP, same domain/port as the panel.
    This is what makes the RDP desktop work on single-port free hosts."""
    user = current_user()
    if not user or user["suspended"]:
        ws.close()
        return
    row = db().execute("SELECT * FROM workspaces WHERE id=?", (ws_id,)).fetchone()
    if not row or (row["user_id"] != user["id"] and user["role"] != "admin"):
        ws.close()
        return
    if not has_rdp_access(user):
        ws.close()
        return
    _display, vnc_port = desktop_ports(ws_id)
    try:
        tcp = socket.create_connection(("127.0.0.1", vnc_port), timeout=5)
    except OSError:
        ws.close()
        return
    tcp.settimeout(None)

    def tcp_to_ws():
        try:
            while True:
                data = tcp.recv(65536)
                if not data:
                    break
                ws.send(data)
        except Exception:
            pass
        finally:
            try:
                ws.close()
            except Exception:
                pass

    threading.Thread(target=tcp_to_ws, daemon=True).start()
    try:
        while True:
            data = ws.receive()
            if data is None:
                break
            if isinstance(data, str):
                data = data.encode()
            tcp.sendall(data)
    except Exception:
        pass
    finally:
        try:
            tcp.close()
        except Exception:
            pass


@app.route("/api/metrics")
@login_required
def api_metrics():
    return jsonify(ok=True, metrics=host_metrics(), desktop=desktop_capability())


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")),
            debug=os.environ.get("FLASK_DEBUG", "false").lower() == "true")
