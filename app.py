"""
Deskly v2 - secure build

Fix-uri pentru cerintele 4.1 - 4.6:
    4.1 password policy (min 10 char, complexitate)
    4.2 bcrypt cu cost 12
    4.3 rate limit per-IP + lockout cont
    4.4 mesaj generic + delay constant
    4.5 cookie HttpOnly/Secure/SameSite + sesiuni server-side
    4.6 token random urlsafe, expirare 15 min, one-time
Plus: tickets cu ownership check, audit log, error handling, CSP.
"""

import os
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

import bcrypt
from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

APP_DIR = os.path.dirname(__file__)
DB_PATH = os.path.join(APP_DIR, "deskly.db")

app = Flask(__name__)
app.secret_key = os.environ.get("DESKLY_SECRET_KEY") or secrets.token_hex(32)

# 4.5 cookie hardening
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("DESKLY_SECURE_COOKIES") == "1"
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)

PASSWORD_MIN_LEN = 10
LOGIN_RATE_LIMIT_PER_MIN = 10
LOGIN_LOCKOUT_FAILS = 5
LOGIN_LOCKOUT_MINUTES = 15
RESET_TOKEN_TTL_MINUTES = 15
LOGIN_CONSTANT_DELAY_SEC = 0.4


#DB helpers

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


#Audit

def audit(action, user_id=None, resource=None, resource_id=None, details=None):
    db = get_db()
    db.execute(
        "INSERT INTO audit_logs (user_id, action, resource, resource_id, ip_address, details) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, action, resource, resource_id, request.remote_addr, details),
    )
    db.commit()


#Password policy + hashing

def validate_password_policy(pw):
    if len(pw) < PASSWORD_MIN_LEN:
        return f"Parola trebuie sa aiba minim {PASSWORD_MIN_LEN} caractere."
    if not any(c.islower() for c in pw):
        return "Parola trebuie sa contina o litera mica."
    if not any(c.isupper() for c in pw):
        return "Parola trebuie sa contina o litera mare."
    if not any(c.isdigit() for c in pw):
        return "Parola trebuie sa contina o cifra."
    if all(c.isalnum() for c in pw):
        return "Parola trebuie sa contina un simbol."
    return None


def hash_password(pw):
    return bcrypt.hashpw(pw.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(pw, stored):
    try:
        return bcrypt.checkpw(pw.encode("utf-8"), stored.encode("utf-8"))
    except (ValueError, TypeError):
        return False


#Rate limiting (in-memory, per-IP)

_login_attempts = {}


def rate_limit_check(ip):
    now = time.time()
    bucket = _login_attempts.setdefault(ip, [])
    cutoff = now - 60
    bucket[:] = [t for t in bucket if t > cutoff]
    if len(bucket) >= LOGIN_RATE_LIMIT_PER_MIN:
        return False
    bucket.append(now)
    return True


#Auth helpers

def current_user():
    sid = session.get("session_id")
    if not sid:
        return None
    db = get_db()
    row = db.execute(
        "SELECT u.id, u.email, u.role FROM sessions s "
        "JOIN users u ON u.id = s.user_id "
        "WHERE s.id = ? AND s.valid = 1",
        (sid,),
    ).fetchone()
    if row:
        db.execute("UPDATE sessions SET last_seen = ? WHERE id = ?", (now_iso(), sid))
        db.commit()
    return row


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if current_user() is None:
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper


def manager_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        u = current_user()
        if u is None:
            return redirect(url_for("login"))
        if u["role"] != "MANAGER":
            audit("ACCESS_DENIED", user_id=u["id"], resource=request.path,
                  details="manager-only endpoint")
            abort(403)
        return fn(*a, **kw)
    return wrapper


@app.context_processor
def inject_current_user():
    return {"cu": current_user()}


#Security headers + error handlers

@app.after_request
def add_security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404, message="Pagina nu a fost gasita."), 404


@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403, message="Acces interzis."), 403


@app.errorhandler(429)
def too_many(_e):
    return render_template("error.html", code=429, message="Prea multe cereri."), 429


@app.errorhandler(500)
def server_error(_e):
    return render_template("error.html", code=500, message="Eroare interna."), 500


#Routes

@app.route("/")
def index():
    if current_user():
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


#Register

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        if not email or "@" not in email or len(email) > 254:
            error = "Email invalid."
        else:
            err = validate_password_policy(password)
            if err:
                error = err
            else:
                db = get_db()
                existing = db.execute(
                    "SELECT id FROM users WHERE email = ?", (email,)
                ).fetchone()
                if existing:
                    # mesaj generic - nu confirmam ca emailul e deja in DB
                    error = "Inregistrare esuata. Verifica datele si reincearca."
                else:
                    db.execute(
                        "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'ANALYST')",
                        (email, hash_password(password)),
                    )
                    db.commit()
                    new_id = db.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
                    audit("REGISTER", user_id=new_id, resource="user", resource_id=str(new_id))
                    flash("Cont creat. Te poti autentifica.")
                    return redirect(url_for("login"))

    return render_template("register.html", error=error)


#Login

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        started = time.time()

        ip = request.remote_addr or "unknown"
        if not rate_limit_check(ip):
            audit("LOGIN_RATE_LIMITED", details=f"ip={ip}")
            return render_template("error.html", code=429,
                                   message="Prea multe incercari de login."), 429

        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        db = get_db()
        user = db.execute(
            "SELECT id, email, password_hash, role, failed_attempts, locked_until "
            "FROM users WHERE email = ?",
            (email,),
        ).fetchone()

        ok = False
        if user is not None:
            if user["locked_until"] and user["locked_until"] > now_iso():
                audit("LOGIN_BLOCKED", user_id=user["id"], details="account locked")
            else:
                if verify_password(password, user["password_hash"]):
                    ok = True

        if ok:
            db.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                (user["id"],),
            )
            # 4.5 rotire sesiune
            session.clear()
            new_sid = secrets.token_urlsafe(32)
            db.execute(
                "INSERT INTO sessions (id, user_id, ip_address) VALUES (?, ?, ?)",
                (new_sid, user["id"], ip),
            )
            db.commit()
            session.permanent = True
            session["session_id"] = new_sid
            audit("LOGIN_SUCCESS", user_id=user["id"], resource="auth", details=f"ip={ip}")
        else:
            if user is not None:
                fails = user["failed_attempts"] + 1
                lock = None
                if fails >= LOGIN_LOCKOUT_FAILS:
                    lock = (datetime.now(timezone.utc)
                            + timedelta(minutes=LOGIN_LOCKOUT_MINUTES)
                            ).strftime("%Y-%m-%d %H:%M:%S")
                db.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                    (fails, lock, user["id"]),
                )
                db.commit()
                audit("LOGIN_FAIL", user_id=user["id"], details=f"ip={ip} attempts={fails}")
            else:
                audit("LOGIN_FAIL", details=f"ip={ip} email={email}")
            error = "Credentiale invalide."

        # delay constant - timing uniform
        elapsed = time.time() - started
        if elapsed < LOGIN_CONSTANT_DELAY_SEC:
            time.sleep(LOGIN_CONSTANT_DELAY_SEC - elapsed)

        if ok:
            return redirect(url_for("dashboard"))

    return render_template("login.html", error=error)


#Logout

@app.route("/logout", methods=["GET", "POST"])
def logout():
    sid = session.get("session_id")
    if sid:
        db = get_db()
        # invalidare server-side: cookie-ul replay-uit nu mai functioneaza
        db.execute("UPDATE sessions SET valid = 0 WHERE id = ?", (sid,))
        u = db.execute("SELECT user_id FROM sessions WHERE id = ?", (sid,)).fetchone()
        db.commit()
        if u:
            audit("LOGOUT", user_id=u["user_id"])
    session.clear()
    return redirect(url_for("login"))


#Dashboard

@app.route("/dashboard")
@login_required
def dashboard():
    u = current_user()
    db = get_db()
    open_count = db.execute(
        "SELECT COUNT(*) AS c FROM tickets WHERE owner_id = ? AND status = 'OPEN'",
        (u["id"],),
    ).fetchone()["c"]
    return render_template("dashboard.html", user=u, open_count=open_count)


#Forgot password

@app.route("/forgot", methods=["GET", "POST"])
def forgot_password():
    info = None
    reset_link = None
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        db = get_db()
        user = db.execute(
            "SELECT id FROM users WHERE email = ?", (email,)
        ).fetchone()

        # mesaj identic indiferent daca emailul exista
        info = "Daca emailul exista, am trimis un link de resetare."

        if user is not None:
            token = secrets.token_urlsafe(32)
            expires_at = (datetime.now(timezone.utc)
                          + timedelta(minutes=RESET_TOKEN_TTL_MINUTES)
                          ).strftime("%Y-%m-%d %H:%M:%S")
            db.execute(
                "INSERT INTO password_resets (user_id, token, expires_at) VALUES (?, ?, ?)",
                (user["id"], token, expires_at),
            )
            db.commit()
            audit("PASSWORD_RESET_REQUEST", user_id=user["id"])
            if app.debug:
                # in lab afisam linkul (in productie ar pleca pe mail)
                reset_link = url_for("reset_password", token=token, _external=True)
        else:
            audit("PASSWORD_RESET_REQUEST", details=f"email={email} (no user)")

    return render_template("forgot_password.html", info=info, reset_link=reset_link)


@app.route("/reset", methods=["GET", "POST"])
def reset_password():
    token = (request.values.get("token") or "").strip()
    error = None
    success = False

    db = get_db()
    rr = db.execute(
        "SELECT id, user_id, expires_at, used_at FROM password_resets WHERE token = ?",
        (token,),
    ).fetchone()

    if not rr:
        return render_template("error.html", code=400, message="Token invalid."), 400
    if rr["used_at"] is not None:
        return render_template("error.html", code=400, message="Token deja utilizat."), 400
    if rr["expires_at"] < now_iso():
        return render_template("error.html", code=400, message="Token expirat."), 400

    if request.method == "POST":
        new_pw = request.form.get("password") or ""
        err = validate_password_policy(new_pw)
        if err:
            error = err
        else:
            db.execute(
                "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = NULL "
                "WHERE id = ?",
                (hash_password(new_pw), rr["user_id"]),
            )
            # token one-time
            db.execute(
                "UPDATE password_resets SET used_at = ? WHERE id = ?",
                (now_iso(), rr["id"]),
            )
            # invalidam toate sesiunile active dupa reset
            db.execute("UPDATE sessions SET valid = 0 WHERE user_id = ?", (rr["user_id"],))
            db.commit()
            audit("PASSWORD_RESET_USE", user_id=rr["user_id"])
            success = True

    return render_template("reset_password.html", token=token, error=error, success=success)


#Tickets

@app.route("/tickets")
@login_required
def tickets_list():
    u = current_user()
    q = request.args.get("q", "").strip()
    db = get_db()

    if u["role"] == "MANAGER":
        if q:
            like = f"%{q}%"
            rows = db.execute(
                "SELECT t.*, us.email AS owner_email FROM tickets t "
                "JOIN users us ON us.id = t.owner_id "
                "WHERE t.title LIKE ? OR t.description LIKE ? "
                "ORDER BY t.updated_at DESC",
                (like, like),
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT t.*, us.email AS owner_email FROM tickets t "
                "JOIN users us ON us.id = t.owner_id "
                "ORDER BY t.updated_at DESC"
            ).fetchall()
    else:
        if q:
            like = f"%{q}%"
            rows = db.execute(
                "SELECT t.*, us.email AS owner_email FROM tickets t "
                "JOIN users us ON us.id = t.owner_id "
                "WHERE t.owner_id = ? AND (t.title LIKE ? OR t.description LIKE ?) "
                "ORDER BY t.updated_at DESC",
                (u["id"], like, like),
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT t.*, us.email AS owner_email FROM tickets t "
                "JOIN users us ON us.id = t.owner_id "
                "WHERE t.owner_id = ? ORDER BY t.updated_at DESC",
                (u["id"],),
            ).fetchall()

    return render_template("tickets_list.html", tickets=rows, user=u, q=q)


@app.route("/tickets/new", methods=["GET", "POST"])
@login_required
def ticket_new():
    u = current_user()
    error = None
    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        desc = (request.form.get("description") or "").strip()
        sev = request.form.get("severity") or "MED"
        if not title or not desc:
            error = "Titlu si descriere obligatorii."
        elif sev not in {"LOW", "MED", "HIGH"}:
            error = "Severitate invalida."
        else:
            db = get_db()
            db.execute(
                "INSERT INTO tickets (title, description, severity, owner_id) VALUES (?, ?, ?, ?)",
                (title, desc, sev, u["id"]),
            )
            db.commit()
            new_id = db.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
            audit("TICKET_CREATE", user_id=u["id"], resource="ticket", resource_id=str(new_id))
            return redirect(url_for("ticket_view", ticket_id=new_id))
    return render_template("ticket_form.html", error=error, ticket=None, user=u)


def _load_ticket_for_user(ticket_id, u):
    # ownership check anti-IDOR
    db = get_db()
    row = db.execute(
        "SELECT t.*, us.email AS owner_email FROM tickets t "
        "JOIN users us ON us.id = t.owner_id "
        "WHERE t.id = ?",
        (ticket_id,),
    ).fetchone()
    if row is None:
        abort(404)
    if u["role"] != "MANAGER" and row["owner_id"] != u["id"]:
        audit("ACCESS_DENIED", user_id=u["id"], resource="ticket",
              resource_id=str(ticket_id), details="ownership check failed")
        abort(404)
    return row


@app.route("/tickets/<int:ticket_id>")
@login_required
def ticket_view(ticket_id):
    u = current_user()
    t = _load_ticket_for_user(ticket_id, u)
    audit("TICKET_VIEW", user_id=u["id"], resource="ticket", resource_id=str(ticket_id))
    return render_template("ticket_view.html", ticket=t, user=u)


@app.route("/tickets/<int:ticket_id>/edit", methods=["GET", "POST"])
@login_required
def ticket_edit(ticket_id):
    u = current_user()
    t = _load_ticket_for_user(ticket_id, u)
    error = None
    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        desc = (request.form.get("description") or "").strip()
        sev = request.form.get("severity") or "MED"
        st = request.form.get("status") or "OPEN"
        if not title or not desc:
            error = "Titlu si descriere obligatorii."
        elif sev not in {"LOW", "MED", "HIGH"}:
            error = "Severitate invalida."
        elif st not in {"OPEN", "IN_PROGRESS", "RESOLVED"}:
            error = "Status invalid."
        else:
            db = get_db()
            db.execute(
                "UPDATE tickets SET title = ?, description = ?, severity = ?, status = ?, "
                "updated_at = ? WHERE id = ?",
                (title, desc, sev, st, now_iso(), ticket_id),
            )
            db.commit()
            audit("TICKET_EDIT", user_id=u["id"], resource="ticket", resource_id=str(ticket_id))
            return redirect(url_for("ticket_view", ticket_id=ticket_id))
    return render_template("ticket_form.html", error=error, ticket=t, user=u)


#Audit log (manager-only)

@app.route("/audit")
@manager_required
def audit_view():
    db = get_db()
    rows = db.execute(
        "SELECT a.*, u.email AS user_email FROM audit_logs a "
        "LEFT JOIN users u ON u.id = a.user_id "
        "ORDER BY a.id DESC LIMIT 200"
    ).fetchall()
    return render_template("audit.html", events=rows, user=current_user())


#Entrypoint

if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        print("[deskly] DB lipseste. Ruleaza: python init_db.py")
    app.run(host="0.0.0.0", port=5000, debug=True)
