"""
Deskly v1 - VULNERABLE BUILD
============================

Aplicație de autentificare intenționat vulnerabilă, folosită pentru proiectul
„Break the Login” (Curs: Dezvoltarea Aplicațiilor Software Securizate, FMI UB).

NU rula acest cod în producție și nu expune aplicația în afara unei mașini
virtuale izolate (VirtualBox / VMware).

Vulnerabilități intenționate (mapate pe cerințele 4.1 - 4.6):
    4.1 Password policy slab        - acceptă orice parolă, inclusiv "1"
    4.2 Stocare nesigură            - hash MD5, fără salt
    4.3 Lipsă rate-limiting         - login nelimitat
    4.4 User enumeration            - mesaje diferite "user inexistent" / "parolă greșită"
    4.5 Sesiuni nesigure            - cookie fără HttpOnly/Secure/SameSite, expirare lungă
    4.6 Reset parolă nesigur        - token predictibil, reutilizabil, fără expirare

Bonus:
    SQL Injection pe login          - query construit prin concatenare de string-uri
"""

import hashlib
import os
import sqlite3
import time
from datetime import timedelta

from flask import (
    Flask,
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

# Cheie hardcodată (slab, dar nu este vulnerabilitatea principală a proiectului).
app.secret_key = "deskly-v1-super-secret-key"

# VULNERABILITATE 4.5: Setări de sesiune nesigure.
#   - HttpOnly = False  ->  cookie-ul poate fi citit din JavaScript (XSS friendly)
#   - Secure   = False  ->  cookie-ul circulă și pe HTTP necriptat
#   - SameSite = None   ->  cookie-ul este trimis și pe cereri cross-site (CSRF friendly)
#   - Expirare 30 zile  ->  fereastră lungă de hijacking
app.config["SESSION_COOKIE_HTTPONLY"] = False
app.config["SESSION_COOKIE_SECURE"] = False
app.config["SESSION_COOKIE_SAMESITE"] = None
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)


# ---------- DB helpers ---------------------------------------------------- #

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def md5(text: str) -> str:
    # VULNERABILITATE 4.2: MD5 + fără salt.
    return hashlib.md5(text.encode("utf-8")).hexdigest()


# ---------- Routes -------------------------------------------------------- #

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


# ----- Register ----------------------------------------------------------- #

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        email = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""

        # VULNERABILITATE 4.1: Nu există nicio validare a parolei.
        # Sunt acceptate parole de 1 caracter, "123", "a", string gol etc.
        if not email or not password:
            error = "Email și parolă obligatorii."
        else:
            db = get_db()
            existing = db.execute(
                "SELECT id FROM users WHERE email = ?", (email,)
            ).fetchone()
            if existing:
                # Mesaj specific (scurgere de informație: îți spune că emailul e înregistrat).
                error = "Acest email este deja înregistrat."
            else:
                # Stocare cu MD5 (4.2).
                db.execute(
                    "INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'ANALYST')",
                    (email, md5(password)),
                )
                db.commit()
                return redirect(url_for("login"))

    return render_template("register.html", error=error)


# ----- Login -------------------------------------------------------------- #

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        email = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""

        # VULNERABILITATE BONUS: SQL Injection prin concatenare de string-uri.
        # Un atacator poate trimite email = `' OR '1'='1' --` ca să bypaseze login-ul.
        query = (
            "SELECT id, email, role FROM users "
            f"WHERE email = '{email}' AND password_hash = '{md5(password)}'"
        )
        db = get_db()
        try:
            row = db.execute(query).fetchone()
        except sqlite3.Error as exc:
            # VULNERABILITATE: leak de detalii din DB către client.
            return f"DB error: {exc}", 500

        if row is None:
            # VULNERABILITATE 4.4: User enumeration.
            # Verificăm separat dacă userul există ca să returnăm mesaje diferite.
            exists = db.execute(
                f"SELECT 1 FROM users WHERE email = '{email}'"
            ).fetchone()
            if exists:
                error = "Parolă incorectă."
            else:
                error = "Acest email nu este înregistrat."
            # VULNERABILITATE 4.3: Nu există rate limiting / lockout.
            # Putem încerca parole la nesfârșit fără nicio consecință.
        else:
            # VULNERABILITATE 4.5 (bis): Nu se rotește session id la login.
            session.permanent = True
            session["user_id"] = row["id"]
            session["email"] = row["email"]
            session["role"] = row["role"]
            return redirect(url_for("dashboard"))

    return render_template("login.html", error=error)


# ----- Logout ------------------------------------------------------------- #

@app.route("/logout")
def logout():
    # Logout „de fațadă”: doar șterge cheile din session.
    # Cookie-ul rămâne valid client-side dacă atacatorul are deja o copie
    # (4.5 - nu există server-side session store / blacklist).
    session.pop("user_id", None)
    session.pop("email", None)
    session.pop("role", None)
    return redirect(url_for("login"))


# ----- Dashboard ---------------------------------------------------------- #

@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    return render_template(
        "dashboard.html",
        email=session.get("email"),
        role=session.get("role"),
    )


# ----- Forgot password ---------------------------------------------------- #

@app.route("/forgot", methods=["GET", "POST"])
def forgot_password():
    info = None
    reset_link = None
    if request.method == "POST":
        email = (request.form.get("email") or "").strip()
        db = get_db()
        user = db.execute(
            "SELECT id FROM users WHERE email = ?", (email,)
        ).fetchone()

        if user:
            # VULNERABILITATE 4.6: Token predictibil (md5 din user_id + timestamp).
            # Cunoscând algoritmul și ora aproximativă, un atacator îl poate ghici.
            token = md5(f"{user['id']}-{int(time.time())}")

            # Token NU expiră, NU este invalidat după folosire => reutilizabil.
            db.execute(
                "INSERT INTO password_resets (user_id, token) VALUES (?, ?)",
                (user["id"], token),
            )
            db.commit()

            # În proiect nu trimitem email real — afișăm link-ul în pagină
            # (în producție acest link ar fi trimis prin email).
            reset_link = url_for("reset_password", token=token, _external=True)
            info = "Link de resetare generat (în producție ar fi trimis pe email)."
        else:
            # VULNERABILITATE 4.4 (bis): user enumeration și pe forgot.
            info = "Email-ul nu există în sistem."

    return render_template("forgot_password.html", info=info, reset_link=reset_link)


@app.route("/reset", methods=["GET", "POST"])
def reset_password():
    token = request.values.get("token", "")
    error = None
    success = False

    db = get_db()
    reset_row = db.execute(
        "SELECT id, user_id FROM password_resets WHERE token = ?", (token,)
    ).fetchone()

    if not reset_row:
        return "Token invalid.", 400

    if request.method == "POST":
        new_password = request.form.get("password") or ""
        if not new_password:
            error = "Parolă obligatorie."
        else:
            # 4.1 + 4.2: nicio validare, MD5.
            db.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (md5(new_password), reset_row["user_id"]),
            )
            # VULNERABILITATE 4.6 (bis): NU ștergem token-ul după folosire.
            # Poate fi reutilizat la nesfârșit.
            db.commit()
            success = True

    return render_template(
        "reset_password.html",
        token=token,
        error=error,
        success=success,
    )


# ---------- Entrypoint ---------------------------------------------------- #

if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        print("[deskly] DB lipsește. Rulează: python init_db.py")
    # 0.0.0.0 ca să fie accesibil din browserul VM-ului.
    app.run(host="0.0.0.0", port=5000, debug=True)
