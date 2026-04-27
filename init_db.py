"""
Deskly v2 - init DB
"""

import os
import sqlite3

import bcrypt

DB_PATH = os.path.join(os.path.dirname(__file__), "deskly.db")


def hash_password(pw):
    return bcrypt.hashpw(pw.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def init():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
        print(f"[init_db] sters DB existent: {DB_PATH}")

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.executescript(
        """
        CREATE TABLE users (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            email           TEXT UNIQUE NOT NULL,
            password_hash   TEXT NOT NULL,
            role            TEXT NOT NULL DEFAULT 'ANALYST',
            created_at      TEXT NOT NULL DEFAULT (datetime('now')),
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until    TEXT
        );

        CREATE TABLE password_resets (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER NOT NULL,
            token       TEXT UNIQUE NOT NULL,
            expires_at  TEXT NOT NULL,
            used_at     TEXT,
            created_at  TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE sessions (
            id          TEXT PRIMARY KEY,
            user_id     INTEGER NOT NULL,
            created_at  TEXT NOT NULL DEFAULT (datetime('now')),
            last_seen   TEXT NOT NULL DEFAULT (datetime('now')),
            valid       INTEGER NOT NULL DEFAULT 1,
            ip_address  TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE tickets (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            title       TEXT NOT NULL,
            description TEXT NOT NULL,
            severity    TEXT NOT NULL DEFAULT 'MED',
            status      TEXT NOT NULL DEFAULT 'OPEN',
            owner_id    INTEGER NOT NULL,
            created_at  TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at  TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (owner_id) REFERENCES users(id)
        );

        CREATE TABLE audit_logs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER,
            action      TEXT NOT NULL,
            resource    TEXT,
            resource_id TEXT,
            ip_address  TEXT,
            details     TEXT,
            timestamp   TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE INDEX idx_audit_user    ON audit_logs(user_id);
        CREATE INDEX idx_tickets_owner ON tickets(owner_id);
        CREATE INDEX idx_sessions_user ON sessions(user_id);
        """
    )

    seed_users = [
        ("alice@deskly.local",   "AliceStrong!2024", "MANAGER"),
        ("bob@deskly.local",     "BobSecurePwd#01",  "ANALYST"),
        ("charlie@deskly.local", "CharlieGood#9876", "ANALYST"),
    ]
    for email, pw, role in seed_users:
        cur.execute(
            "INSERT INTO users (email, password_hash, role) VALUES (?, ?, ?)",
            (email, hash_password(pw), role),
        )

    seed_tickets = [
        (1, "Server backup esuat",   "Backup nightly pe srv-01 a esuat la 03:12.",   "HIGH", "OPEN"),
        (1, "Update certificat SSL", "Certificatul *.deskly.local expira in 14 zile.", "MED",  "IN_PROGRESS"),
        (2, "Reset MFA pentru user", "Userul a pierdut telefonul, trebuie reset MFA.", "LOW",  "OPEN"),
        (3, "Filtru in audit log",   "Adauga filtru pe data in audit viewer.",         "LOW",  "OPEN"),
    ]
    for owner_id, title, desc, sev, st in seed_tickets:
        cur.execute(
            "INSERT INTO tickets (owner_id, title, description, severity, status) VALUES (?, ?, ?, ?, ?)",
            (owner_id, title, desc, sev, st),
        )

    conn.commit()
    conn.close()

    print(f"[init_db] DB creat la {DB_PATH}")
    print("[init_db] Conturi demo:")
    for email, pw, role in seed_users:
        print(f"  - {email}  /  {pw}  ({role})")


if __name__ == "__main__":
    init()
