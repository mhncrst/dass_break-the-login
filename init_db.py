"""
init_db.py - Inițializează baza de date SQLite pentru Deskly v1 (VULNERABIL).

ATENȚIE: Versiunea v1 este intenționat vulnerabilă pentru proiectul de
securitate. Parolele sunt stocate ca MD5 (hash slab, fără salt).
NU folosi acest cod în producție.
"""

import hashlib
import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(__file__), "deskly.db")


def md5(password: str) -> str:
    # VULNERABILITATE 4.2: hash slab (MD5), fara salt.
    return hashlib.md5(password.encode("utf-8")).hexdigest()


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
            locked          INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE password_resets (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER NOT NULL,
            token       TEXT NOT NULL,
            created_at  TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
        """
    )

    # Conturi demo. Parolele sunt deliberat slabe pentru a demonstra
    # vulnerabilitatiile 4.1 (password policy) și 4.3 (brute force).
    seed_users = [
        ("alice@deskly.local",   "123456",   "MANAGER"),
        ("bob@deskly.local",     "password", "ANALYST"),
        ("charlie@deskly.local", "qwerty",   "ANALYST"),
    ]

    for email, password, role in seed_users:
        cur.execute(
            "INSERT INTO users (email, password_hash, role) VALUES (?, ?, ?)",
            (email, md5(password), role),
        )

    conn.commit()
    conn.close()

    print(f"[init_db] DB creat la {DB_PATH}")
    print("[init_db] Conturi demo:")
    for email, password, role in seed_users:
        print(f"  - {email}  /  {password}  ({role})")


if __name__ == "__main__":
    init()
