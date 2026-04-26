# Deskly — Build, Hack & Secure

Aplicație didactică de autentificare folosită pentru proiectul **„Break the Login”**
(Curs: Dezvoltarea Aplicațiilor Software Securizate, FMI – Universitatea din București,
Conf. Univ. Dr. Marius Iulian Mihăilescu).

> **AVERTISMENT.** Versiunea de pe branch-ul `vulnerable` (v1) este intenționat
> nesigură. Rulează exclusiv într-o mașină virtuală izolată (VirtualBox/VMware) și
> niciodată pe o mașină reală sau expusă în rețea publică.

## Branch-uri

| Branch       | Descriere                                                          |
|--------------|--------------------------------------------------------------------|
| `vulnerable` | v1 – aplicație funcțională, dar cu 6 vulnerabilități (4.1 – 4.6).  |
| `fixed`      | v2 – aceleași funcționalități + remedieri + tickets + audit log.   |

## Stack

- Python 3.10+
- Flask 3.x
- SQLite (DB locală, fișier `deskly.db`)

## Vulnerabilități implementate în v1 (mapate pe PDF)

| #   | Categoria                | Cum apare în cod                                      |
|-----|--------------------------|-------------------------------------------------------|
| 4.1 | Password policy slab     | `register()` nu validează lungimea/complexitatea.     |
| 4.2 | Stocare nesigură         | `md5(password)` în `init_db.py` și `app.py`.          |
| 4.3 | Lipsă rate limiting      | `login()` permite oricâte încercări.                  |
| 4.4 | User enumeration         | Mesaje diferite în `login()` și `forgot_password()`.  |
| 4.5 | Sesiuni nesigure         | `app.config[SESSION_COOKIE_*]` în `app.py`.           |
| 4.6 | Reset parolă nesigur     | `forgot_password()` + `reset_password()`.             |
| ★   | SQL Injection (bonus)    | Query construit prin f-string în `login()`.           |

## Rulare locală (sau în VM)

```bash
# 1. Clonează repo-ul
git clone <URL_REPO>.git deskly
cd deskly
git checkout vulnerable      # v1 – nesigur

# 2. Mediu virtual + dependențe
python3 -m venv .venv
source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 3. Inițializează DB-ul (creează deskly.db și 3 conturi demo)
python init_db.py

# 4. Pornește aplicația
python app.py
```

Aplicația ascultă pe `http://0.0.0.0:5000`. Accesează din browserul VM-ului la
`http://localhost:5000` sau de pe host la `http://<IP_VM>:5000`.

## Conturi demo (după `init_db.py`)

| Email                  | Parolă     | Rol      |
|------------------------|------------|----------|
| alice@deskly.local     | `123456`   | MANAGER  |
| bob@deskly.local       | `password` | ANALYST  |
| charlie@deskly.local   | `qwerty`   | ANALYST  |

## Endpoints

| Metodă | URL          | Descriere                               |
|--------|--------------|-----------------------------------------|
| GET/POST | `/register` | Înregistrare cont                      |
| GET/POST | `/login`    | Autentificare                          |
| GET    | `/logout`    | Logout (face doar `session.pop`)        |
| GET    | `/dashboard` | Pagina post-login                      |
| GET/POST | `/forgot`   | „Forgot password” – generează token    |
| GET/POST | `/reset`    | Setează o parolă nouă cu token         |

## Demo-uri rapide pentru atacuri

Vezi `ATTACKS.md` pentru pașii compleți (curl-uri, payload-uri, capturi).

## Structura proiectului

```
deskly/
├── app.py              # aplicația Flask (vulnerabilă în v1)
├── init_db.py          # creează deskly.db + conturi demo
├── requirements.txt
├── templates/          # Jinja2
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── forgot_password.html
│   └── reset_password.html
├── static/
│   └── style.css
├── ATTACKS.md          # PoC pas-cu-pas pentru fiecare vulnerabilitate
├── README.md
└── .gitignore
```
