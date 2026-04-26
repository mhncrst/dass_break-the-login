# Setup în VM și flux git pentru Deskly

Documentul ăsta îți spune exact ce să faci ca să:
1. urci codul pe GitHub de pe mașina ta;
2. clonezi în VM (VirtualBox / VMware);
3. rulezi v1 ca să faci screenshot-urile și demo-ul.

> **Important pentru barem:** capturile trebuie să arate `username@hostname` în
> prompt + dată/oră sistem. Setează în VM un user cu numele tău, ex.:
> ```bash
> sudo adduser mihnea.cristea
> sudo usermod -aG sudo mihnea.cristea
> sudo hostnamectl set-hostname deskly-vm
> ```
> Apoi `su - mihnea.cristea`. Promptul va arăta `mihnea.cristea@deskly-vm:~$`.

---

## A. Pe mașina ta (host) — push pe GitHub

```bash
cd "/calea/către/app securizate/deskly"

git init -b vulnerable
git add .
git commit -m "v1: Deskly vulnerable build (auth + 4.1-4.6 + SQLi bonus)"

# Creează un repo gol pe GitHub (ex. „deskly-break-the-login”),
# apoi:
git remote add origin git@github.com:<USER>/deskly-break-the-login.git
git push -u origin vulnerable
```

Branch-ul `fixed` îl creăm la pasul următor (după ce demo-ul în VM e gata).

---

## B. În VM — clone + run

```bash
# Asigură-te că ai prerequisite:
sudo apt update
sudo apt install -y git python3 python3-pip python3-venv sqlite3 curl

# Clonează
cd ~
git clone https://github.com/<USER>/deskly-break-the-login.git deskly
cd deskly
git checkout vulnerable

# Mediu Python
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Inițializează DB-ul
python init_db.py
# Te aștepți să vezi:
#   [init_db] DB creat la /home/.../deskly/deskly.db
#   [init_db] Conturi demo: alice / bob / charlie ...

# Pornește
python app.py
# Aplicația ascultă pe http://0.0.0.0:5000
```

În alt terminal (sau în browserul VM-ului), verifică:
```bash
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:5000/login   # => 200
```

---

## C. Checklist „funcționează ok”

Rulează scriptul de mai jos după ce app.py pornește. Toate rândurile cu `OK`
ar trebui să apară.

```bash
# 1. Pagina de login răspunde
curl -s -o /dev/null -w "login GET %{http_code}\n" http://localhost:5000/login

# 2. Login valid (alice / 123456) -> 302 redirect către /dashboard
curl -s -o /dev/null -w "login POST valid %{http_code}\n" \
     -X POST http://localhost:5000/login \
     --data-urlencode "email=alice@deskly.local" --data-urlencode "password=123456"

# 3. Login invalid -> 200 + mesaj de eroare
curl -s -X POST http://localhost:5000/login \
     --data-urlencode "email=alice@deskly.local" --data-urlencode "password=greșit" \
     | grep -q "Parolă incorectă" && echo "login msg OK"

# 4. SQLi -> 302 (login ca alice fără parolă)
curl -s -o /dev/null -w "SQLi %{http_code}\n" \
     -X POST http://localhost:5000/login \
     --data-urlencode "email=' OR '1'='1' --" \
     --data-urlencode "password=anything"
```

Dacă vezi `200`, `302`, `login msg OK`, `302` ⇒ aplicația rulează corect și e
gata pentru demo. Treci la `ATTACKS.md` și fă capturile pas cu pas.

---

## D. Probleme frecvente

| Simptom                                     | Cauză                            | Fix                                                |
|---------------------------------------------|----------------------------------|----------------------------------------------------|
| `ModuleNotFoundError: flask`                | Nu ești în venv                  | `source .venv/bin/activate`                        |
| `OperationalError: no such table: users`    | N-ai rulat `init_db.py`          | `python init_db.py`                                |
| Browser-ul de pe host nu vede VM-ul         | NAT fără port forward            | În VirtualBox: Settings → Network → Port forwarding `host 5000 → guest 5000`, sau pune adapter „Bridged”. |
| Cookie-ul nu apare cu SameSite=None         | Browser-ul cere `Secure` pt None | Asta e exact comportamentul vulnerabil documentat (lipsa flag-ului). E bine pentru raport. |

---

## E. După ce ai făcut demo-ul în VM

Întoarce-te aici, pe host, și îmi spui „gata, am demo-ul, fă v2”.
Atunci creez branch-ul `fixed` cu:
- bcrypt + salt,
- query parametrizate,
- mesaj generic de eroare + timing constant,
- rate limiting + lockout,
- cookie HttpOnly/Secure/SameSite + rotire la login,
- token de reset random + expirare + one-time,
- modulul Tickets + Audit log (pentru cele 5p de audit + bonus).
