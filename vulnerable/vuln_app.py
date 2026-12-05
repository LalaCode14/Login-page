"""
⚠️  DİQQƏT — BU TƏTBİQ QƏSDƏN ZƏİFDİR (təhsil / lab məqsədi ilə).
Yalnız lokal mühitdə (127.0.0.1) işlədin, heç vaxt internetə açmayın.

Aşağıdakı zəifliklər bilərəkdən buraxılıb (V1–V8, bax: README.md):
  V1 SQL Injection (+ ətraflı SQL xəta mesajları)
  V2 Şifrələrin açıq (hash-siz) saxlanması
  V3 Brute-force qorunmasının olmaması
  V4 Reflected XSS
  V5 HTTPS yoxdur, cookie bayraqları (HttpOnly/Secure/SameSite) və təhlükəsizlik başlıqları yoxdur
  V6 İstifadəçi adı enumeration-u (fərqli xəta mesajları)
  V7 CSRF qorunması yoxdur
  V8 Sabit (hardcoded) zəif secret key  -> sessiya cookie-sini saxtalaşdırmaq olur
"""
import os
import sqlite3

from flask import Flask, redirect, render_template, request, session

HERE = os.path.dirname(os.path.abspath(__file__))
SHARED = os.path.join(HERE, "..", "shared")        # ortaq dizayn (şablon, CSS, JS)
DB_DEFAULT = os.path.join(HERE, "users.db")

# Lab üçün test istifadəçiləri (real şifrələr deyil)
SEED_USERS = [
    ("admin", "Admin123!", "admin"),
    ("alice", "password1", "user"),
    ("bob", "qwerty", "user"),
]



def init_db(path):
    if os.path.exists(path):
        os.remove(path)
    con = sqlite3.connect(path)
    con.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, "
        "password TEXT, role TEXT)"
    )
    # V2: şifrələr açıq mətn kimi saxlanır
    con.executemany("INSERT INTO users (username, password, role) VALUES (?,?,?)", SEED_USERS)
    con.commit()
    con.close()


def create_app(db_path=DB_DEFAULT):
    app = Flask(__name__, static_folder=os.path.join(SHARED, "static"),
                template_folder=os.path.join(SHARED, "templates"))
    app.secret_key = "secret"  # V8: sabit və təxmin edilə bilən
    app.config.update(
        SESSION_COOKIE_HTTPONLY=False,  # V5
        SESSION_COOKIE_SECURE=False,    # V5
        SESSION_COOKIE_SAMESITE=None,   # V5 / V7
    )
    init_db(db_path)

    def db():
        return sqlite3.connect(db_path)

    @app.route("/")
    def index():
        return redirect("/login")

    @app.route("/login", methods=["GET", "POST"])  # V7: CSRF tokeni yoxdur
    def login():
        msg = ""
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            con = db()

            # V1: istifadəçi girişi birbaşa SQL sorğusuna birləşdirilir
            query = (
                f"SELECT username, role FROM users "
                f"WHERE username = '{username}' AND password = '{password}'"
            )
            try:
                row = con.execute(query).fetchone()
            except sqlite3.Error as exc:
                # V1: daxili xəta və sorğu istifadəçiyə göstərilir
                return f"SQL xətası: {exc}<br>Sorğu: {query}", 500

            # V3: heç bir sürət limiti / kilidləmə yoxdur
            if row:
                session["user"], session["role"] = row
                return redirect(f"/welcome?name={row[0]}")

            # V6: fərqli mesajlar -> hansı istifadəçi adlarının mövcud olduğu bilinir
            exists = con.execute(
                f"SELECT 1 FROM users WHERE username = '{username}'"
            ).fetchone()
            msg = "Şifrə yanlışdır" if exists else "Belə istifadəçi yoxdur"
        return render_template("login.html", msg=msg, weak=True)

    @app.route("/welcome")
    def welcome():
        name = request.args.get("name", "qonaq")
        # V4: parametr HTML-ə escape edilmədən yazılır (Reflected XSS)
        return (
            "<!doctype html><meta charset='utf-8'><link rel='stylesheet' href='/static/login.css'>"
            "<canvas id='stars'></canvas><div class='lamp'></div><main class='stage'><section class='card'>"
            f"<h1 class='title small'>Xoş gəldin, {name}!</h1>"
            "<a class='link' href='/dashboard'>Panelə keç →</a></section></main>"
            "<script src='/static/login.js' defer></script>"
        )

    @app.route("/dashboard")
    def dashboard():
        if "user" not in session:
            return redirect("/login")
        extra = "ADMIN PANELİ: bütün istifadəçilər" if session.get("role") == "admin" else ""
        return (
            "<!doctype html><meta charset='utf-8'><link rel='stylesheet' href='/static/login.css'>"
            "<canvas id='stars'></canvas><div class='lamp'></div><main class='stage'><section class='card'>"
            f"<h1 class='title small'>Panel: {session['user']} ({session.get('role')})</h1><p>{extra}</p>"
            "</section></main><script src='/static/login.js' defer></script>"
        )

    return app


if __name__ == "__main__":
    # debug=True də ayrıca risklidir (Werkzeug debugger), yalnız lokal lab üçün!
    create_app().run(host="127.0.0.1", port=5000, debug=True)
