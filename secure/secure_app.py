"""
Düzəldilmiş (təhlükəsiz) login tətbiqi.
vulnerable/vuln_app.py-dəki V1–V8 zəifliklərinin hər biri burada bağlanıb.

Lokal işə salma:  python secure/secure_app.py   ->  https://127.0.0.1:5443
(brauzer self-signed sertifikat barədə xəbərdarlıq verəcək, lokal test üçün normaldır)
"""
import hmac
import os
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta

from flask import Flask, make_response, redirect, render_template, request, session
from itsdangerous import BadSignature, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

HERE = os.path.dirname(os.path.abspath(__file__))
SHARED = os.path.join(HERE, "..", "shared")        # ortaq dizayn (şablon, CSS, JS)
DB_DEFAULT = os.path.join(HERE, "users.db")

SEED_USERS = [
    ("admin", "Admin123!", "admin"),
    ("alice", "password1", "user"),
    ("bob", "qwerty", "user"),
]

# İstifadəçi mövcud deyilsə də eyni müddət hash yoxlaması aparmaq üçün (timing fərqini azaldır)
DUMMY_HASH = generate_password_hash("dummy-password-for-timing")



class LoginThrottle:
    """
    Brute-force qorunması (yaddaşda; production-da Redis + TTL istifadə olunmalıdır).

    1) IP səviyyəsi:  60 saniyədə maksimum IP_LIMIT cəhd (sürüşən pəncərə).
    2) Hesab səviyyəsi: ilk `free` yanlış cəhddən sonra eksponensial gecikmə:
       30s, 60s, 120s ... maksimum 900s (15 dəq). Daimi blok YOXDUR -> hesabı
       "kilidləyib" real istifadəçini bloklamaq (DoS) mümkün olmur.
    """

    BASE_DELAY, MAX_DELAY, RESET_AFTER = 30, 900, 1800
    IP_LIMIT, IP_WINDOW = 20, 60

    def __init__(self):
        self._lock = threading.Lock()
        self._state = {}                      # key -> [count, last_fail_ts, locked_until]
        self._ips = defaultdict(deque)

    def ip_allowed(self, ip, now=None):
        now = now or time.time()
        with self._lock:
            q = self._ips[ip]
            while q and now - q[0] > self.IP_WINDOW:
                q.popleft()
            if len(q) >= self.IP_LIMIT:
                return False
            q.append(now)
            return True

    def locked_for(self, key, now=None):
        now = now or time.time()
        with self._lock:
            st = self._state.get(key)
            return max(0, int(st[2] - now)) if st else 0

    def failure(self, key, free, now=None):
        now = now or time.time()
        with self._lock:
            count, last, _ = self._state.get(key, [0, 0, 0])
            if now - last > self.RESET_AFTER:
                count = 0
            count += 1
            locked_until = 0
            if count >= free:
                locked_until = now + min(self.BASE_DELAY * 2 ** (count - free), self.MAX_DELAY)
            self._state[key] = [count, now, locked_until]

    def success(self, key):
        with self._lock:
            self._state.pop(key, None)


def create_app(db_path=DB_DEFAULT, allow_http=False, secret_key=None):
    app = Flask(__name__, static_folder=os.path.join(SHARED, "static"),
                template_folder=os.path.join(SHARED, "templates"))
    # V8: secret koda yazılmır; mühit dəyişənindən və ya təsadüfi olaraq yaradılır
    app.secret_key = secret_key or os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,            # V5 / V4: JS cookie-ni oxuya bilməz
        SESSION_COOKIE_SECURE=not allow_http,    # V5: yalnız HTTPS ilə göndərilir
        SESSION_COOKIE_SAMESITE="Lax",           # V7: cross-site POST-larda cookie göndərilmir
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    )
    throttle = LoginThrottle()
    device_signer = URLSafeTimedSerializer(app.secret_key, salt="trusted-device")

    # ---------- verilənlər bazası ----------
    if not os.path.exists(db_path):
        con = sqlite3.connect(db_path)
        con.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, "
            "password_hash TEXT NOT NULL, role TEXT)"
        )
        # V2: şifrələr salt-lı, yavaş hash (scrypt) ilə saxlanır
        con.executemany(
            "INSERT INTO users (username, password_hash, role) VALUES (?,?,?)",
            [(u, generate_password_hash(p), r) for u, p, r in SEED_USERS],
        )
        con.commit()
        con.close()

    def db():
        return sqlite3.connect(db_path)

    # ---------- HTTPS və təhlükəsizlik başlıqları (V5) ----------
    @app.before_request
    def force_https():
        if not allow_http and not request.is_secure:
            return redirect(request.url.replace("http://", "https://", 1), code=308)

    @app.after_request
    def security_headers(resp):
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ---------- köməkçilər ----------
    def trusted_device(username):
        """Bu istifadəçi üçün əvvəl uğurla daxil olmuş cihaz cookie-si varsa id qaytarır."""
        token = request.cookies.get("did")
        if not token:
            return None
        try:
            data = device_signer.loads(token, max_age=30 * 24 * 3600)
        except BadSignature:
            return None
        return data["d"] if data.get("u") == username else None

    def render_login(msg="", status=200):
        session["csrf"] = session.get("csrf") or secrets.token_urlsafe(32)
        return render_template("login.html", msg=msg, csrf=session["csrf"], weak=False), status

    def too_many(wait):
        wait = max(wait, 1)
        resp = make_response(render_login(f"Çox sayda cəhd. {wait} saniyə sonra yenidən cəhd edin.", 429))
        resp.headers["Retry-After"] = str(wait)
        return resp

    # ---------- marşrutlar ----------
    @app.route("/")
    def index():
        return redirect("/login")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_login()

        # V7: CSRF tokeni (sabit-zamanlı müqayisə)
        expected = session.get("csrf")
        if not expected or not hmac.compare_digest(request.form.get("csrf", ""), expected):
            return "Yanlış sorğu (CSRF).", 400

        # V3 (1/3): IP sürət limiti — hash hesablanmazdan ƏVVƏL (CPU-DoS-un qarşısı)
        if not throttle.ip_allowed(request.remote_addr):
            return too_many(60)

        username = request.form.get("username", "").strip()[:64]
        password = request.form.get("password", "")[:128]

        # V3 (2/3): hesab səviyyəsində eksponensial gecikmə.
        # Tanınan cihaz (əvvəl uğurlu giriş) ayrı, daha yumşaq sayğaca malikdir ->
        # hücumçu hesabı "kilidləsə" belə, real istifadəçi öz cihazından girə bilir.
        device_id = trusted_device(username)
        key, free = (f"dev:{username}:{device_id}", 10) if device_id else (f"acct:{username}", 5)
        wait = throttle.locked_for(key)
        if wait:
            return too_many(wait)

        # V1: parametrli sorğu (prepared statement)
        row = db().execute(
            "SELECT username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        ok = check_password_hash(row[1] if row else DUMMY_HASH, password) and row is not None
        if not ok:
            throttle.failure(key, free)
            # V6: eyni mesaj, eyni status — istifadəçi adının varlığı bilinmir
            return render_login("İstifadəçi adı və ya şifrə yanlışdır", 401)

        throttle.success(key)
        session.clear()                       # session fixation-un qarşısı
        session.permanent = True
        session["user"], session["role"] = row[0], row[2]
        session["csrf"] = secrets.token_urlsafe(32)

        resp = make_response(redirect("/welcome"))
        resp.set_cookie(
            "did",
            device_signer.dumps({"u": username, "d": device_id or secrets.token_hex(8)}),
            max_age=30 * 24 * 3600, httponly=True, secure=not allow_http, samesite="Lax",
        )
        return resp

    @app.route("/welcome")
    def welcome():
        if "user" not in session:
            return redirect("/login")
        # V4: Jinja2 avtomatik escape edir ({{ name }}) + CSP başlığı
        name = request.args.get("name") or session["user"]
        return render_template("page.html", heading=f"Xoş gəldin, {name}!", link="/dashboard", link_text="Panelə keç →")

    @app.route("/dashboard")
    def dashboard():
        if "user" not in session:
            return redirect("/login")
        extra = "ADMIN PANELİ: bütün istifadəçilər" if session.get("role") == "admin" else ""
        return render_template("page.html", heading=f"Panel: {session['user']} ({session.get('role')})", text=extra)

    return app


if __name__ == "__main__":
    try:
        import cryptography  # noqa: F401  (adhoc self-signed sertifikat üçün lazımdır)
        https_ok = True
    except ImportError:
        https_ok = False
    if https_ok:
        create_app().run(host="127.0.0.1", port=5443, ssl_context="adhoc")
    else:
        print("cryptography quraşdırılmayıb -> HTTP rejimi (YALNIZ lokal test!)")
        create_app(allow_http=True).run(host="127.0.0.1", port=5000)
