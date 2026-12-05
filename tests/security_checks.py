"""
Lokal avtomatlaşdırılmış təhlükəsizlik yoxlamaları.
Hər zəiflik üçün: (a) zəif versiyada istismar OLUNUR, (b) düzəldilmiş versiyada BLOKLANIR.

Yalnız bu repodakı lokal tətbiqlərə qarşı (Flask test client, şəbəkə yoxdur) işləyir.
İşə salma:  python tests/security_checks.py
"""
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "vulnerable"))
sys.path.insert(0, os.path.join(ROOT, "secure"))

import sqlite3                                              # noqa: E402
from flask import Flask                                     # noqa: E402
from flask.sessions import SecureCookieSessionInterface     # noqa: E402

import secure_app                                           # noqa: E402
import vuln_app                                             # noqa: E402

HTTPS = "https://localhost"
WORDLIST = [  # 21-ci söz admin-in real şifrəsidir
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234", "111111",
    "1234567", "dragon", "123123", "baseball", "abc123", "football", "monkey", "letmein",
    "696969", "shadow", "master", "666666", "Admin123!", "michael", "ninja", "mustang",
    "welcome", "login", "princess", "solo", "starwars", "iloveyou",
]
PAYLOAD_XSS = "<script>alert(1)</script>"


# ---------- köməkçilər ----------
def make_vuln(tmp):
    app = vuln_app.create_app(os.path.join(tmp, "v.db"))
    return app, app.test_client()


def make_secure(tmp):
    db = os.path.join(tmp, "s.db")
    app = secure_app.create_app(db)
    return app, app.test_client(), db


def v_login(c, u, p):
    return c.post("/login", data={"username": u, "password": p})


def s_get(c, path, **kw):
    return c.get(path, base_url=HTTPS, **kw)


def s_login(c, u, p, token="auto"):
    data = {"username": u, "password": p}
    if token == "auto":
        page = s_get(c, "/login").get_data(as_text=True)
        data["csrf"] = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    elif token is not None:
        data["csrf"] = token
    return c.post("/login", data=data, base_url=HTTPS)


def msg_of(resp):
    m = re.search(r'<p class="msg"[^>]*>(.*?)</p>', resp.get_data(as_text=True))
    return m.group(1) if m else ""


def sess(c, key="user"):
    with c.session_transaction(base_url=HTTPS) as s:
        return s.get(key)


# ---------- yoxlamalar: hər biri (zəif_istismar_olundu, düzəldilmiş_bloklandı, sübut_zəif, sübut_təhlükəsiz) ----------
def check_v1_sqli(tmp):
    _, c = make_vuln(tmp)
    r = v_login(c, "admin' --", "x")
    v_ok = r.status_code == 302 and "Panel: admin" in c.get("/dashboard").get_data(as_text=True)
    _, c2 = make_vuln(tmp)
    r2 = v_login(c2, "' OR '1'='1' --", "x")
    v_ok = v_ok and r2.status_code == 302
    r3 = v_login(c2, "'", "x")
    leak = "SELECT" in r3.get_data(as_text=True)

    d = tmp + "_s1"
    os.makedirs(d, exist_ok=True)
    _, sc, _ = make_secure(d)
    a = s_login(sc, "admin' --", "x")
    b = s_login(sc, "' OR '1'='1' --", "x")
    c_ = s_login(sc, "'", "x")
    s_ok = all(x.status_code == 401 for x in (a, b, c_)) and sess(sc) is None and "SELECT" not in c_.get_data(as_text=True)
    return (v_ok and leak, s_ok,
            "admin' -- / ' OR '1'='1' -- → 302, parolsuz giriş; ' → SQL sorğusu səhifədə göstərilir",
            "eyni payload-lar → 401, sessiya yaranmır, xəta mesajında sorğu yoxdur")


def check_v2_plaintext(tmp):
    _, _ = make_vuln(tmp)
    v_pw = sqlite3.connect(os.path.join(tmp, "v.db")).execute(
        "SELECT password FROM users WHERE username='admin'").fetchone()[0]
    d2 = tmp + "_s2"
    os.makedirs(d2, exist_ok=True)
    make_secure(d2)
    s_pw = sqlite3.connect(os.path.join(d2, "s.db")).execute(
        "SELECT password_hash FROM users WHERE username='admin'").fetchone()[0]
    return (v_pw == "Admin123!", s_pw.startswith("scrypt:") and "Admin123!" not in s_pw,
            f"DB-də admin şifrəsi: {v_pw!r}",
            f"DB-də: {s_pw[:32]}… (scrypt, salt-lı)")


def check_v3_bruteforce(tmp):
    _, c = make_vuln(tmp)
    found = None
    for i, pw in enumerate(WORDLIST, 1):
        if v_login(c, "admin", pw).status_code == 302:
            found = i
            break

    d = tmp + "_s3"
    os.makedirs(d, exist_ok=True)
    _, sc, _ = make_secure(d)
    codes = [s_login(sc, "admin", pw).status_code for pw in WORDLIST]
    final = s_login(sc, "admin", "Admin123!").status_code
    processed, blocked = codes.count(401), codes.count(429)
    s_ok = 200 not in codes and codes[:5] == [401] * 5 and codes[5] == 429 and final == 429
    return (found is not None, s_ok,
            f"{len(WORDLIST)} sözlük cəhdindən {found}-cı cəhddə şifrə tapıldı, heç bir məhdudiyyət yox",
            f"{len(WORDLIST)} cəhddən yalnız {processed}-i işlənib, {blocked}-i 429 ilə bloklanıb; düzgün şifrə belə 429 qaytardı")


def check_v3b_ux(tmp):
    d = tmp + "_s3b"
    os.makedirs(d, exist_ok=True)
    _, legit, _ = make_secure(d)
    # real istifadəçi bir dəfə uğurla daxil olub (tanınan cihaz cookie-si alıb)
    first = s_login(legit, "admin", "Admin123!").status_code
    # hücumçu (cookie-siz) eyni hesaba qarşı brute-force edir
    app = legit.application
    attacker = app.test_client()
    codes = [s_login(attacker, "admin", f"wrong{i}").status_code for i in range(10)]
    attacker_locked = s_login(attacker, "admin", "Admin123!").status_code
    legit_again = s_login(legit, "admin", "Admin123!").status_code
    ok = first == 302 and attacker_locked == 429 and legit_again == 302 and 429 in codes
    return (None, ok, "—",
            f"hücumçu hesabı bloklayıb (düzgün şifrə ilə belə {attacker_locked}), real istifadəçi öz cihazından {legit_again} (giriş uğurlu)")


def check_v4_xss(tmp):
    _, c = make_vuln(tmp)
    body = c.get("/welcome", query_string={"name": PAYLOAD_XSS}).get_data(as_text=True)
    v_ok = PAYLOAD_XSS in body
    d = tmp + "_s4"
    os.makedirs(d, exist_ok=True)
    _, sc, _ = make_secure(d)
    s_login(sc, "alice", "password1")
    r = s_get(sc, "/welcome", query_string={"name": PAYLOAD_XSS})
    sb = r.get_data(as_text=True)
    s_ok = PAYLOAD_XSS not in sb and "&lt;script&gt;" in sb and "Content-Security-Policy" in r.headers
    return (v_ok, s_ok, "<script> cavabda olduğu kimi qayıdır (icra olunur)",
            "&lt;script&gt; kimi escape olunur + CSP başlığı mövcuddur")


def check_v5_transport(tmp):
    _, c = make_vuln(tmp)
    r = v_login(c, "alice", "password1")
    cookie = "; ".join(r.headers.getlist("Set-Cookie"))
    hdrs = ("Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options")
    v_ok = "HttpOnly" not in cookie and "Secure" not in cookie and not any(h in r.headers for h in hdrs)
    d = tmp + "_s5"
    os.makedirs(d, exist_ok=True)
    _, sc, _ = make_secure(d)
    redir = sc.get("/login", base_url="http://localhost")
    r2 = s_login(sc, "alice", "password1")
    cookies = "; ".join(r2.headers.getlist("Set-Cookie"))
    s_ok = (redir.status_code == 308 and redir.headers["Location"].startswith("https://")
            and all(f in cookies for f in ("HttpOnly", "Secure", "SameSite=Lax"))
            and all(h in r2.headers for h in hdrs))
    return (v_ok, s_ok,
            "Set-Cookie-də HttpOnly/Secure/SameSite yoxdur; HSTS/CSP/nosniff başlıqları yoxdur",
            "HTTP → 308 HTTPS yönləndirməsi; cookie: HttpOnly+Secure+SameSite=Lax; HSTS, CSP, nosniff mövcuddur")


def check_v6_enumeration(tmp):
    _, c = make_vuln(tmp)
    a, b = msg_of(v_login(c, "admin", "wrong")), msg_of(v_login(c, "nouser", "wrong"))
    d = tmp + "_s6"
    os.makedirs(d, exist_ok=True)
    _, sc, _ = make_secure(d)
    ra, rb = s_login(sc, "admin", "wrong"), s_login(sc, "nouser", "wrong")
    same = msg_of(ra) == msg_of(rb) and ra.status_code == rb.status_code == 401
    return (a != b, same, f"mövcud: «{a}» / mövcud deyil: «{b}»", f"hər iki halda: «{msg_of(ra)}» (401)")


def check_v7_csrf(tmp):
    _, c = make_vuln(tmp)
    v_ok = v_login(c, "alice", "password1").status_code == 302     # tokensiz sorğu qəbul edilir
    d = tmp + "_s7"
    os.makedirs(d, exist_ok=True)
    _, sc, _ = make_secure(d)
    no_token = s_login(sc, "alice", "password1", token=None).status_code
    bad_token = s_login(sc, "alice", "password1", token="forged").status_code
    return (v_ok, no_token == 400 and bad_token == 400,
            "CSRF tokeni olmadan göndərilən POST qəbul edilir (302)",
            f"token yoxdur → {no_token}, saxta token → {bad_token}")


def check_v8_secret(tmp):
    forged_app = Flask("forge")
    forged_app.secret_key = "secret"
    cookie = SecureCookieSessionInterface().get_signing_serializer(forged_app).dumps(
        {"user": "attacker", "role": "admin"})
    _, c = make_vuln(tmp)
    c.set_cookie("session", cookie, domain="localhost")
    v_ok = "ADMIN PANELİ" in c.get("/dashboard").get_data(as_text=True)
    d = tmp + "_s8"
    os.makedirs(d, exist_ok=True)
    _, sc, _ = make_secure(d)
    sc.set_cookie("session", cookie, domain="localhost")
    r = s_get(sc, "/dashboard")
    s_ok = r.status_code == 302 and "/login" in r.headers["Location"]
    return (v_ok, s_ok, "'secret' ilə imzalanmış saxta cookie → admin panelinə giriş",
            "eyni saxta cookie rədd edilir → /login-ə yönləndirilir")


CHECKS = [
    ("V1", "SQL Injection", "Critical", check_v1_sqli),
    ("V2", "Şifrələrin açıq saxlanması", "Critical", check_v2_plaintext),
    ("V3", "Brute-force qorunması yoxdur", "High", check_v3_bruteforce),
    ("V3b", "UX: real istifadəçi bloklanmır", "—", check_v3b_ux),
    ("V4", "Reflected XSS", "High", check_v4_xss),
    ("V5", "HTTPS / cookie bayraqları / başlıqlar", "High", check_v5_transport),
    ("V6", "İstifadəçi enumeration-u", "Medium", check_v6_enumeration),
    ("V7", "CSRF", "Medium", check_v7_csrf),
    ("V8", "Sabit secret key (sessiya saxtalaşdırma)", "High", check_v8_secret),
]


def main():
    results, failed = [], False
    with tempfile.TemporaryDirectory() as tmp:
        for i, (vid, title, risk, fn) in enumerate(CHECKS):
            sub = os.path.join(tmp, vid)
            os.makedirs(sub)
            exploited, blocked, ev_v, ev_s = fn(sub)
            results.append(dict(id=vid, title=title, risk=risk, vulnerable_exploited=exploited,
                                secure_blocked=blocked, evidence_vulnerable=ev_v, evidence_secure=ev_s))
            ok = (exploited is not False) and blocked
            failed |= not ok
            print(f"[{'OK ' if ok else 'XƏTA'}] {vid:<4} {title}")
            if exploited is not None:
                print(f"        zəif      : {'İSTİSMAR OLUNDU' if exploited else 'istismar olunmadı'} — {ev_v}")
            print(f"        düzəldilmiş: {'BLOKLANDI' if blocked else 'BLOKLANMADI'} — {ev_s}")
    with open(os.path.join(ROOT, "tests", "results.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    print("\nNƏTİCƏ:", "bütün yoxlamalar keçdi" if not failed else "BƏZİ YOXLAMALAR UĞURSUZDUR")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
