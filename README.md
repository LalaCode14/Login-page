# Login Səhifəsinin Təhlükəsizlik Analizi

**NV ProjectLab — Cybersecurity Interview Task**

## 1. Layihə haqqında

Bu layihədə sadə bir login sistemi (istifadəçi adı + şifrə + verilənlər bazası) iki versiyada hazırlanıb:

- `vulnerable/` — **qəsdən zəif** versiya (8 təhlükəsizlik zəifliyi ilə)
- `secure/` — **düzəldilmiş** versiya (hər zəiflik bağlanıb)
- `shared/` — hər iki versiyanın istifadə etdiyi ortaq dizayn (HTML şablon, CSS, JS): neon şüşə kart, fokusda parıltı/kölgə, uçan və parıldayan ulduzlar, siçana reaksiya verən kart. Dizayn təhlükəsizlik məntiqinə təsir etmir, hər iki versiya eyni görünür (yalnız üstdəki nişan fərqlidir)
- `tests/security_checks.py` — hər zəifliyin zəif versiyada **istismar olunduğunu**, düzəldilmiş versiyada isə **bloklandığını** avtomatik yoxlayan skript

Məqsəd hücum etmək deyil: zəifliyi görmək, riski düzgün qiymətləndirmək və həll yolunu göstərməkdir.

> **Hüquqi qeyd:** Bütün testlər yalnız mənim öz lokal mühitimdə, bu repodakı tətbiqlərə qarşı aparılıb. Heç bir real sayt və ya üçüncü tərəf sistemi test edilməyib.

## 2. Test mühiti

| Parametr | Dəyər |
|---|---|
| Dil / framework | Python 3, Flask 3 |
| Verilənlər bazası | SQLite (lokal fayl) |
| Test üsulu | Flask test client ilə avtomatik skript + əl ilə brauzer yoxlaması (DevTools) |
| Şəbəkə | Yalnız `127.0.0.1`, internetə açıq deyil |
| Test istifadəçiləri | `admin / Admin123!`, `alice / password1`, `bob / qwerty` (lab üçün uydurma hesablar) |

**Quraşdırma və işə salma:**

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python vulnerable/vuln_app.py      # zəif versiya  -> http://127.0.0.1:5000
python secure/secure_app.py        # düzəldilmiş   -> https://127.0.0.1:5443 (self-signed)
python tests/security_checks.py    # bütün yoxlamaları işə salır
```

## 3. Tapılan zəifliklər və risk səviyyələri

| ID | Zəiflik | Risk | Tətbiqdə harada |
|---|---|---|---|
| V1 | SQL Injection (+ ətraflı SQL xəta mesajı) | **Critical** | `/login` |
| V2 | Şifrələrin açıq mətn kimi saxlanması | **Critical** | DB, `users.password` |
| V3 | Brute-force qorunmasının olmaması | **High** | `/login` |
| V4 | Reflected XSS | **High** | `/welcome?name=` |
| V5 | HTTPS yoxdur, cookie bayraqları və təhlükəsizlik başlıqları yoxdur | **High** | bütün tətbiq |
| V8 | Sabit, zəif `secret_key` (sessiya cookie-sini saxtalaşdırmaq olur) | **High** | `app.secret_key = "secret"` |
| V6 | İstifadəçi adı enumeration-u | **Medium** | `/login` cavab mesajları |
| V7 | CSRF qorunmasının olmaması | **Medium** | `/login` |

**Risk qiymətləndirməsinin məntiqi:** risk = zərər × istismar asanlığı. V1 hücumçuya parolsuz admin girişi verir (asan + tam nəzarət) → Critical. V2 özlüyündə DB sızması tələb edir, amma sızma olarsa **bütün** şifrələr dərhal oxunur və istifadəçilər şifrəni başqa saytlarda da təkrarladığı üçün zərər tətbiqdən kənara çıxır → Critical. V4 cookie-də `HttpOnly` olmadığı üçün (V5) sessiya oğurluğuna çevrilir, buna görə High. V6 və V7 tək başına məhdud zərər verir, lakin digər hücumları asanlaşdırır → Medium.

## 4. Zəifliklərin izahı və həll yolları

### V1 — SQL Injection · Critical

**Nədir:** İstifadəçi girişi SQL sorğusuna birbaşa birləşdirilir, ona görə giriş SQL kodu kimi icra olunur.

**Zəif kod:**

```python
query = f"SELECT username, role FROM users WHERE username = '{username}' AND password = '{password}'"
row = con.execute(query).fetchone()
```

**Sübut:** istifadəçi adı sahəsinə `admin' --` yazılanda sorğunun şifrə şərti şərhə çevrilir və parolsuz admin girişi alınır. Tək dırnaq `'` isə səhifədə SQL sorğusunu və xəta mətnini göstərir (information disclosure).

**Həll:** parametrli sorğu (prepared statement), xəta mesajı istifadəçiyə göstərilmir.

```python
row = db().execute(
    "SELECT username, password_hash, role FROM users WHERE username = ?",
    (username,),
).fetchone()
```

### V2 — Şifrələrin açıq saxlanması · Critical

**Nədir:** Şifrələr DB-də olduğu kimi saxlanır. DB sızarsa (backup, SQL injection, işçi girişi) bütün şifrələr dərhal oxunur.

**Zəif kod:** `INSERT INTO users (username, password, role) VALUES ('admin', 'Admin123!', 'admin')`

**Həll:** salt-lı və yavaş hash alqoritmi (scrypt; bcrypt və ya Argon2 də uyğundur). Hash hər istifadəçi üçün fərqli salt ilə yaranır, buna görə eyni şifrələr eyni hash vermir.

```python
from werkzeug.security import generate_password_hash, check_password_hash

stored = generate_password_hash(password)            # scrypt:32768:8:1$<salt>$<hash>
ok = check_password_hash(stored, entered_password)
```

### V3 — Brute-force qorunması yoxdur · High

**Nədir:** Hücumçu eyni hesaba məhdudiyyətsiz şifrə sınaya bilir. Testdə 30 sözlük cəhdindən 21-cisində `admin` şifrəsi tapıldı.

**Həll:** IP + hesab səviyyəsində sürət limiti və eksponensial gecikmə. Ətraflı izah **5-ci bölmədədir**.

### V4 — Reflected XSS · High

**Nədir:** URL parametri HTML-ə escape edilmədən yazılır, ona görə hücumçunun hazırladığı link qurbanın brauzerində JavaScript icra edə bilir.

**Zəif kod:**

```python
return f"<h1>Xoş gəldin, {name}!</h1>"
```

**Sübut:** `/welcome?name=<script>alert(1)</script>` cavabda olduğu kimi qayıdır.

**Həll:** avtomatik escape edən şablon (Jinja2 `{{ name }}`) + Content-Security-Policy başlığı. CSP yalnız öz serverimizdən gələn skript və üslub fayllarına icazə verir, ona görə dizayn üçün CSS/JS inline yox, `shared/static/` altında ayrı fayl kimi verilib.

```python
render_template_string("<h1>Xoş gəldin, {{ name }}!</h1>", name=name)
# CSP: default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'
```

### V5 — HTTPS və cookie/başlıq qorunması yoxdur · High

**Nədir:** HTTP üzərindən şifrə və sessiya cookie-si açıq şəkildə şəbəkədə gedir (Wi-Fi-da dinlənə bilər). Cookie-də `HttpOnly`, `Secure`, `SameSite` yoxdur, `HSTS`, `CSP` kimi başlıqlar da yoxdur.

**Həll:**

```python
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,    # JS cookie-ni oxuya bilmir (XSS-dən sonrakı zərəri azaldır)
    SESSION_COOKIE_SECURE=True,      # yalnız HTTPS ilə göndərilir
    SESSION_COOKIE_SAMESITE="Lax",   # cross-site POST-da cookie getmir
)
# HTTP -> HTTPS yönləndirməsi (308) + HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy
```

Production-da TLS sertifikatı reverse proxy-də (Nginx, Caddy və s.) qurulur. Lokal testdə `ssl_context="adhoc"` istifadə olunub.

### V6 — İstifadəçi enumeration-u · Medium

**Nədir:** «Belə istifadəçi yoxdur» və «Şifrə yanlışdır» mesajları fərqli olduğu üçün hücumçu hansı istifadəçi adlarının mövcud olduğunu öyrənir və brute-force-u yalnız real hesablara yönəldir.

**Həll:** hər iki halda eyni mesaj və eyni status kodu (`401`). İstifadəçi tapılmasa belə dummy hash yoxlanılır ki, cavab müddəti də fərqlənməsin.

```python
ok = check_password_hash(row[1] if row else DUMMY_HASH, password) and row is not None
# hər iki halda: "İstifadəçi adı və ya şifrə yanlışdır"
```

### V7 — CSRF · Medium

**Nədir:** Form sorğusunun həqiqətən bizim saytdan gəldiyini yoxlayan token yoxdur. Başqa saytdakı gizli form qurbanın brauzerindən login sorğusu göndərə bilər (login CSRF: qurban istəmədən hücumçunun hesabına daxil edilir).

**Həll:** sessiyaya bağlı təsadüfi CSRF tokeni + `SameSite=Lax` cookie.

```python
expected = session.get("csrf")
if not expected or not hmac.compare_digest(request.form.get("csrf", ""), expected):
    return "Yanlış sorğu (CSRF).", 400
```

### V8 — Sabit, zəif secret key · High

**Nədir:** Flask sessiya cookie-si `secret_key` ilə imzalanır. Açar koda yazılıbsa (`"secret"`) və kod sızarsa (məsələn public repo), hücumçu istənilən istifadəçi/rolu ehtiva edən cookie-ni özü imzalaya bilər.

**Sübut:** `{"user": "attacker", "role": "admin"}` məzmunlu cookie `"secret"` ilə imzalandı və admin panelinə giriş alındı.

**Həll:** açar mühit dəyişənindən oxunur (`SECRET_KEY`) və ya təsadüfi yaradılır, repoda saxlanmır.

```python
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
```

Əlavə qeyd: zəif versiyanın `debug=True` ilə işə salınması da riskdir (Werkzeug debugger kod icrasına imkan verir). Düzəldilmiş versiyada debug rejimi yoxdur.

## 5. Brute-force: dəqiqədə 1000 cəhdin qarşısını necə alardım?

**Problem:** dəqiqədə 1000 cəhd saniyədə təxminən 17 cəhd deməkdir. Qorunma olmasa, ən geniş yayılmış 10 000 şifrəlik siyahı təxminən 10 dəqiqəyə bitər.

**Prinsip:** ciddi məhdudiyyət yalnız anormal davranışa tətbiq olunmalıdır. Adi istifadəçi 1-2 dəfə yanlış yazanda heç nə hiss etməməlidir.

### Tətbiq etdiyim qatlar (kodda var: `LoginThrottle`)

1. **IP üzrə sürət limiti:** 60 saniyədə maksimum 20 cəhd (sürüşən pəncərə). Bu yoxlama şifrə hash-i hesablanmazdan **əvvəl** edilir, çünki scrypt kimi yavaş hash özü CPU-ya yük salır və limitsiz buraxılsa DoS vektoruna çevrilə bilər.
2. **Hesab üzrə eksponensial gecikmə:** ilk 5 yanlış cəhd normal işlənir. Sonra gecikmə 30s → 60s → 120s → … və maksimum 15 dəqiqəyə qədər artır, cavab `429` + `Retry-After` olur. Uğurlu girişdən sonra sayğac sıfırlanır.
3. **Daimi kilid yoxdur:** hesabı həmişəlik bloklasam, hücumçu başqasının hesabını bloklamaqla DoS edə bilərdi. Eksponensial gecikmə hücumu praktik olaraq mənasız edir, amma hesabı həmişəlik bloklamır.
4. **Tanınan cihaz mexanizmi (UX üçün):** istifadəçi bir dəfə uğurla daxil olanda imzalı, `HttpOnly` cihaz cookie-si alır. Sonrakı girişlərdə bu cihaz ayrı və daha yumşaq sayğacla (10 cəhd) yoxlanır. Nəticə: hücumçu hesabı gecikməyə salsa belə, real istifadəçi öz cihazından normal daxil olur. Bu, testdə (`V3b`) sübut olunub.
5. **Eyni xəta mesajı** (V6-nın həlli), ki, hücumçu hansı hesabların mövcud olduğunu bilməsin.

### Nəticənin ədədi qiymətləndirməsi

Gecikmə maksimum həddə (15 dəq) çatdıqda bir hesaba təxminən saatda 4 cəhd düşür. 10 000 şifrəlik siyahı təxminən 2500 saat (≈ 104 gün) çəkir, qorunmasız halda isə ≈ 10 dəqiqə. Real hücumçu bu müddət ərzində aşkar edilir.

### Production üçün əlavə təkliflər (kodda yoxdur, hesabatda tövsiyədir)

- **Paylanmış saxlama:** yaddaşdakı sayğacları Redis-ə (TTL ilə) köçürmək. Birdən çox server olduqda lazımdır.
- **CAPTCHA / proof-of-work:** yalnız 3-cü yanlış cəhddən sonra və yalnız şübhəli trafikə göstərmək.
- **Çoxfaktorlu autentifikasiya (MFA):** şifrə tapılsa belə hesabı qoruyur, ən güclü əlavə qatdır.
- **Credential stuffing-ə qarşı:** sızmış şifrələrin (Have I Been Pwned, k-anonymity API) qeydiyyat və şifrə dəyişmə zamanı rədd edilməsi, bir IP-dən çoxlu müxtəlif hesaba cəhd olduqda siqnal vermək.
- **Monitorinq və bildiriş:** qeyri-adi uğursuz giriş sayı üçün alert, şübhəli girişdən sonra istifadəçiyə e-poçt bildirişi, e-poçtla kilid açma/şifrə sıfırlama.

## 6. Test nəticələri

`python tests/security_checks.py` skripti hər zəifliyi iki versiyaya qarşı yoxlayır. Aşağıda son işə salmanın nəticəsi var (tam məlumat `tests/results.json`-dadır).

| ID | Zəiflik | Zəif versiya | Düzəldilmiş versiya |
|---|---|---|---|
| V1 | SQL Injection | `admin' --` ilə parolsuz giriş, SQL sorğusu səhifədə görünür | Payload-lar `401`, sessiya yaranmır |
| V2 | Açıq şifrə | DB-də `Admin123!` açıq görünür | DB-də scrypt hash, açıq mətn yoxdur |
| V3 | Brute-force | 21-ci cəhddə şifrə tapıldı | 30 cəhddən yalnız 5-i işləndi, 25-i `429`; düzgün şifrə də `429` |
| V3b | UX | — | Hücumçu bloklandı, real istifadəçi öz cihazından uğurla girdi (`302`) |
| V4 | XSS | `<script>` olduğu kimi qayıdır | `&lt;script&gt;` escape olunur + CSP |
| V5 | HTTPS/cookie | `HttpOnly`/`Secure`/başlıqlar yoxdur | HTTP → `308` HTTPS, bayraqlar və başlıqlar var |
| V6 | Enumeration | İki fərqli mesaj | Eyni mesaj, eyni status (`401`) |
| V7 | CSRF | Tokensiz POST qəbul edilir | Tokensiz/saxta token → `400` |
| V8 | Secret key | `"secret"` ilə imzalanmış cookie ilə admin girişi | Saxta cookie rədd edilir |

## 7. Məhdudiyyətlər və növbəti addımlar

- Sürət limiti yaddaşdadır (server yenidən başlayanda sıfırlanır, çox serverdə paylaşılmır). Production-da Redis lazımdır.
- Qeydiyyat və şifrə dəyişmə axını yoxdur, ona görə şifrə siyasəti (minimum uzunluq, sızmış şifrə yoxlaması) yalnız tövsiyə kimi göstərilib.
- MFA, audit log və alerting tətbiq edilməyib.
- Test üçün Burp Suite/OWASP ZAP əvəzinə Python test client-i seçilib ki, nəticələr təkrarlana bilsin. Eyni sorğuları Burp Repeater ilə də əl ilə göndərmək olar.

## 8. Layihə strukturu

```
login-security-review/
├── README.md                 # bu hesabat
├── requirements.txt
├── vulnerable/vuln_app.py    # qəsdən zəif tətbiq (V1–V8)
├── secure/secure_app.py      # düzəldilmiş tətbiq
├── shared/
│   ├── templates/            # login.html, page.html (ortaq şablonlar)
│   └── static/               # login.css, login.js (dizayn, ulduzlu fon)
├── tests/security_checks.py  # avtomatik istismar / qorunma yoxlamaları
├── tests/results.json        # son test nəticəsi
└── report/
    ├── md_to_pdf.py          # README.md -> PDF
    └── Security_Report.pdf   # PDF hesabat
```
