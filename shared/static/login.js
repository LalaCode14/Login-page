(() => {
  "use strict";
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* ---------- Ulduzlu fon ---------- */
  const cv = document.getElementById("stars");
  if (cv) {
    const ctx = cv.getContext("2d");
    let W, H, stars = [], shoots = [], px = 0, py = 0, tx = 0, ty = 0, nextShoot = 1500, last = performance.now();

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      W = innerWidth; H = innerHeight;
      cv.width = W * dpr; cv.height = H * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const n = Math.round((W * H) / 5200);
      stars = Array.from({ length: n }, () => ({
        x: Math.random() * W, y: Math.random() * H,
        z: Math.random() * 0.9 + 0.1,             // dərinlik: böyük z = yaxın, daha sürətli
        r: Math.random() * 1.3 + 0.35,
        t: Math.random() * 6.28, s: Math.random() * 0.03 + 0.008,
        c: Math.random() < 0.22 ? "180,235,255" : "255,255,255",
      }));
    };

    const spawnShoot = () => {
      const fromLeft = Math.random() < 0.5;
      const sp = 520 + Math.random() * 380;
      shoots.push({
        x: Math.random() * W * 0.8 + (fromLeft ? 0 : W * 0.2), y: Math.random() * H * 0.45,
        vx: (fromLeft ? 1 : -1) * sp * 0.8, vy: sp * 0.45, life: 0, max: 0.9 + Math.random() * 0.5,
      });
    };

    const frame = (now) => {
      const dt = Math.min((now - last) / 1000, 0.05); last = now;
      px += (tx - px) * 0.05; py += (ty - py) * 0.05;
      ctx.clearRect(0, 0, W, H);

      for (const s of stars) {
        if (!reduce) {
          s.x += s.z * 9 * dt; s.y += s.z * 2.5 * dt; s.t += s.s;       // yavaş diaqonal sürüşmə
          if (s.x > W + 5) s.x = -5;
          if (s.y > H + 5) s.y = -5;
        }
        const a = 0.35 + 0.65 * Math.abs(Math.sin(s.t));                  // parıldama
        const x = s.x + px * s.z * 26, y = s.y + py * s.z * 26;           // siçanla paralaks
        ctx.fillStyle = `rgba(${s.c},${a})`;
        ctx.beginPath(); ctx.arc(x, y, s.r * (0.6 + s.z * 0.6), 0, 6.283); ctx.fill();
        if (s.z > 0.78) {                                                  // yaxın ulduzlara halə
          ctx.fillStyle = `rgba(${s.c},${a * 0.12})`;
          ctx.beginPath(); ctx.arc(x, y, s.r * 3.4, 0, 6.283); ctx.fill();
        }
      }

      if (!reduce) {
        nextShoot -= dt * 1000;
        if (nextShoot <= 0) { spawnShoot(); nextShoot = 2200 + Math.random() * 3800; }
        shoots = shoots.filter((m) => (m.life += dt) < m.max);
        for (const m of shoots) {
          m.x += m.vx * dt; m.y += m.vy * dt;
          const k = 1 - m.life / m.max, len = 0.11;
          const g = ctx.createLinearGradient(m.x, m.y, m.x - m.vx * len, m.y - m.vy * len);
          g.addColorStop(0, `rgba(255,255,255,${k})`); g.addColorStop(1, "rgba(25,211,255,0)");
          ctx.strokeStyle = g; ctx.lineWidth = 1.8; ctx.lineCap = "round";
          ctx.beginPath(); ctx.moveTo(m.x, m.y); ctx.lineTo(m.x - m.vx * len, m.y - m.vy * len); ctx.stroke();
        }
      }
      if (!document.hidden) requestAnimationFrame(frame);
    };

    addEventListener("resize", resize);
    addEventListener("pointermove", (e) => { tx = e.clientX / W - 0.5; ty = e.clientY / H - 0.5; });
    document.addEventListener("visibilitychange", () => { if (!document.hidden) { last = performance.now(); requestAnimationFrame(frame); } });
    resize(); requestAnimationFrame(frame);
  }

  /* ---------- Kartın siçana reaksiyası (3D əyilmə + işıq izi) ---------- */
  const card = document.querySelector(".card");
  if (card && !reduce) {
    card.addEventListener("pointermove", (e) => {
      const r = card.getBoundingClientRect(), x = (e.clientX - r.left) / r.width, y = (e.clientY - r.top) / r.height;
      card.style.setProperty("--mx", x * 100 + "%"); card.style.setProperty("--my", y * 100 + "%");
      card.style.transform = `perspective(900px) rotateX(${(0.5 - y) * 5}deg) rotateY(${(x - 0.5) * 7}deg)`;
    });
    card.addEventListener("pointerleave", () => { card.style.transform = ""; });
  }

  /* ---------- Şifrəni göstər / gizlət ---------- */
  const eye = document.querySelector(".eye");
  if (eye) {
    const input = eye.parentElement.querySelector("input");
    eye.addEventListener("click", () => {
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      eye.classList.toggle("shown", show);
      input.focus();
    });
  }

  /* ---------- Düymə: ripple effekti + yüklənmə vəziyyəti ---------- */
  const form = document.querySelector("form.card"), btn = document.querySelector(".btn");
  if (btn) {
    btn.addEventListener("click", (e) => {
      const r = btn.getBoundingClientRect(), d = Math.max(r.width, r.height), s = document.createElement("span");
      s.className = "ripple";
      s.style.width = s.style.height = d + "px";
      s.style.left = e.clientX - r.left - d / 2 + "px"; s.style.top = e.clientY - r.top - d / 2 + "px";
      btn.appendChild(s); setTimeout(() => s.remove(), 650);
    });
    if (form) form.addEventListener("submit", () => btn.classList.add("loading"));
    addEventListener("pageshow", () => btn.classList.remove("loading"));
  }
})();
