/* PENTRIX AI - motion layer for the landing page (vanilla JS, no dependencies).
   Hero scan field: a dot grid swept by a scan beam; "findings" pop up with a label (XSS, SQLi, .env ...), start red
   and turn teal when confirmed by replay. The cursor acts as a second probe. Plus case-file tilt, scroll reveals and a
   scroll progress bar.
   prefers-reduced-motion gets a gentle version: slow beam, one or two findings at a time, no rings, no tilt, no reveals. */
(function () {
  "use strict";
  const reduce = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  const root = document.documentElement;
  const $ = (id) => document.getElementById(id);
  if (!reduce) root.classList.add("js-motion");
  root.classList.toggle("motion-gentle", reduce);
  const rtl = () => root.dir === "rtl";

  /* ---------- scroll progress ---------- */
  const bar = $("scrollProgress");
  const onScroll = () => {
    const h = document.documentElement.scrollHeight - innerHeight;
    if (bar) bar.style.setProperty("--sp", h > 0 ? Math.min(1, scrollY / h).toFixed(4) : 0);
  };
  addEventListener("scroll", onScroll, { passive: true }); onScroll();

  /* ---------- scroll reveals (blocks are tagged automatically; siblings are staggered) ---------- */
  if (!reduce) {
    const groups = [
      ".sec-head", ".flow", ".track", ".labels .label-row", ".ai-row", ".funnel", ".mode-pick", ".table-scroll", ".footnote",
      ".bench-card", ".ticks li", ".paper", ".code", ".rules > div", ".faq details", ".closing-row", ".live-board", ".live-actions", ".term", ".cpl-feats li", ".cpl-chat",
    ];
    const els = [];
    groups.forEach((sel) => {
      document.querySelectorAll(sel).forEach((el, i) => {
        if (el.closest(".hero")) return;
        el.classList.add("rv"); el.style.setProperty("--d", Math.min(i, 6) * 0.1 + "s"); els.push(el);
      });
    });
    if ("IntersectionObserver" in window) {
      const io = new IntersectionObserver((es) => es.forEach((e) => { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } }),
        { threshold: 0.1, rootMargin: "0px 0px -30px 0px" });
      els.forEach((el) => io.observe(el));
    } else els.forEach((el) => el.classList.add("in"));
  }

  /* ---------- case file: tilt toward the cursor, beam while replaying ---------- */
  const cf = document.querySelector(".casefile");
  const hero = $("hero");
  if (!reduce && cf && hero && matchMedia("(hover:hover) and (min-width:981px)").matches) {
    hero.addEventListener("mousemove", (e) => {
      const r = cf.getBoundingClientRect();
      const x = (e.clientX - (r.left + r.width / 2)) / innerWidth, y = (e.clientY - (r.top + r.height / 2)) / innerHeight;
      cf.style.setProperty("--ry", (x * 12).toFixed(2) + "deg");
      cf.style.setProperty("--rx", (-y * 9).toFixed(2) + "deg");
      cf.classList.add("tilting");
    });
    hero.addEventListener("mouseleave", () => { cf.style.setProperty("--rx", "0deg"); cf.style.setProperty("--ry", "0deg"); });
  }
  if (cf) {
    const setH = () => cf.style.setProperty("--cfh", cf.offsetHeight + "px");
    setH(); addEventListener("resize", setH);
    const stamp = $("cfStamp");
    const obs = new MutationObserver(() => {
      const playing = cf.classList.contains("play") && stamp && !stamp.classList.contains("on") && cf.querySelector(".cf-step.on");
      cf.classList.toggle("scanning", !!playing);
    });
    obs.observe(cf, { subtree: true, attributes: true, attributeFilter: ["class"] });
  }

  /* ---------- hero scan field ---------- */
  const cv = $("heroCanvas");
  if (!cv || !hero) return;
  const ctx = cv.getContext("2d");
  if (!ctx) return;
  const LABELS = ["XSS", "SQLi", ".env", "CORS", ".git", "CSP", "phpinfo"];
  const AVOID = [".hero-copy h1", ".rotor", ".lede", ".hero-cta", ".hero-proof", ".casefile"];
  const FONT = "600 11px 'IBM Plex Mono', ui-monospace, Menlo, Consolas, monospace";
  let W = 0, H = 0, dpr = 1, pts = [], gap = 34, beam = -0.1, last = performance.now(), visible = true, small = false;
  let finds = [], nextSpawn = 0, lastDraw = 0, raf = 0;
  const mouse = { x: -999, y: -999 };
  const widths = {};

  function layout() {
    const r = hero.getBoundingClientRect();
    small = r.width < 700;
    dpr = Math.min(small ? 1.5 : 2, window.devicePixelRatio || 1);
    W = Math.max(1, r.width); H = Math.max(1, r.height);
    cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    gap = small ? 30 : 34;
    pts = [];
    for (let y = gap / 2; y < H; y += gap) for (let x = gap / 2; x < W; x += gap) pts.push({ x: x, y: y, glow: 0 });
    finds = [];
  }
  layout();
  let rq = 0;
  const relayout = () => { if (rq) return; rq = requestAnimationFrame(() => { rq = 0; layout(); }); };
  if ("ResizeObserver" in window) new ResizeObserver(relayout).observe(hero); else addEventListener("resize", relayout);
  if (!reduce) {
    hero.addEventListener("mousemove", (e) => { const r = hero.getBoundingClientRect(); mouse.x = e.clientX - r.left; mouse.y = e.clientY - r.top; });
    hero.addEventListener("mouseleave", () => { mouse.x = mouse.y = -999; });
  }

  function textWidth(s) {
    if (widths[s] == null) { ctx.font = FONT; widths[s] = Math.ceil(ctx.measureText(s).width); }
    return widths[s];
  }
  function hits(box, rects) {
    for (let i = 0; i < rects.length; i++) {
      const q = rects[i];
      if (box.x < q.x + q.w && box.x + box.w > q.x && box.y < q.y + q.h && box.y + box.h > q.y) return true;
    }
    return false;
  }
  function spawn(now, bx) {
    const max = reduce ? 2 : small ? 3 : 5;
    if (finds.length >= max) return;
    const hr = hero.getBoundingClientRect();
    const rects = [];
    AVOID.forEach((sel) => {
      const el = document.querySelector(sel); if (!el) return;
      const q = el.getBoundingClientRect(); if (!q.width) return;
      rects.push({ x: q.left - hr.left - 16, y: q.top - hr.top - 16, w: q.width + 32, h: q.height + 32 });
    });
    const label = LABELS[Math.floor(Math.random() * LABELS.length)];
    const w = textWidth("\u2713 " + label) + 16;
    for (let k = 0; k < 14; k++) {
      let x = reduce ? Math.random() * W : bx + (rtl() ? 1 : -1) * Math.random() * 90;
      let y = 28 + Math.random() * Math.max(10, H - 56);
      x = Math.round((x - gap / 2) / gap) * gap + gap / 2; y = Math.round((y - gap / 2) / gap) * gap + gap / 2;
      if (x < 12 || x > W - 12 || y < 24 || y > H - 12) continue;
      const left = rtl() ? x - 9 - w : x + 9;
      const box = { x: Math.min(x - 8, left), y: y - 32, w: w + 24, h: 44 };
      if (hits(box, rects)) continue;
      let clash = false;
      for (let j = 0; j < finds.length; j++) if (Math.abs(finds[j].x - x) < w + 30 && Math.abs(finds[j].y - y) < 40) { clash = true; break; }
      if (clash) continue;
      finds.push({ x: x, y: y, label: label, t0: now, w: w });
      return;
    }
  }
  function rrect(x, y, w, h, r) {
    ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
  }
  function drawFind(f, now) {
    const age = (now - f.t0) / 1000, dur = reduce ? 6 : 3.8, flip = reduce ? 2.2 : 1.05;
    if (age > dur) return false;
    const conf = age > flip;
    const a = Math.min(1, age / (reduce ? 0.8 : 0.22)) * Math.min(1, (dur - age) / 0.7);
    const mix = Math.max(0, Math.min(1, (age - flip) / (reduce ? 1.2 : 0.25)));
    const cr = Math.round(201 + (11 - 201) * mix), cg = Math.round(54 + (143 - 54) * mix), cb = Math.round(59 + (120 - 59) * mix);
    const col = cr + "," + cg + "," + cb;
    // dot + ping ring
    const pulse = !reduce && age < flip ? Math.sin((age / flip) * Math.PI) * 2 : 0;
    ctx.beginPath(); ctx.arc(f.x, f.y, 3.4 + pulse, 0, 6.283); ctx.fillStyle = "rgba(" + col + "," + (0.95 * a) + ")"; ctx.fill();
    if (!reduce) {
      const ra = age < flip ? age / flip : (age - flip) / 0.9;
      if (ra < 1) { ctx.beginPath(); ctx.arc(f.x, f.y, 4 + ra * 24, 0, 6.283); ctx.strokeStyle = "rgba(" + col + "," + (0.55 * (1 - ra) * a) + ")"; ctx.lineWidth = 1.4; ctx.stroke(); }
    }
    // label chip
    const text = (conf ? "\u2713 " : "") + f.label, w = f.w;
    const pop = reduce ? 0 : (1 - Math.min(1, age / 0.3)) * 7;
    let x0 = rtl() ? f.x - 9 - w : f.x + 9; x0 = Math.max(4, Math.min(W - w - 4, x0));
    const y0 = f.y - 26 + pop;
    rrect(x0, y0, w, 20, 6); ctx.fillStyle = "rgba(255,255,255," + (0.96 * a) + ")"; ctx.fill();
    ctx.lineWidth = 1.2; ctx.strokeStyle = "rgba(" + col + "," + (0.9 * a) + ")"; ctx.stroke();
    ctx.font = FONT; ctx.textBaseline = "middle"; ctx.textAlign = "left"; ctx.fillStyle = "rgba(" + col + "," + a + ")";
    ctx.fillText(text, x0 + 8, y0 + 10.5);
    return true;
  }

  function frame(now) {
    const dt = Math.min(0.05, (now - last) / 1000); last = now;
    beam += dt / (reduce ? 12 : 5);
    if (beam > 1.2) beam = -0.15;
    const dir = rtl() ? -1 : 1;
    const bx = (rtl() ? 1 - beam : beam) * W;
    ctx.clearRect(0, 0, W, H);

    if (beam > -0.1 && beam < 1.1) {
      const trail = reduce ? 130 : 230;
      const g = ctx.createLinearGradient(bx - dir * trail, 0, bx, 0);
      g.addColorStop(0, "rgba(25,211,174,0)");
      g.addColorStop(1, reduce ? "rgba(25,211,174,0.10)" : "rgba(25,211,174,0.24)");
      ctx.fillStyle = g;
      ctx.fillRect(dir > 0 ? bx - trail : bx, 0, trail, H);
      ctx.fillStyle = reduce ? "rgba(25,211,174,0.35)" : "rgba(25,211,174,0.85)";
      ctx.fillRect(bx - 0.75, 0, 1.5, H);
      if (!reduce) { ctx.fillStyle = "rgba(25,211,174,0.14)"; ctx.fillRect(bx - 4, 0, 8, H); }
    }

    for (let i = 0; i < pts.length; i++) {
      const p = pts[i];
      if (Math.abs(p.x - bx) < 14) p.glow = 1;
      if (!reduce) {
        const dm = Math.hypot(p.x - mouse.x, p.y - mouse.y);
        if (dm < 100) p.glow = Math.max(p.glow, 1 - dm / 100);
      }
      p.glow *= 0.93;
      const al = (reduce ? 0.28 : 0.34) + p.glow * 0.55;
      ctx.beginPath(); ctx.arc(p.x, p.y, 1.7 + p.glow * 1.3, 0, 6.283);
      ctx.fillStyle = p.glow > 0.35 ? "rgba(11,143,120," + Math.min(1, al + 0.1) + ")" : "rgba(11,26,46," + al + ")"; ctx.fill();
    }

    if (now >= nextSpawn && (reduce || (beam > 0 && beam < 1))) {
      spawn(now, bx);
      nextSpawn = now + (reduce ? 3600 + Math.random() * 1800 : 380 + Math.random() * 520);
    }
    finds = finds.filter((f) => drawFind(f, now));

    if (mouse.x > -500) {
      ctx.beginPath(); ctx.arc(mouse.x, mouse.y, 20 + Math.sin(now / 280) * 3, 0, 6.283);
      ctx.strokeStyle = "rgba(31,111,235,0.4)"; ctx.lineWidth = 1.2; ctx.stroke();
    }
  }

  // The loop only runs while the hero is on screen and the tab is visible (saves battery on phones).
  function start() { if (!raf && visible && !document.hidden) { last = performance.now(); raf = requestAnimationFrame(loop); } }
  function stop() { if (raf) { cancelAnimationFrame(raf); raf = 0; } }
  function loop(now) {
    raf = 0; if (!visible || document.hidden) return;
    if (!reduce || now - lastDraw >= 70) { lastDraw = now; frame(now); }
    raf = requestAnimationFrame(loop);
  }
  if ("IntersectionObserver" in window) new IntersectionObserver((es) => { visible = es[0].isIntersecting; visible ? start() : stop(); }).observe(hero);
  document.addEventListener("visibilitychange", () => { document.hidden ? stop() : start(); });
  const mq = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)");
  if (mq && mq.addEventListener) mq.addEventListener("change", () => location.reload());
  window.__pentrixMotionRunning = () => !!raf;
  start();
})();
