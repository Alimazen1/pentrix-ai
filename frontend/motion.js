/* PENTRIX AI — motion layer for the landing page.
   Hero "scan field": a grid of endpoints swept by a scan beam; some light up as findings (red) and then
   turn teal when confirmed. The cursor acts as a second probe. Plus case-file tilt, scroll reveals and a
   scroll progress bar. Fully disabled for prefers-reduced-motion. */
(function () {
  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const root = document.documentElement;
  // Reduced motion (Windows "Show animations" off, iOS/macOS Reduce Motion): keep a gentle, low-intensity
  // version of the scan field instead of showing nothing. No entrances, reveals, tilt or parallax.
  if (!reduce) root.classList.add("js-motion");
  root.classList.toggle("motion-gentle", !!reduce);
  const rtl = () => root.dir === "rtl";

  /* ---------- scroll progress ---------- */
  const bar = document.getElementById("scrollProgress");
  const onScroll = () => {
    const h = document.documentElement.scrollHeight - innerHeight;
    if (bar) bar.style.setProperty("--sp", h > 0 ? Math.min(1, scrollY / h).toFixed(4) : 0);
  };
  addEventListener("scroll", onScroll, { passive: true }); onScroll();

  /* ---------- scroll reveals (tag blocks automatically, stagger siblings) ---------- */
  const groups = [
    ".sec-head", ".track", ".labels .label-row", ".ai-row", ".funnel", ".mode-pick", ".table-scroll", ".footnote",
    ".bench-card", ".ticks li", ".paper", ".code", ".rules > div", ".faq details", ".closing-row", ".live-board", ".live-actions",
  ];
  const els = [];
  groups.forEach((sel) => {
    document.querySelectorAll(sel).forEach((el, i) => {
      if (el.closest(".hero")) return;
      el.classList.add("rv"); el.style.setProperty("--d", Math.min(i, 6) * 0.07 + "s"); els.push(el);
    });
  });
  if ("IntersectionObserver" in window) {
    const io = new IntersectionObserver((es) => es.forEach((e) => { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } }),
      { threshold: 0.12, rootMargin: "0px 0px -40px 0px" });
    els.forEach((el) => io.observe(el));
  } else els.forEach((el) => el.classList.add("in"));

  /* ---------- case file: tilt toward the cursor, beam while replaying ---------- */
  const cf = document.querySelector(".casefile");
  const hero = document.getElementById("hero");
  if (!reduce && cf && hero && matchMedia("(hover:hover) and (min-width:981px)").matches) {
    hero.addEventListener("mousemove", (e) => {
      const r = cf.getBoundingClientRect();
      const x = (e.clientX - (r.left + r.width / 2)) / innerWidth, y = (e.clientY - (r.top + r.height / 2)) / innerHeight;
      cf.style.setProperty("--ry", (x * 10).toFixed(2) + "deg");
      cf.style.setProperty("--rx", (-y * 8).toFixed(2) + "deg");
      cf.classList.add("tilting");
    });
    hero.addEventListener("mouseleave", () => { cf.style.setProperty("--rx", "0deg"); cf.style.setProperty("--ry", "0deg"); });
  }
  if (cf) {
    const setH = () => cf.style.setProperty("--cfh", cf.offsetHeight + "px");
    setH(); addEventListener("resize", setH);
    // beam runs while steps are still appearing (site.js adds .on to each step, .on to the stamp at the end)
    const stamp = document.getElementById("cfStamp");
    const obs = new MutationObserver(() => {
      const playing = cf.classList.contains("play") && stamp && !stamp.classList.contains("on") && cf.querySelector(".cf-step.on");
      cf.classList.toggle("scanning", !!playing);
    });
    obs.observe(cf, { subtree: true, attributes: true, attributeFilter: ["class"] });
  }

  /* ---------- hero scan field ---------- */
  const cv = document.getElementById("heroCanvas");
  if (!cv || !hero) return;
  const ctx = cv.getContext("2d");
  let W = 0, H = 0, dpr = 1, pts = [], gap = 34, beam = -0.1, last = performance.now(), visible = true;
  const mouse = { x: -999, y: -999 };
  function layout() {
    const r = hero.getBoundingClientRect();
    dpr = Math.min(2, devicePixelRatio || 1);
    W = r.width; H = r.height;
    cv.width = W * dpr; cv.height = H * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    gap = W < 700 ? 32 : 34;
    dpr = Math.min(W < 700 ? 1.5 : 2, devicePixelRatio || 1);
    pts = [];
    for (let y = gap / 2; y < H; y += gap) for (let x = gap / 2; x < W; x += gap) {
      pts.push({ x, y, glow: 0, state: 0, t: 0, vuln: Math.random() < 0.035 });
    }
  }
  layout();
  addEventListener("resize", layout);
  if (!reduce) hero.addEventListener("mousemove", (e) => { const r = hero.getBoundingClientRect(); mouse.x = e.clientX - r.left; mouse.y = e.clientY - r.top; });
  hero.addEventListener("mouseleave", () => { mouse.x = mouse.y = -999; });
  if ("IntersectionObserver" in window) new IntersectionObserver((es) => { visible = es[0].isIntersecting; }).observe(hero);
  document.addEventListener("visibilitychange", () => { last = performance.now(); });

  function frame(now) {
    if (!visible || document.hidden) { last = now; return; }
    const dt = Math.min(0.05, (now - last) / 1000); last = now;
    beam += dt / (reduce ? 11 : 5.5);     // one sweep every ~5.5 s (gentle mode: ~11 s)
    if (beam > 1.15) { beam = -0.1; pts.forEach((p) => { if (p.state === 2 && Math.random() < 0.5) { p.state = 0; p.vuln = Math.random() < 0.035; } }); }
    const bx = (rtl() ? 1 - beam : beam) * W;
    ctx.clearRect(0, 0, W, H);

    // beam
    if (beam > -0.05 && beam < 1.05) {
      const g = ctx.createLinearGradient(bx - 120, 0, bx + 4, 0);
      const flip = rtl();
      g.addColorStop(flip ? 1 : 0, "rgba(25,211,174,0)");
      g.addColorStop(flip ? 0 : 1, reduce ? "rgba(25,211,174,0.08)" : "rgba(25,211,174,0.16)");
      ctx.fillStyle = g;
      ctx.fillRect(flip ? bx : bx - 120, 0, 124, H);
      ctx.fillStyle = reduce ? "rgba(25,211,174,0.28)" : "rgba(25,211,174,0.5)";
      ctx.fillRect(bx - 0.5, 0, 1, H);
    }

    for (const p of pts) {
      const dxb = Math.abs(p.x - bx);
      if (dxb < 10) {
        p.glow = 1;
        if (p.vuln && p.state === 0) { p.state = 1; p.t = now; }   // found
      }
      const dm = Math.hypot(p.x - mouse.x, p.y - mouse.y);
      if (dm < 90) p.glow = Math.max(p.glow, 1 - dm / 90);
      if (p.state === 1 && now - p.t > 900) { p.state = 2; p.t = now; }  // confirmed by replay
      p.glow *= 0.94;

      let r = 1.7, col = `rgba(11,26,46,${(reduce ? 0.2 : 0.26) + p.glow * 0.5})`;
      if (p.state === 1) { r = 3; col = "rgba(201,54,59,0.85)"; }
      if (p.state === 2) { r = 2.6; col = "rgba(11,143,120,0.9)"; }
      ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, 6.283); ctx.fillStyle = col; ctx.fill();

      if (p.state >= 1 && !reduce) {   // ping ring (skipped in gentle mode)
        const age = (now - p.t) / 1000;
        if (age < 1.2) {
          ctx.beginPath(); ctx.arc(p.x, p.y, 3 + age * 22, 0, 6.283);
          ctx.strokeStyle = p.state === 1 ? `rgba(201,54,59,${0.5 * (1 - age / 1.2)})` : `rgba(11,143,120,${0.55 * (1 - age / 1.2)})`;
          ctx.lineWidth = 1.2; ctx.stroke();
        }
      }
    }
    // cursor probe ring
    if (mouse.x > -500) {
      ctx.beginPath(); ctx.arc(mouse.x, mouse.y, 18 + Math.sin(now / 300) * 3, 0, 6.283);
      ctx.strokeStyle = "rgba(31,111,235,0.25)"; ctx.lineWidth = 1; ctx.stroke();
    }
  }
    // The loop only runs while the hero is on screen and the tab is visible (saves battery/CPU on phones).
  let raf = 0;
  function start() { if (!raf && visible && !document.hidden) { last = performance.now(); raf = requestAnimationFrame(loop); } }
  function stop() { if (raf) { cancelAnimationFrame(raf); raf = 0; } }
  let lastDraw = 0;
  function loop(now) {
    raf = 0; if (!visible || document.hidden) return;
    if (!reduce || now - lastDraw >= 80) { lastDraw = now; frame(now); }
    raf = requestAnimationFrame(loop);
  }
  if ("IntersectionObserver" in window) new IntersectionObserver((es) => { visible = es[0].isIntersecting; visible ? start() : stop(); }).observe(hero);
  document.addEventListener("visibilitychange", () => { document.hidden ? stop() : start(); });
  const mq = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)");
  if (mq && mq.addEventListener) mq.addEventListener("change", () => location.reload());
  window.__pentrixMotionRunning = () => !!raf;   // for diagnostics
  start();
})();
