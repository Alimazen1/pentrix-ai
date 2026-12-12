/* PENTRIX AI — public site behaviour: nav, code tabs and the interactive layer
   (case-file replay with 3 real benchmark findings, pipeline run, funnel, counters, mode highlight).
   Everything degrades to the static HTML without JS, and motion is skipped for prefers-reduced-motion. */
(function () {
  const $ = (id) => document.getElementById(id);
  const tr = (s) => (window.PX_I18N && window.PX_I18N.t ? window.PX_I18N.t(s) : s);
  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const onView = (el, fn, threshold) => {
    if (!el) return;
    if (!("IntersectionObserver" in window)) { fn(); return; }
    const io = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) { io.disconnect(); fn(); } }, { threshold: threshold || 0.3 });
    io.observe(el);
  };

  /* ---------- nav ---------- */
  const nav = $("nav"), toggle = $("navToggle"), links = $("navLinks");
  if (toggle && links) {
    toggle.addEventListener("click", () => {
      const open = links.classList.toggle("open");
      toggle.setAttribute("aria-expanded", String(open));
    });
    links.addEventListener("click", (e) => {
      if (e.target.closest("a")) { links.classList.remove("open"); toggle.setAttribute("aria-expanded", "false"); }
    });
  }
  if (nav) {
    const onScroll = () => nav.classList.toggle("scrolled", window.scrollY > 8);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
  }

  /* ---------- code tabs (CI section) ---------- */
  document.querySelectorAll(".code").forEach((box) => {
    const tabs = box.querySelectorAll("[data-tab]");
    tabs.forEach((t) => t.addEventListener("click", () => {
      tabs.forEach((x) => x.setAttribute("aria-selected", String(x === t)));
      box.querySelectorAll("[data-pane]").forEach((p) => { p.hidden = p.dataset.pane !== t.dataset.tab; });
    }));
  });

  /* ---------- case file: three real findings from the benchmark lab ---------- */
  const CASES = [
    { sev: "critical", sevLabel: "Critical", title: "Exposed .env environment file", cvss: "9.1", target: "northwind.test/.env",
      cwe: "CWE-260", owasp: "A05:2021", probe: "GET /.env → 200 text/plain",
      evidence: "DB_PASSWORD=•••••••• · STRIPE_SECRET=••••", replay: "assert status=200 ∧ body ~ /SECRET|PASSWORD=/  ✓",
      fix: "Remove the file from the web root and rotate every secret it contained.", hash: "sha256 4e1c…a90b" },
    { sev: "high", sevLabel: "High", title: "Database error disclosure via parameter: id", cvss: "7.4", target: "northwind.test/product?id='",
      cwe: "CWE-89", owasp: "A03:2021", probe: "GET /product?id=%27 → 500 text/html",
      evidence: "You have an error in your SQL syntax; … near ''' at line 1", replay: "assert body ~ /you have an error in your sql/i  ✓",
      fix: "Use parameterized queries and never show database errors to users.", hash: "sha256 b07d…19e2" },
    { sev: "high", sevLabel: "High", title: "CORS misconfiguration", cvss: "7.1", target: "northwind.test/",
      cwe: "CWE-942", owasp: "A05:2021", probe: "GET /  Origin: https://evil-pentrix-test.example",
      evidence: "Access-Control-Allow-Origin: https://evil-pentrix-test.example · Allow-Credentials: true",
      replay: "assert ACAO == Origin ∧ ACAC == true  ✓",
      fix: "Allow only explicitly trusted origins and never combine a reflected origin with credentials.", hash: "sha256 62aa…f4c0" },
  ];
  const cf = document.querySelector(".casefile");
  let current = 0, timers = [];
  const clearTimers = () => { timers.forEach(clearTimeout); timers = []; };
  const later = (fn, ms) => timers.push(setTimeout(fn, ms));

  function typeInto(el, text, speed, done) {
    if (!el) return done && done();
    if (reduce) { el.textContent = text; return done && done(); }
    el.textContent = ""; el.classList.add("typing");
    let i = 0;
    const step = () => {
      i = Math.min(text.length, i + Math.max(1, Math.round(text.length / 28)));
      el.textContent = text.slice(0, i);
      if (i < text.length) later(step, speed);
      else { el.classList.remove("typing"); done && done(); }
    };
    step();
  }

  function fillStatic(c) {
    $("cfSev").className = "cf-sev sev-" + c.sev;
    $("cfSev").textContent = tr(c.sevLabel);
    // keep file names like ".env" left-to-right inside Arabic text
    const esc = (x) => String(x).replace(/[&<>"]/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[ch]));
    $("cfTitle").innerHTML = esc(tr(c.title).replace(/[\u2066-\u2069]/g, "")).replace(/(^|\s)(\.[\w.\/-]+)/g, '$1<bdi dir="ltr">$2</bdi>');
    $("cfCvss").textContent = "CVSS " + c.cvss;
    $("cfTarget").textContent = c.target;
    $("cfCwe").textContent = c.cwe;
    $("cfOwasp").textContent = c.owasp;
    $("cfFix").textContent = tr(c.fix);
    $("cfHash").textContent = c.hash;
  }

  function play(idx) {
    if (!cf) return;
    clearTimers();
    current = idx;
    const c = CASES[idx];
    document.querySelectorAll(".cf-tabs [role=tab]").forEach((b) => b.setAttribute("aria-selected", String(+b.dataset.case === idx)));
    const steps = cf.querySelectorAll(".cf-step");
    const stamp = $("cfStamp");
    if (reduce) {
      fillStatic(c);
      $("cfProbe").textContent = c.probe; $("cfEvidence").textContent = c.evidence; $("cfReplayLine").textContent = c.replay;
      return;
    }
    cf.classList.add("play", "swap");
    steps.forEach((s) => s.classList.remove("on"));
    stamp.classList.remove("on");
    later(() => { fillStatic(c); cf.classList.remove("swap"); }, 180);
    const lines = [["cfProbe", c.probe], ["cfEvidence", c.evidence], ["cfReplayLine", c.replay]];
    let t = 380;
    steps.forEach((s, i) => {
      later(() => {
        s.classList.add("on");
        if (lines[i]) typeInto($(lines[i][0]), lines[i][1], 22);
      }, t);
      t += i === 2 ? 1150 : 650;   // the replay step takes visibly longer
    });
    later(() => stamp.classList.add("on"), t + 100);
  }

  if (cf) {
    document.querySelectorAll(".cf-tabs [role=tab]").forEach((b) => b.addEventListener("click", () => play(+b.dataset.case)));
    const rb = $("cfReplay");
    if (rb) rb.addEventListener("click", () => play(current));
    // arrow keys between tabs
    const tabs = [...document.querySelectorAll(".cf-tabs [role=tab]")];
    tabs.forEach((b, i) => b.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const rtl = document.documentElement.dir === "rtl";
      const d = (e.key === "ArrowRight") !== rtl ? 1 : -1;
      const n = tabs[(i + d + tabs.length) % tabs.length]; n.focus(); n.click();
    }));
    fillStatic(CASES[0]);
    if (!reduce) { cf.classList.add("play"); onView(cf, () => play(0), 0.35); }
    document.addEventListener("pentrix:lang", () => fillStatic(CASES[current]));
  }

  /* ---------- pipeline: the nine stages run once, gates light up ---------- */
  const track = $("track");
  if (track && !reduce) {
    const items = [...track.children];
    track.classList.add("run");
    onView(track, () => {
      items.forEach((li, i) => setTimeout(() => {
        items.forEach((x) => x.classList.remove("cur"));
        li.classList.add("lit", "cur");
        track.style.setProperty("--p", ((i + 1) / items.length * 100) + "%");
        if (i === items.length - 1) setTimeout(() => { li.classList.remove("cur"); track.classList.remove("run"); }, 600);
      }, 250 + i * 330));
    }, 0.4);
  }

  /* ---------- counters ---------- */
  function countUp(el) {
    const to = parseFloat(el.dataset.count), suf = el.dataset.suffix || "";
    if (reduce || !isFinite(to)) return;
    const t0 = performance.now(), dur = 1100;
    const fmt = (v) => (Number.isInteger(to) ? Math.round(v) : v.toFixed(1)) + suf;
    const tick = (now) => {
      const p = Math.min(1, (now - t0) / dur), e = 1 - Math.pow(1 - p, 3);
      el.textContent = fmt(to * e);
      if (p < 1) requestAnimationFrame(tick);
    };
    el.textContent = fmt(0);
    requestAnimationFrame(tick);
  }
  const funnel = document.querySelector(".funnel");
  if (funnel && !reduce) {
    funnel.classList.add("pre");
    onView(funnel, () => { funnel.classList.remove("pre"); funnel.querySelectorAll("[data-count]").forEach(countUp); }, 0.4);
  }
  const bench = document.querySelector(".bench");
  if (bench) onView(bench, () => bench.querySelectorAll("[data-count]").forEach(countUp), 0.4);

  /* ---------- modes: highlight a column ---------- */
  const mt = $("modesTable");
  document.querySelectorAll(".mode-pick button").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".mode-pick button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    if (mt) mt.dataset.hl = b.dataset.col;
  }));
})();
