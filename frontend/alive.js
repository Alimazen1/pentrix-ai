/* PENTRIX AI - "alive" layer for the landing page: rotating headline word, terminal typing block, and
   pause/resume of the decorative SVG/CSS animations. Vanilla JS, no dependencies. Without JS the static HTML
   (plain sentence, full terminal text, finished illustrations) is shown. */
(function () {
  "use strict";
  const reduce = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  const root = document.documentElement;
  const $ = (id) => document.getElementById(id);
  const isAr = () => (window.PX_I18N && window.PX_I18N.lang ? window.PX_I18N.lang === "ar" : root.lang === "ar");
  root.classList.add("alive");

  /* visibility helper: calls cb(true/false) when el enters/leaves the viewport */
  function watch(el, cb, threshold) {
    if (!el) return;
    if (!("IntersectionObserver" in window)) { cb(true); return; }
    new IntersectionObserver((es) => cb(es[es.length - 1].isIntersecting), { threshold: threshold || 0.15 }).observe(el);
  }

  /* ---------- decorative illustrations: run only while on screen; one-shot draws start when first seen ---------- */
  document.querySelectorAll(".viz, .flow, .ring, .ticker").forEach((el) => {
    let seen = false;
    watch(el, (on) => {
      el.classList.toggle("off", !on);
      const sv = el.tagName === "svg" ? el : el.querySelector("svg");
      if (sv && sv.pauseAnimations) { if (on && !document.hidden) sv.unpauseAnimations(); else sv.pauseAnimations(); }
      if (on && !seen) { seen = true; el.classList.add("seen"); }
    }, 0.2);
  });

  /* ---------- rotating word in the headline block ---------- */
  const R = {
    en: [
      ["Detects", "weaknesses in the web apps you are authorized to test"],
      ["Proves", "each one with a live replay on the target"],
      ["Explains", "with the request, the response and the evidence"],
      ["Fixes", "with remediation written for your stack"],
    ],
    ar: [
      ["\u064A\u0643\u062A\u0634\u0641", "\u0627\u0644\u062B\u063A\u0631\u0627\u062A \u0641\u064A \u062A\u0637\u0628\u064A\u0642\u0627\u062A \u0627\u0644\u0648\u064A\u0628 \u0627\u0644\u0645\u0635\u0631\u0651\u062D \u0644\u0643 \u0628\u0627\u062E\u062A\u0628\u0627\u0631\u0647\u0627"],
      ["\u064A\u062B\u0628\u062A", "\u0643\u0644 \u062B\u063A\u0631\u0629 \u0628\u0625\u0639\u0627\u062F\u0629 \u062A\u062C\u0631\u0628\u0629 \u062D\u064A\u0629 \u0639\u0644\u0649 \u0627\u0644\u0647\u062F\u0641"],
      ["\u064A\u0634\u0631\u062D", "\u0628\u0627\u0644\u0637\u0644\u0628 \u0648\u0627\u0644\u0627\u0633\u062A\u062C\u0627\u0628\u0629 \u0648\u0627\u0644\u062F\u0644\u064A\u0644"],
      ["\u064A\u0635\u0644\u0651\u062D", "\u0628\u0625\u0635\u0644\u0627\u062D\u0627\u062A \u0645\u0643\u062A\u0648\u0628\u0629 \u0644\u062A\u0642\u0646\u064A\u0627\u062A \u0645\u0648\u0642\u0639\u0643"],
    ],
  };
  const live = $("rotorLive"), word = $("rotWord"), tail = $("rotTail");
  if (live && word && tail) {
    live.hidden = false;
    let ri = 0, pos = 0, phase = "type", timer = 0, vis = true;
    const items = () => (isAr() ? R.ar : R.en);
    const sched = (ms) => { timer = setTimeout(step, ms); };
    function step() {
      timer = 0;
      if (!vis || document.hidden) return;
      const it = items()[ri % items().length];
      if (reduce) {            // gentle: cross-fade whole phrases, no typing
        if (phase === "type") { word.textContent = it[0]; tail.textContent = it[1]; live.classList.add("show"); phase = "hold"; return sched(4200); }
        if (phase === "hold") { live.classList.remove("show"); phase = "gap"; return sched(900); }
        ri++; phase = "type"; return sched(100);
      }
      if (phase === "type") {
        pos++; word.textContent = it[0].slice(0, pos);
        if (pos >= it[0].length) { phase = "hold"; tail.textContent = it[1]; tail.classList.add("on"); return sched(2700); }
        return sched(80);
      }
      if (phase === "hold") { phase = "erase"; tail.classList.remove("on"); return sched(380); }
      pos--; word.textContent = it[0].slice(0, Math.max(0, pos));
      if (pos <= 0) { ri++; phase = "type"; pos = 0; return sched(260); }
      return sched(38);
    }
    function resume() { if (!timer && vis && !document.hidden) sched(120); }
    function reset() { clearTimeout(timer); timer = 0; pos = 0; phase = "type"; word.textContent = ""; tail.textContent = ""; tail.classList.remove("on"); live.classList.remove("show"); resume(); }
    watch(live, (on) => { vis = on; if (on) resume(); else { clearTimeout(timer); timer = 0; } }, 0.1);
    document.addEventListener("visibilitychange", () => { if (document.hidden) { clearTimeout(timer); timer = 0; } else resume(); });
    document.addEventListener("pentrix:lang", reset);
    resume();
  }

  /* ---------- terminal: types a short scan log (illustration; evidence is from the benchmark lab) ---------- */
  const body = $("termBody");
  if (body) {
    const lines = Array.from(body.querySelectorAll(".tl"));
    const chars = [], ends = [];
    function wrap(node) {
      Array.from(node.childNodes).forEach((n) => {
        if (n.nodeType === 3) {
          const frag = document.createDocumentFragment();
          Array.from(n.nodeValue).forEach((ch) => { const s = document.createElement("span"); s.className = "c"; s.textContent = ch; frag.appendChild(s); chars.push(s); });
          n.parentNode.replaceChild(frag, n);
        } else if (n.nodeType === 1) wrap(n);
      });
    }
    lines.forEach((ln) => { wrap(ln); ends.push(chars.length); });
    let n = 0, timer = 0, vis = true, cur = null;
    const setN = (k) => {
      for (let i = n; i < k; i++) chars[i].classList.add("on");
      for (let i = n; i > k; i--) chars[i - 1].classList.remove("on");
      n = k;
      if (cur) cur.classList.remove("cur");
      cur = n > 0 ? chars[n - 1] : null; if (cur) cur.classList.add("cur");
    };
    if (reduce) { setN(chars.length); }
    else {
      body.classList.add("typing");
      const tick = () => {
        timer = 0;
        if (!vis || document.hidden) return;
        if (n >= chars.length) { timer = setTimeout(() => { setN(0); timer = setTimeout(tick, 700); }, 7500); return; }
        setN(n + 1);
        const li = ends.findIndex((e) => e >= n);
        const atEnd = ends.indexOf(n) >= 0;
        timer = setTimeout(tick, atEnd ? (li === 0 ? 650 : 260) : (li === 0 ? 42 : 9));
      };
      const go = () => { if (!timer && vis && !document.hidden) timer = setTimeout(tick, 150); };
      watch($("term"), (on) => { vis = on; if (on) go(); else { clearTimeout(timer); timer = 0; } }, 0.35);
      document.addEventListener("visibilitychange", () => { if (document.hidden) { clearTimeout(timer); timer = 0; } else go(); });
      setN(0);
    }
  }
})();
