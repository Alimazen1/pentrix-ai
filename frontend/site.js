/* PENTRIX AI — public site behaviour: mobile nav, sticky-nav border, code tabs, one replay animation. */
(function () {
  const nav = document.getElementById("nav");
  const toggle = document.getElementById("navToggle");
  const links = document.getElementById("navLinks");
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

  // Code tabs
  document.querySelectorAll(".code").forEach((box) => {
    const tabs = box.querySelectorAll("[data-tab]");
    tabs.forEach((t) => t.addEventListener("click", () => {
      tabs.forEach((x) => x.setAttribute("aria-selected", String(x === t)));
      box.querySelectorAll("[data-pane]").forEach((p) => { p.hidden = p.dataset.pane !== t.dataset.tab; });
    }));
  });

  // The single orchestrated moment: the case file replays once when it first comes into view.
  const cf = document.querySelector(".casefile");
  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (cf && !reduce && "IntersectionObserver" in window) {
    const steps = cf.querySelectorAll(".cf-step");
    const stamp = cf.querySelector(".stamp");
    cf.classList.add("play");
    const io = new IntersectionObserver((entries) => {
      if (!entries.some((e) => e.isIntersecting)) return;
      io.disconnect();
      steps.forEach((s, i) => setTimeout(() => s.classList.add("on"), 250 + i * 520));
      setTimeout(() => stamp && stamp.classList.add("on"), 250 + steps.length * 520 + 150);
    }, { threshold: 0.35 });
    io.observe(cf);
  }
})();
