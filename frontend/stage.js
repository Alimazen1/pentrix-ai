/* PENTRIX AI — full-screen stage: act 1 scans the vulnerable demo shop, act 2 scans the fixed twin and compares.
   Keys: Space/Enter = next step, F = full screen, R = restart. */
(function () {
  const L = window.PXLive; if (!L) return;
  const $ = (id) => document.getElementById(id);
  const tr = (s) => (window.PX_I18N && window.PX_I18N.t ? window.PX_I18N.t(s) : s);
  const tf = (s, ...a) => (window.PX_I18N && window.PX_I18N.tf ? window.PX_I18N.tf(s, ...a) : a.reduce((x, v, i) => x.split("{" + i + "}").join(v), s));
  const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const body = document.body;
  const S = { act: 0, ids: {}, stop: null, t0: 0, clock: null, busy: false };

  function setAct(n) { S.act = n; body.dataset.act = String(n); }
  function clock(on) {
    clearInterval(S.clock);
    if (!on) return;
    S.t0 = performance.now();
    S.clock = setInterval(() => { $("stClock").textContent = ((performance.now() - S.t0) / 1000).toFixed(1); }, 100);
  }
  function setCount(id, n) {
    const el = $(id);
    if (el.textContent !== String(n)) { el.textContent = n; el.classList.remove("bump"); void el.offsetWidth; el.classList.add("bump"); }
  }
  function reset(label) {
    document.querySelectorAll("#stTrack li").forEach((li) => li.removeAttribute("data-s"));
    $("stTrack").style.setProperty("--p", "0%");
    $("stFeed").innerHTML = "";
    ["stFound", "stConfirmed", "stCrit"].forEach((id) => { $(id).textContent = "0"; });
    $("stTarget").textContent = label;
    $("stClock").textContent = "00.0";
  }
  function item(f) {
    const sev = (f.severity || "info").toLowerCase();
    const li = document.createElement("li");
    li.className = "sf" + (L.confirmed(f) ? " ok" : ""); li.dataset.id = f.id;
    li.innerHTML = `<span class="sf-sev sev-${esc(sev)}">${esc(tr(sev.charAt(0).toUpperCase() + sev.slice(1)))}</span>
      <span class="sf-title">${esc(L.bidi(tr(f.title || "")))}</span><span class="sf-state">${esc(tr(L.confirmed(f) ? "Confirmed" : "Replaying…"))}</span>`;
    return li;
  }
  function render(d, ev) {
    const stages = d.stages || [];
    let done = 0;
    stages.forEach((st) => {
      const li = document.querySelector(`#stTrack li[data-k="${st.key}"]`);
      if (!li) return;
      li.dataset.s = st.state === "done" ? "done" : st.state === "active" ? "active" : "";
      if (st.state === "done") done++;
    });
    $("stTrack").style.setProperty("--p", Math.min(100, (done / 8) * 100) + "%");
    const feed = $("stFeed");
    ev.fresh.sort((a, b) => (L.SEV_RANK[(a.severity || "info").toLowerCase()] ?? 9) - (L.SEV_RANK[(b.severity || "info").toLowerCase()] ?? 9))
      .forEach((f, i) => setTimeout(() => feed.appendChild(item(f)), i * 120));
    ev.flipped.forEach((f) => {
      const li = feed.querySelector(`li[data-id="${f.id}"]`);
      if (li) { li.classList.add("ok"); li.querySelector(".sf-state").textContent = tr("Confirmed"); }
    });
    const fs = d.findings || [];
    setCount("stFound", fs.length);
    setCount("stConfirmed", fs.filter(L.confirmed).length);
    setCount("stCrit", fs.filter((f) => ["critical", "high"].includes((f.severity || "").toLowerCase())).length);
  }

  async function run(variant) {
    if (S.busy) return;
    S.busy = true;
    $("stErr").hidden = true;
    let r;
    try { r = await L.start(variant); }
    catch (e) {
      S.busy = false;
      $("stIdle").hidden = false; $("stNext").hidden = true;
      $("stErr").hidden = false;
      $("stErr").textContent = e.status === 503 ? tr("The demo lab is offline right now") : (e.message || tr("Could not start the live scan"));
      return;
    }
    $("stIdle").hidden = true; $("stNext").hidden = true; $("stFinal").hidden = true;
    setAct(variant === "fixed" ? 3 : 1);
    $("stAct").textContent = tr(variant === "fixed" ? "Fixed version" : "Live scan");
    reset(variant === "fixed" ? tr("northwind demo shop — fixed version") : tr("northwind demo shop"));
    clock(true);
    if (S.stop) S.stop();
    S.stop = L.watch(r.id, (d, ev) => {
      render(d, ev);
      if (!ev.done) return;
      clock(false); S.busy = false;
      if (d.status !== "completed") { $("stIdle").hidden = false; $("stErr").hidden = false; $("stErr").textContent = tr("The scan did not finish"); setAct(0); return; }
      S.ids[variant] = r.id;
      if (variant === "vulnerable") {
        const fs = d.findings || [];
        $("stSummary").textContent = tf("{0} findings, {1} confirmed by live replay", fs.length, fs.filter(L.confirmed).length);
        $("stPdf").href = L.pdfUrl(r.id);
        setTimeout(() => { setAct(2); $("stNext").hidden = false; $("stGo2").focus(); }, 900);
      } else {
        finale();
      }
    }, 500);
  }

  async function finale() {
    try {
      const d = await L.compare(S.ids.vulnerable, S.ids.fixed);
      const n = d.counts || {};
      $("sfFixed").textContent = n.fixed || 0; $("sfNew").textContent = n.new || 0; $("sfOpen").textContent = n.still_open || 0;
      $("sfNote").hidden = !(n.still_open && (d.still_open || []).every((f) => f.check_id === "transport.http"));
      setTimeout(() => { setAct(4); $("stFinal").hidden = false; $("stAgain").focus(); }, 900);
    } catch (e) { setAct(0); $("stIdle").hidden = false; }
  }

  function next() {
    if (S.busy) return;
    if (S.act === 0) run("vulnerable");
    else if (S.act === 2) run("fixed");
    else if (S.act === 4) restart();
  }
  function restart() {
    if (S.stop) S.stop();
    clock(false); S.busy = false; S.ids = {};
    setAct(0); reset(tr("northwind demo shop"));
    $("stNext").hidden = true; $("stFinal").hidden = true; $("stIdle").hidden = false; $("stGo").focus();
  }

  $("stGo").addEventListener("click", () => run("vulnerable"));
  $("stGo2").addEventListener("click", () => run("fixed"));
  $("stAgain").addEventListener("click", restart);
  document.addEventListener("keydown", (e) => {
    if (e.target.closest && e.target.closest("a,button") && (e.key === " " || e.key === "Enter")) return; // native activation
    if (e.key === " " || e.key === "Enter" || e.key === "ArrowRight" || e.key === "ArrowLeft") { e.preventDefault(); next(); }
    else if (e.key === "f" || e.key === "F") {
      if (document.fullscreenElement) document.exitFullscreen(); else document.documentElement.requestFullscreen && document.documentElement.requestFullscreen();
    } else if (e.key === "r" || e.key === "R") restart();
  });
  $("stGo").focus();
})();
