/* PENTRIX AI — landing page live demo (two acts: vulnerable shop, then the fixed twin). Uses live.js. */
(function () {
  const L = window.PXLive; if (!L) return;
  const $ = (id) => document.getElementById(id);
  const tr = (s) => (window.PX_I18N && window.PX_I18N.t ? window.PX_I18N.t(s) : s);
  const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const sec = $("live"), board = $("liveBoard");
  if (!sec || !board) return;

  const S = { act1: null, act2: null, stop: null, t0: 0, clock: null };

  function setMsg(m) { $("liveMsg").textContent = tr(m); }
  function startClock() {
    S.t0 = performance.now();
    clearInterval(S.clock);
    S.clock = setInterval(() => { $("liveClock").textContent = ((performance.now() - S.t0) / 1000).toFixed(1) + " s"; }, 100);
  }
  function stopClock() { clearInterval(S.clock); }

  function resetBoard(label) {
    board.querySelectorAll("#liveStages li").forEach((li) => li.removeAttribute("data-s"));
    $("liveFeed").innerHTML = `<li class="live-empty">${esc(tr("Findings will appear here as PENTRIX records them."))}</li>`;
    ["liveFound", "liveConfirmed", "liveCrit"].forEach((id) => { $(id).textContent = "0"; });
    $("liveTarget").textContent = label;
    $("liveClock").textContent = "00.0 s";
  }

  function feedItem(f) {
    const sev = (f.severity || "info").toLowerCase();
    const li = document.createElement("li");
    li.className = "lf-item"; li.dataset.id = f.id; li.dataset.sev = sev;
    li.innerHTML = `<span class="lf-sev sev-${esc(sev)}">${esc(tr(sev.charAt(0).toUpperCase() + sev.slice(1)))}</span>
      <span class="lf-title">${esc(L.bidi(tr(f.title || "")))}</span>
      <span class="lf-state">${esc(tr(L.confirmed(f) ? "Confirmed" : "Replaying…"))}</span>`;
    if (L.confirmed(f)) li.classList.add("ok");
    return li;
  }

  function render(d, ev) {
    (d.stages || []).forEach((st) => {
      const li = board.querySelector(`#liveStages li[data-k="${st.key}"]`);
      if (li) li.dataset.s = st.state === "done" ? "done" : st.state === "active" ? "active" : "";
    });
    const feed = $("liveFeed");
    if (ev.fresh.length) {
      const empty = feed.querySelector(".live-empty"); if (empty) empty.remove();
      ev.fresh.sort((a, b) => (L.SEV_RANK[(a.severity || "info").toLowerCase()] ?? 9) - (L.SEV_RANK[(b.severity || "info").toLowerCase()] ?? 9))
        .forEach((f, i) => setTimeout(() => feed.appendChild(feedItem(f)), i * 90));
    }
    ev.flipped.forEach((f) => {
      const li = feed.querySelector(`li[data-id="${f.id}"]`);
      if (li) { li.classList.add("ok"); li.querySelector(".lf-state").textContent = tr("Confirmed"); }
    });
    const fs = d.findings || [];
    $("liveFound").textContent = fs.length;
    $("liveConfirmed").textContent = fs.filter(L.confirmed).length;
    $("liveCrit").textContent = fs.filter((f) => ["critical", "high"].includes((f.severity || "").toLowerCase())).length;
    const active = (d.stages || []).find((s) => s.state === "active");
    if (!ev.done) setMsg(active ? active.label : "Starting");
  }

  async function runAct(variant) {
    board.dataset.state = "running";
    $("liveStart").disabled = true; $("liveFixed").disabled = true;
    setMsg("Starting");
    let r;
    try { r = await L.start(variant); }
    catch (e) {
      board.dataset.state = S.act1 ? "act1" : "idle";
      $("liveStart").disabled = false; $("liveFixed").disabled = false;
      setMsg(e.status === 429 ? e.message : e.status === 503 ? "The demo lab is offline right now" : "Could not start the live scan");
      return;
    }
    resetBoard(variant === "fixed" ? tr("northwind demo shop — fixed version") : tr("northwind demo shop"));
    if (variant === "vulnerable") { $("liveAct2").hidden = true; $("liveDiff").hidden = true; }
    startClock();
    if (S.stop) S.stop();
    S.stop = L.watch(r.id, (d, ev) => {
      render(d, ev);
      if (!ev.done) return;
      stopClock();
      $("liveStart").disabled = false; $("liveFixed").disabled = false;
      if (d.status !== "completed") { setMsg("The scan did not finish"); board.dataset.state = "idle"; return; }
      setMsg("Completed");
      if (variant === "vulnerable") {
        S.act1 = r.id;
        board.dataset.state = "act1";
        $("livePdf").href = L.pdfUrl(r.id);
        $("liveAct2").hidden = false;
        $("liveStart").textContent = tr("Run it again");
      } else {
        S.act2 = r.id;
        board.dataset.state = "act2";
        showDiff();
      }
    });
  }

  async function showDiff() {
    if (!S.act1 || !S.act2) return;
    try {
      const d = await L.compare(S.act1, S.act2);
      const n = d.counts || {};
      $("diffFixed").textContent = n.fixed || 0;
      $("diffNew").textContent = n.new || 0;
      $("diffOpen").textContent = n.still_open || 0;
      const onlyHttp = (d.still_open || []).every((f) => (f.check_id || "") === "transport.http");
      $("diffNote").hidden = !(n.still_open && onlyHttp);
      $("liveDiff").hidden = false;
      $("liveDiff").classList.remove("in"); void $("liveDiff").offsetWidth; $("liveDiff").classList.add("in");
    } catch (e) { setMsg("Could not compare the two scans"); }
  }

  $("liveStart").addEventListener("click", () => runAct("vulnerable"));
  $("liveFixed").addEventListener("click", () => runAct("fixed"));

  L.status().then((st) => {
    if (!st.enabled || !st.variants || !st.variants.vulnerable) {
      const h = $("heroLive"); if (h) { h.href = "#benchmark"; h.textContent = tr("See the benchmark"); }
      return;
    }
    sec.hidden = false;
    if (!st.variants.fixed) $("liveFixed").remove();
  }).catch(() => {
    const h = $("heroLive"); if (h) { h.href = "#benchmark"; h.textContent = tr("See the benchmark"); }
  });
})();
