/* PENTRIX AI Console — interactive SPA */
(function () {
  const API = "";
  const I18N = window.PX_I18N || { t:(x)=>x, tf:(tpl,...a)=>a.reduce((s,v,i)=>s.split("{"+i+"}").join(v),tpl), lang:"en" };
  const t = I18N.t, tf = I18N.tf;
  // Per-browser id: scans are listed only for the browser that started them (fresh visitors see a clean dashboard)
  const CLIENT_ID = (() => {
    try {
      let id = localStorage.getItem("pentrix_client");
      if (!id || !/^[A-Za-z0-9_-]{16,64}$/.test(id)) {
        const b = new Uint8Array(18); crypto.getRandomValues(b);
        id = Array.from(b, x => x.toString(16).padStart(2,"0")).join("");
        localStorage.setItem("pentrix_client", id);
      }
      return id;
    } catch (e) { return ""; }
  })();
  const $ = (id) => document.getElementById(id);
  const toast = (msg) => { const el=$("toast"); el.textContent=msg; el.classList.add("show"); setTimeout(()=>el.classList.remove("show"), 2800); };
  const esc = (s) => String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");

  const STAGE_ORDER = ["target","audit","scan","analysis","finding","evidence","verification","memory","report"];
  const STAGE_LABEL = {target:"Target",audit:"Audit",scan:"Scan",analysis:"Analysis",finding:"Finding",evidence:"Evidence",verification:"Verification",memory:"Memory",report:"Report"};

  let state = {
    route: "dashboard",
    scanId: null,
    scan: null,
    findings: [],
    coverage: null,
    memory: null,
    polls: null,
    clock: null,
    startedAt: null,
    endedAt: null,
    sortKey: "priority",
    sortDir: -1,
    playerIdx: 0,
    playerTimer: null,
    currentFinding: null,
    owner: false,
    meta: null,
    authSent: null,   // auth kind sent with the current scan (kind only — never the credentials)
  };

  /* ------------------------------- engines (finding check_type -> engine) */
  const ENGINE_LABEL = {light:"Built-in", nuclei:"nuclei", discovery:"Discovery", tech_cve:"CVE match", nmap:"nmap", aggressive:"Aggressive", sqlmap:"sqlmap"};
  function engineOf(f) {
    const ct = String((f && (f.check_type || (f.case_file||{}).check_type)) || "").toLowerCase();
    return ENGINE_LABEL[ct] && ct !== "light" ? ct : "light";
  }
  const DEMO_HOSTS = ["demo.testfire.net","testphp.vulnweb.com","public-firing-range.appspot.com","badssl.com","httpbin.org","example.com","scanme.nmap.org","juice-shop.herokuapp.com"];

  /* ------------------------------- routing */
  const CRUMBS = {overview:"Overview",audits:"Audits",dashboard:"Analytics",scan:"New Scan",session:"Live Session",findings:"Findings",coverage:"Coverage",memory:"Memory",ownership:"Domains",settings:"Settings"};
  function setRoute(name) {
    state.route = name;
    document.querySelectorAll(".view").forEach((v) => { v.hidden = v.dataset.view !== name; });
    document.querySelectorAll(".side-nav a").forEach((a) => { const on = a.dataset.route === name; a.classList.toggle("active", on); if (on) a.setAttribute("aria-current","page"); else a.removeAttribute("aria-current"); });
    $("crumb").textContent = t(CRUMBS[name] || name);
    location.hash = "#/" + name;
    if (name === "overview") refreshOverview();
    if (name === "audits") refreshAudits();
    if (name === "dashboard") refreshDashboard();
    if (name === "coverage") renderCoverage(state.coverage);
    if (name === "findings" || name === "coverage" || name === "memory") ensureScanForResults();
    closeNavDrawer();
  }
  function parseHash() {
    // Default landing: Overview (mission control). Never auto-open the last session.
    const m = (location.hash || "#/overview").match(/#\/?([\w-]+)/);
    const r = (m && m[1]) || "overview";
    setRoute(document.querySelector(`.view[data-view="${r}"]`) ? r : "overview");
  }
  window.addEventListener("hashchange", parseHash);

  /* ------------------------------- bridge for PENTRIX Copilot (read-only view of what the user is looking at) */
  window.PX_APP = {
    clientId: () => CLIENT_ID,
    context: () => ({
      page: state.route,
      scanId: (state.scan && state.scan.id) || state.viewScanId || state.scanId || null,
      findingId: (!$("drawer").hidden && state.currentFinding) ? state.currentFinding.id : null,
      findingTitle: (!$("drawer").hidden && state.currentFinding) ? state.currentFinding.title : null,
    }),
    openFinding: (id) => {
      const f = (state.findings || []).find((x) => String(x.id) === String(id));
      if (f) { openDrawer(f); return true; }
      return false;
    },
    openScan: (id) => { try { openPastScan(id); } catch (e) {} },
  };

  /* ------------------------------- helpers */
  async function api(path, opts) {
    opts = Object.assign({}, opts || {});
    opts.headers = Object.assign({}, opts.headers || {}, CLIENT_ID ? {"X-Pentrix-Client": CLIENT_ID} : {});
    let r;
    try { r = await fetch(API + path, opts); }
    catch (e) { throw new Error(t("Failed to fetch")); }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
      let d = j.detail || j.message || r.statusText;
      if (Array.isArray(d)) d = d.map(x => x.msg || JSON.stringify(x)).join("; ");
      throw new Error(t(String(d)));
    }
    return j;
  }
  const AR_MODE_FN = () => window.PX_I18N && window.PX_I18N.lang === "ar";
  const lblAr = (k) => t(/^[a-z]/.test(k) ? k.charAt(0).toUpperCase() + k.slice(1) : k);
  function animateCount(el, to) {
    const from = Number(el.textContent) || 0;
    const start = performance.now();
    const dur = 700;
    function frame(t) {
      const p = Math.min(1, (t - start) / dur);
      el.textContent = String(Math.round(from + (to - from) * (1 - Math.pow(1 - p, 3))));
      if (p < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  /* ------------------------------- charts (SVG) */
  function donut(el, counts) {
    const realTotal = Object.values(counts).reduce((a,b)=>a+b,0);
    const total = realTotal || 1;
    const colors = {critical:"#ff2d55",high:"#ff6b35",medium:"#ffc107",low:"#4fc3f7",info:"#90a4ae"};
    let a = -Math.PI/2, paths = [];
    const r=54, cx=70, cy=70;
    Object.entries(counts).forEach(([k,v]) => {
      if (!v) return;
      const ang = (v/total)*Math.PI*2;
      const x1=cx+r*Math.cos(a), y1=cy+r*Math.sin(a);
      a += ang;
      const x2=cx+r*Math.cos(a), y2=cy+r*Math.sin(a);
      const large = ang>Math.PI?1:0;
      paths.push(`<path d="M${cx},${cy} L${x1},${y1} A${r},${r} 0 ${large} 1 ${x2},${y2} Z" fill="${colors[k]||"#5b8cff"}"><title>${esc(AR_MODE_FN() ? lblAr(k) : k)}: ${v}</title></path>`);
    });
    el.innerHTML = `<svg viewBox="0 0 140 140" width="160" height="160">${paths.join("")}<circle cx="70" cy="70" r="30" fill="#0a1220"/><text x="70" y="74" text-anchor="middle" fill="#eaf0fa" font-size="16" font-weight="700">${realTotal}</text></svg>`;
  }
  function lineChart(el, points) {
    if (!points.length) { el.innerHTML = '<div class="empty">No session history yet</div>'; return; }
    const w=280,h=140,pad=20;
    const max = Math.max(...points.map(p=>p.y), 1);
    const step = (w-pad*2)/Math.max(points.length-1,1);
    const coords = points.map((p,i)=>[pad+i*step, h-pad-(p.y/max)*(h-pad*2)]);
    const poly = coords.map(([x,y])=>`${x},${y}`).join(" ");
    const dots = coords.map(([x,y],i)=>`<circle cx="${x}" cy="${y}" r="3.5" fill="#00e5a8"><title>${points[i].x}: ${points[i].y}</title></circle>`).join("");
    el.innerHTML = `<svg viewBox="0 0 ${w} ${h}" width="100%" height="160"><polyline fill="none" stroke="#5b8cff" stroke-width="2" points="${poly}"/>${dots}</svg>`;
  }
  function barChart(el, counts) {
    const keys = ["Pending","Testing","Tested-Safe","Tested-Vulnerable"];
    const max = Math.max(...keys.map(k=>counts[k]||0), 1);
    const bars = keys.map((k,i) => {
      const v = counts[k]||0;
      const h = Math.round((v/max)*100);
      return `<div style="flex:1;text-align:center"><div style="height:110px;display:flex;align-items:flex-end;justify-content:center"><div style="width:70%;height:${h}%;background:linear-gradient(180deg,#00e5a8,#5b8cff);border-radius:8px 8px 4px 4px" title="${k}: ${v}"></div></div><div class="small muted">${k.replace("Tested-","")}<br/><b style="color:var(--text)">${v}</b></div></div>`;
    }).join("");
    el.innerHTML = `<div style="display:flex;gap:.5rem;width:100%">${bars}</div>`;
  }

  /* ------------------------------- dashboard */
  async function refreshDashboard() {
    try {
      const scans = await api("/api/scans");
      // Dashboard preview only — does NOT restore into Live Session / Findings.
      let cov = {counts:{}, assets:[], total:0};
      const latest = scans[0];
      let findings = [];
      let risk = "—";
      if (latest) {
        const s = await api("/api/scan/" + latest.id);
        if (s.coverage) cov = s.coverage;
        findings = s.findings || [];
        risk = (s.summary||{}).risk_level || "—";
        if (["completed","stopped"].includes(s.status)) loadAIImpact(latest.id, $("dashAiImpact")); else if ($("dashAiImpact")) $("dashAiImpact").hidden = true;
      }
      $("kpiRisk").textContent = risk;
      animateCount($("kpiFindings"), findings.length);
      animateCount($("kpiConfirmed"), findings.filter(f=>f.verdict==="CONFIRMED").length);
      animateCount($("kpiAssets"), cov.total || 0);
      const counts = {critical:0,high:0,medium:0,low:0,info:0};
      findings.forEach(f => { const k=(f.severity||"info").toLowerCase(); if(counts[k]!=null) counts[k]++; });
      donut($("donut"), counts);
      const series = scans.slice(0,8).reverse().map((s)=>({x:s.id.slice(0,6), y:(s.summary||{}).findings_count || 0}));
      lineChart($("lineChart"), series);
      barChart($("barChart"), cov.counts || {});
      $("recentScans").innerHTML = scans.length ? `<div class="table-scroll"><table class="data"><thead><tr><th>ID</th><th>Target</th><th>Status</th><th>Mode</th><th></th></tr></thead><tbody>${
        scans.slice(0,50).map(s=>`<tr>
          <td><code>${esc(s.id)}</code></td>
          <td dir="ltr" data-no-i18n>${esc(s.target_url)}</td>
          <td>${esc(t(s.status || "—"))}</td>
          <td>${esc(t(((s.summary||{}).mode) || "—"))}${(s.summary||{}).autonomous ? ' <span title="Autonomous AI agent" aria-label="Autonomous AI agent">🤖</span>' : ""}</td>
          <td><button class="btn btn-ghost btn-sm" type="button" data-open-scan="${esc(s.id)}">${esc(t("Open"))}</button></td>
        </tr>`).join("")
      }</tbody></table></div>` : '<div class="empty" data-i18n-html="empty_scans">No scans yet — press <kbd>N</kbd> to start.</div>';
    } catch (e) { console.warn(e); }
  }

  /* ------------------------------- overview (mission control) + audits */
  const isNarrow = () => window.matchMedia("(max-width: 980px)").matches;
  function closeNavDrawer() {
    if (isNarrow()) { $("sidebar").classList.add("collapsed"); const b=$("menuBtn"); if (b) b.setAttribute("aria-expanded","false"); const bd=$("navBackdrop"); if (bd) bd.hidden = true; }
  }
  function toggleNavDrawer() {
    const sb = $("sidebar"); const open = sb.classList.contains("collapsed");
    sb.classList.toggle("collapsed", !open);
    $("menuBtn").setAttribute("aria-expanded", open ? "true" : "false");
    if ($("navBackdrop")) $("navBackdrop").hidden = !open;
  }
  function relTime(iso) {
    const ms = Date.now() - new Date(iso).getTime();
    if (!isFinite(ms)) return "—";
    const m = Math.max(0, Math.floor(ms / 60000));
    if (m < 1) return t("just now");
    if (m < 60) return tf("{0} min ago", m);
    const h = Math.floor(m / 60);
    if (h < 24) return tf("{0} h ago", h);
    return tf("{0} d ago", Math.floor(h / 24));
  }
  function statusBadge(st) {
    const cls = {running:"run",queued:"run",completed:"ok",stopped:"warn",failed:"bad",interrupted:"warn"}[st] || "warn";
    return `<span class="st-badge st-${cls}">${esc(t(st || "—"))}</span>`;
  }
  function riskTag(s) {
    const lvl = String(s.risk_level_en || s.risk_level || "").toLowerCase();
    if (!lvl || s.status !== "completed") return `<span class="risk-tag risk-none">—</span>`;
    return `<span class="risk-tag risk-${esc(lvl)}">${esc(t(lvl.charAt(0).toUpperCase() + lvl.slice(1)))}</span>`;
  }
  function auditRow(s) {
    const mode = s.mode ? `<span class="mode-tag mode-${esc(s.mode)}">${esc(t(MODE_LABEL[s.mode] || s.mode))}${s.autonomous ? " · AI" : ""}</span>` : "";
    return `<button type="button" class="audit-row" data-open-scan="${esc(s.id)}">
      <span class="ar-target"><span dir="ltr" data-no-i18n>${esc(s.target_url)}</span>${mode}</span>
      <span class="ar-status">${statusBadge(s.status)}</span>
      <span class="ar-risk">${riskTag(s)}</span>
      <span class="ar-find"><b>${esc(s.findings == null ? "—" : s.findings)}</b><em class="ar-lbl"> ${esc(t("Findings"))}</em></span>
      <span class="ar-when" title="${esc(s.created_at)}">${esc(relTime(s.created_at))}</span>
    </button>`;
  }
  function auditHead() {
    return `<div class="audit-head"><span>${esc(t("Target"))}</span><span>${esc(t("Status"))}</span><span>${esc(t("Risk"))}</span><span>${esc(t("Findings"))}</span><span>${esc(t("Started"))}</span></div>`;
  }
  function renderOverview(o) {
    if (!o || !$("mcActive")) return;
    const f = o.findings || {}, sev = f.severity || {};
    $("mcActive").textContent = o.active || 0;
    $("mcActiveHint").textContent = tf("{0} queued", o.queued || 0);
    $("mcOpen").textContent = f.open || 0;
    $("mcOpenHint").textContent = tf("{0} from scans this week", f.open_week || 0);
    $("mcCH").textContent = f.critical_high || 0;
    $("mcCHHint").textContent = tf("{0} need triage", f.critical_high_open || 0);
    $("mcMonth").textContent = o.scans_month || 0;
    $("mcMonthHint").textContent = tf("{0} scans in total", o.scans_total || 0);
    const rec = o.recent || [];
    $("mcRecent").innerHTML = rec.length ? auditHead() + rec.slice(0, 6).map(auditRow).join("")
      : `<div class="empty mc-empty"><b>${esc(t("No audits yet"))}</b><span>${esc(t("Run your first scan and live numbers will appear here."))}</span><a class="btn btn-primary btn-sm" href="#/scan">${esc(t("New Scan"))}</a></div>`;
    const rows = [["critical","Critical"],["high","High"],["medium","Medium"],["low","Low"]];
    const max = Math.max(1, ...rows.map(r => sev[r[0]] || 0));
    $("mcSev").innerHTML = rows.map(([k, lbl]) => `<div class="sev-row"><span class="sev-name">${esc(t(lbl))}</span><span class="sev-track"><i class="sev-fill sev-${k}" style="width:${Math.round(((sev[k]||0)/max)*100)}%"></i></span><b class="sev-n">${sev[k] || 0}</b></div>`).join("");
    $("mcSevNote").textContent = (f.open ? tf("{0} informational not shown", sev.info || 0) + " · " : "") + tf("Latest scan of each target ({0} targets)", o.targets || 0);
    if (!f.open) $("mcSevNote").textContent = o.scans_total ? t("No open findings in the latest scans.") : t("Severity counts appear after your first scan.");
    state.overview = o;
  }
  async function refreshOverview() {
    try { renderOverview(await api("/api/overview")); } catch (e) { console.warn(e); }
    if ($("wsName")) $("wsName").textContent = t(state.owner ? "Owner workspace" : "Guest workspace");
  }
  async function refreshAudits() {
    try {
      const scans = await api("/api/scans");
      state.auditsData = scans.map(s => { const m = s.summary || {}; return {id:s.id, target_url:s.target_url, status:s.status, created_at:s.created_at,
        findings:m.findings_count, mode:m.mode, autonomous:!!m.autonomous, risk_level:m.risk_level, risk_level_en:m.risk_level_en}; });
      renderAudits();
    } catch (e) { console.warn(e); }
  }
  function renderAudits() {
    const a = state.auditsData; if (!a || !$("auditsAll")) return;
    $("auditsAll").innerHTML = a.length ? auditHead() + a.map(auditRow).join("")
      : `<div class="empty mc-empty"><b>${esc(t("No audits yet"))}</b><span>${esc(t("Run your first scan and live numbers will appear here."))}</span><a class="btn btn-primary btn-sm" href="#/scan">${esc(t("New Scan"))}</a></div>`;
  }

  /* ------------------------------- results scope: which scan the Findings / Coverage views show */
  async function ensureScanForResults() {
    if (state.scanId || state.viewScanId) { renderScopeBars(); return; }
    try {
      const scans = await api("/api/scans");
      state.scopeList = scans.filter(s => s.status === "completed").slice(0, 20);
      if (state.scopeList.length) await loadScanQuiet(state.scopeList[0].id);
      else renderScopeBars();
    } catch (e) { console.warn(e); }
  }
  async function loadScanQuiet(id) {
    const data = await api("/api/scan/" + encodeURIComponent(id));
    state.viewScanId = id;
    state.scan = data; state.findings = data.findings || []; state.memory = data.memory; state.coverage = data.coverage;
    renderFindingsTable(); renderCoverage(data.coverage); renderMemory(data.memory);
    renderScopeBars();
  }
  function renderScopeBars() {
    const d = state.scan;
    const list = state.scopeList || [];
    document.querySelectorAll("[data-scope-bar]").forEach((bar) => {
      if (!d) { bar.innerHTML = `<span class="muted">${esc(t("No completed scans yet."))}</span> <a href="#/scan">${esc(t("Start a scan"))}</a>`; return; }
      const opts = list.length > 1 ? `<select class="scope-select" aria-label="${esc(t("Choose a scan"))}">${list.map(s =>
        `<option value="${esc(s.id)}"${s.id === d.id ? " selected" : ""}>${esc(s.target_url)} · ${esc(relTime(s.created_at))}</option>`).join("")}</select>` : "";
      bar.innerHTML = `<span class="scope-label">${esc(t("Showing results of"))}</span>
        <span class="scope-target" dir="ltr" data-no-i18n>${esc(d.target_url)}</span>
        <span class="muted small">${esc(relTime(d.created_at))}</span>${opts}
        <button type="button" class="btn btn-ghost btn-sm" data-open-scan="${esc(d.id)}">${esc(t("Open session"))}</button>`;
      const sel = bar.querySelector(".scope-select");
      if (sel) sel.onchange = () => { state.scanId = null; loadScanQuiet(sel.value).catch(e => toast(e.message)); };
    });
  }

  async function openPastScan(id) {
    if (!id) return;
    try {
      resetSession();
      state.scanId = id;
      setRoute("session");
      $("stopBtn").hidden = true;
      $("newScanBtn").hidden = false;
      await pollScan(id);
      const data = state.scan || {};
      const running = ["queued","running"].includes(data.status);
      if (running) {
        $("stopBtn").hidden = false;
        $("newScanBtn").hidden = true;
        if (state.polls) clearInterval(state.polls);
        if (state.clock) clearInterval(state.clock);
        state.startedAt = new Date(data.created_at).getTime();
        state.polls = setInterval(()=>pollScan(id), 1000);
        state.clock = setInterval(tickClock, 500);
      }
      toast(tf("Opened previous scan: {0}", id));
    } catch (e) { toast(String(e.message||e)); }
  }

  /* ------------------------------- pipeline / session */
  function renderPipeline(stages) {
    const by={}; (stages||[]).forEach(s=>by[s.key]=s);
    $("pipeline").innerHTML = STAGE_ORDER.map((k,i)=>{
      const s=by[k]||{state:"pending",detail:""};
      const mark=s.state==="done"?"✓":s.state==="error"?"!":String(i+1);
      return `<li class="node ${s.state}"><div class="dot">${mark}</div><div class="name">${STAGE_LABEL[k]}</div><div class="sub">${esc(s.state==="pending"?"":s.detail||"")}</div></li>`;
    }).join("");
  }
  function tickClock() {
    if (!state.startedAt) return;
    const end = state.endedAt || Date.now();
    const sec = Math.max(0, Math.floor((end-state.startedAt)/1000));
    $("sessionElapsed").textContent = String(Math.floor(sec/60)).padStart(2,"0")+":"+String(sec%60).padStart(2,"0");
  }
  // In the Arabic UI, swap the agent's English free-text reasoning in the live log for the Arabic text the
  // planner produced (same round, from summary.ai_agent); the fixed prefix is then translated by i18n-dyn.
  function agentLogAr(logs, summary) {
    const its = (((summary || {}).ai_agent || {}).iterations) || [];
    if (I18N.lang !== "ar" || !its.length) return logs || [];
    const byN = {}; its.forEach(it => { byN[it.n] = it; });
    let cur = null;
    return (logs || []).map(l => {
      const m = l.message || "";
      let mm = m.match(/^\[agent\] Plan (\d+)\/(\d+): /);
      if (mm) {
        cur = byN[+mm[1]] || null;
        if (cur && cur.thought_ar) return Object.assign({}, l, { message: `[agent] Plan ${mm[1]}/${mm[2]}: ${cur.thought_ar}` });
        return l;
      }
      if (/^\[agent\] Hypotheses: /.test(m) && cur && (cur.hypotheses_ar || []).length)
        return Object.assign({}, l, { message: `[agent] Hypotheses: ${cur.hypotheses_ar.join(" | ")}` });
      return l;
    });
  }

  function renderLogs(logs, summary) {
    const box=$("logBox");
    const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 24;
    state.logsData = { logs: logs || [], summary: summary || null };
    box.innerHTML = agentLogAr(logs, summary).map(l=>`<div class="log-line ${l.level||""}">[${esc(l.level)}] ${esc(l.message)}</div>`).join("");
    if (atBottom) box.scrollTop = box.scrollHeight;
  }

  // ---- Phase 3: autonomous AI agent panel (plan / reasoning / actions) ----
  function renderAgent(data) {
    const el = $("agentPanel"); if (!el) return;
    state.agentData = data || null;
    const s = (data && data.summary) || {};
    const tr = s.ai_agent;
    const agentLogs = (data && data.logs || []).filter(l => /^\[agent\]/.test(l.message || ""));
    if (!tr && !agentLogs.length) { el.hidden = true; el.innerHTML = ""; return; }
    const ar = I18N.lang === "ar";
    let h = `<div class="panel-head"><h3><span aria-hidden="true">🤖</span> ${esc(t("Autonomous AI agent — plan & reasoning"))}</h3>`;
    if (tr && tr.model) h += `<span class="pill" data-no-i18n>${esc(tr.model)}</span>`;
    h += `</div>`;
    if (tr) {
      const caps = tr.caps || {};
      const st = tr.status === "running" ? `<span class="chip">${esc(t("Agent running…"))}</span>`
        : tr.fallback ? `<span class="chip chip-warn">${esc(tf("Fell back to the normal scan ({0})", tr.fallback))}</span>`
        : `<span class="chip chip-ok">${esc(t("Agent completed"))}</span>`;
      h += `<div class="chips">${st}`
        + `<span class="chip">${esc(tf("Planning rounds: {0}/{1}", (tr.iterations || []).length, caps.iterations || "?"))}</span>`
        + `<span class="chip">${esc(tf("AI calls: {0}/{1}", tr.ai_calls || 0, caps.ai_calls || "?"))}</span>`
        + (tr.requests != null ? `<span class="chip">${esc(tf("HTTP requests: {0}", tr.requests))}</span>` : "")
        + `<span class="chip">${esc(tf("Findings from agent actions: {0}", tr.findings_by_agent || 0))}</span></div>`;
      const its = tr.iterations || [];
      if (its.length) {
        h += `<ol class="agent-steps">` + its.map(it => {
          const th = (ar ? (it.thought_ar || it.thought_en) : (it.thought_en || it.thought_ar)) || "";
          const acts = (it.actions || []).map(a => {
            let lbl = a.type === "run_check" ? tf("Run check: {0}", a.check)
              : a.type === "probe_paths" ? tf("Probe {0} targeted path(s)", (a.paths || []).length)
              : a.type === "probe_params" ? tf("Targeted {0} on {1} URL(s)", (a.checks || []).join(" + "), (a.urls || []).length) : a.type;
            const tip = a.paths ? a.paths.join(", ") : a.urls ? a.urls.join(", ") : "";
            return `<span class="chip${a.new ? " chip-hit" : ""}" title="${esc(tip)}">${esc(lbl)}${a.new ? " · +" + esc(a.new) : ""}</span>`;
          }).join("");
          const hl = (ar && (it.hypotheses_ar || []).length) ? it.hypotheses_ar : (it.hypotheses || []);
          const hyp = hl.length ? `<div class="muted small agent-hyp" data-no-i18n>${esc(t("Hypotheses") + ": " + hl.join(" · "))}</div>` : "";
          return `<li><div class="agent-th"><b>${esc(tf("Round {0}", it.n))}</b> <span data-no-i18n${ar && it.thought_ar ? ' dir="rtl"' : ""}>${esc(th)}</span></div>${hyp}<div class="chips">${acts || `<span class="chip">${esc(t("No action"))}</span>`}</div></li>`;
        }).join("") + `</ol>`;
      }
      const sw = tr.checks_by_sweep || [];
      if (sw.length) h += `<p class="muted small">${esc(tf("Baseline coverage sweep (never below the normal scan): {0}", sw.join(", ")))}</p>`;
    } else {
      h += `<div class="agent-live">` + agentLogs.slice(-6).map(l => `<div class="log-line ${esc(l.level || "")}">${esc(l.message)}</div>`).join("") + `</div>`;
    }
    el.innerHTML = h; el.hidden = false;
  }
  function renderSessionChips(data) {
    const s = (data && data.summary) || {};
    const box = $("sessionChips"); if (!box) return;
    let h = "";
    const mode = s.mode || state.modeSent;
    if (mode) h += `<span class="chip chip-mode-${esc(mode)}">${esc(tf("Mode: {0}", t(MODE_LABEL[mode] || mode)))}</span>`;
    const done = data && ["completed","failed","stopped","error"].includes(data.status);
    if (s.autonomous || (state.agentSent && !done)) h += `<span class="chip chip-agent"><span aria-hidden="true">🤖</span> ${esc(t("Autonomous AI agent"))}</span>`;
    if (s.authenticated) {
      h += `<span class="chip chip-auth">${esc(tf("🔐 Authenticated session active ({0})", t(AUTH_LABEL[s.auth_kind] || s.auth_kind || "")))}</span>`;
    } else if (state.authSent && !(done && s.mode)) {
      h += `<span class="chip">${esc(tf("🔐 Authenticated session requested ({0})", t(AUTH_LABEL[state.authSent] || state.authSent)))}</span>`;
    } else if (state.authSent && done && s.mode) {
      h += `<span class="chip chip-warn">${esc(t("⚠ Authenticated session was not applied — check the operations log"))}</span>`;
    }
    box.innerHTML = h;
  }
  const MODE_LABEL = {light:"Light", deep:"Deep", aggressive:"Aggressive"};
  const AUTH_LABEL = {cookies:"Cookies", session:"Cookies / headers", raw:"Cookies / headers", bearer:"Bearer token", headers:"Custom headers", form:"Form login"};

  function renderSummary(data) {
    const s=data.summary||{};
    renderSessionChips(data);
    const ar = I18N.lang === "ar";
    const text = (ar ? (s.summary_ar || s.summary_en) : (s.summary_en || s.summary_ar)) || s.executive_summary;
    if (!text) { $("summaryBox").innerHTML='<p class="muted">Summary appears when the scan finishes.</p>'; return; }
    const isAr = text === s.summary_ar;
    const v=s.verification||{};
    const gen = s.summary_generated_by;
    const genBadge = gen ? `<span class="chip chip-gen">${esc(gen === "ai" ? t("AI-generated summary") : t("Template summary"))}</span>` : "";
    $("summaryBox").innerHTML = `<div class="exec-sum" data-no-i18n ${isAr ? 'dir="rtl" lang="ar"' : 'dir="ltr" lang="en"'}>${esc(text)}</div><div class="chips">
      ${genBadge}
      <span class="chip">${esc(tf("Risk: {0} ({1}/100)", t(s.risk_level), s.risk_score))}</span>
      <span class="chip">${esc(tf("Top CVSS: {0}", s.top_cvss))}</span>
      <span class="chip">${esc(tf("✔ {0} confirmed", v.confirmed||0))}</span>
      <span class="chip">${esc(tf("◌ {0} unverified", v.unverified||0))}</span>
    </div>` + renderEngineCounts(s) + renderDeep(s) + renderPortscan(s);
  }
  function renderEngineCounts(s) {
    const d = s.deep;
    if (!d) return "";
    const chips = [];
    const add = (n, tpl, cls) => { if (n != null) chips.push(`<span class="chip${cls?" "+cls:""}">${esc(tf(tpl, n))}</span>`); };
    add(d.light, "Built-in: {0}");
    if (d.nuclei_primary != null || d.nuclei_extra != null) add((d.nuclei_primary||0) + (d.nuclei_extra||0), "nuclei: {0}");
    add(d.discovery, "Discovery: {0}");
    add(d.tech_cve, "CVE match: {0}");
    add(d.katana_urls, "katana URLs: {0}");
    add(d.nmap_ports, "Open ports (nmap): {0}");
    add(d.aggressive, "Aggressive: {0}", "chip-kev");
    add(d.sqlmap, "sqlmap: {0}", "chip-kev");
    add(d.deep_seconds, "Deep engines time: {0}s");
    return `<h4 class="deep-h">${esc(t("Engine results"))}</h4><div class="chips">${chips.join("")}</div>`;
  }
  function renderPortscan(s) {
    const ps = s.portscan;
    if (!ps) return "";
    const rows = [];
    (ps.hosts || []).forEach(h => (h.ports || []).forEach(p => rows.push(
      `<tr><td dir="ltr" data-no-i18n><code>${esc(h.host)}</code>${h.ip && h.ip !== h.host ? ` <span class="muted small">${esc(h.ip)}</span>` : ""}</td><td dir="ltr" data-no-i18n>${esc(p.port)}/${esc(p.proto||"tcp")}</td><td data-no-i18n>${esc(p.service||"—")}</td><td data-no-i18n>${esc([p.product, p.version, p.extrainfo].filter(Boolean).join(" ") || "—")}</td></tr>`)));
    let h = `<h4 class="deep-h">${esc(t("Open ports & services (nmap)"))}</h4><p class="muted small">${esc(tf("{0} open port(s)", ps.open_count || 0))}</p>`;
    if (rows.length) h += `<div class="table-wrap"><table class="data compact"><thead><tr><th>${esc(t("Host"))}</th><th>${esc(t("Port"))}</th><th>${esc(t("Service"))}</th><th>${esc(t("Product / version"))}</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
    return h;
  }
  function renderDeep(s) {
    let h = "";
    const techs = s.technologies || [];
    if (techs.length) {
      h += `<h4 class="deep-h">${esc(t("Technologies"))}</h4><div class="chips">` + techs.map(x =>
        `<span class="chip${x.kev_count?" chip-kev":x.cve_count?" chip-cve":""}" title="${esc((x.sources||[]).join(", "))}">${esc(x.name)}${x.version?" "+esc(x.version):""}${x.cve_count?" · "+esc(tf("{0} CVEs", x.cve_count)):""}${x.kev_count?" · KEV":""}</span>`
      ).join("") + `</div>`;
      const cves = techs.flatMap(x => (x.top_cves||[]).map(c => ({...c, tech: x.name + (x.version?" "+x.version:"")})));
      if (cves.length) h += `<ul class="asset-list">` + cves.slice(0, 12).map(c =>
        `<li><a href="https://nvd.nist.gov/vuln/detail/${esc(c.id)}" target="_blank" rel="noopener"><code>${esc(c.id)}</code></a> <span class="muted small">${esc(c.tech)} · CVSS ${esc(c.score ?? "—")}${c.kev?" · CISA KEV":""}${c.confirmed?" · "+esc(t("confirmed by nuclei")):" · "+esc(t("potential (version-based)"))}</span></li>`
      ).join("") + `</ul>`;
    } else if (s.technologies) {
      h += `<h4 class="deep-h">${esc(t("Technologies"))}</h4><p class="muted small">${esc(t("No technologies identified."))}</p>`;
    }
    const d = s.discovery;
    if (d) {
      const hosts = (d.hosts || []).filter(x => !x.primary), paths = d.paths || [];
      h += `<h4 class="deep-h">${esc(t("Discovered assets"))}</h4><p class="muted small">${esc(tf("Scope *.{0} · {1} names from passive sources · {2} live subdomains · {3} paths", d.base_domain || "—", d.subdomains_found || 0, hosts.length, paths.length))}${d.wildcard ? " · " + esc(t("wildcard DNS detected")) : ""}</p>`;
      if (hosts.length) h += `<ul class="asset-list">` + hosts.map(x =>
        `<li><code>${esc(x.url)}</code> <span class="chip">HTTP ${esc(x.status)}</span> <span class="muted small">${esc(x.title || "")}${(x.tech||[]).length ? " · " + esc(x.tech.join(", ")) : ""}</span></li>`).join("") + `</ul>`;
      if (paths.length) h += `<ul class="asset-list">` + paths.map(p =>
        `<li><code>${esc(p.path)}</code> <span class="chip">HTTP ${esc(p.status)}</span> <span class="chip sev-chip-${esc(p.severity)}">${esc(t(p.severity))}</span></li>`).join("") + `</ul>`;
    }
    return h;
  }
  function renderAttackChips(classes) {
    $("attackChips").innerHTML = (classes||[]).map(c=>`<span class="chip">${esc(c)}</span>`).join("") || '<span class="muted small">Attack classes appear during the scan</span>';
  }

  async function pollScan(id) {
    try {
      const data = await api("/api/scan/"+id);
      state.scan = data; state.findings = data.findings||[]; state.memory=data.memory; state.coverage=data.coverage;
      $("progressWrap").hidden=false;
      $("progressBar").style.width = `${data.progress||0}%`;
      $("stageText").textContent = tf("Stage: {0} · {1} · {2}%", t(STAGE_LABEL[data.current_stage]||data.current_stage), t(data.status), data.progress||0);
      $("scanIdPill").textContent = id;
      $("sessionMeta").textContent = tf("{0} · {1}session {2}", data.target_url, data.is_demo?t("Demo target · "):"", id);
      $("sessionStatus").textContent = data.status;
      if (!state.startedAt) state.startedAt = new Date(data.created_at).getTime();
      renderPipeline(data.stages);
      renderLogs(data.logs, data.summary);
      renderAgent(data);
      renderSummary(data);
      renderAttackChips(data.attack_classes);
      renderMemory(data.memory);
      renderFindingsTable();
      renderCoverage(data.coverage);
      renderScopeBars();
      const terminal = ["completed","failed","stopped","error"].includes(data.status);
      $("liveDot").classList.toggle("on", !terminal);
      $("stopBtn").hidden = terminal;
      $("newScanBtn").hidden = !terminal;
      if (terminal) {
        state.endedAt = new Date(data.updated_at).getTime();
        tickClock();
        clearInterval(state.polls); state.polls=null;
        clearInterval(state.clock); state.clock=null;
        $("startBtn").disabled=false;
        toast(data.status==="completed"?t("Scan completed"): data.status==="stopped"?t("Scan stopped"):tf("Scan failed: {0}", t(data.error||"")));
        if (["completed","stopped"].includes(data.status)) loadAIImpact(id, $("aiImpactPanel"));
        if (data.status==="completed") {
          $("openHtmlReport").hidden=false; $("openHtmlReport").href=`/api/report/${id}?format=html`;
          $("openMdReport").hidden=false; $("openMdReport").href=`/api/report/${id}?format=md`;
          $("openJsonReport").hidden=false; $("openJsonReport").href=`/api/report/${id}?format=json`;
          $("dlHtmlReport").hidden=false; $("dlHtmlReport").href=`/api/report/${id}?format=download-html`;
          $("dlPdfReport").hidden=false; $("dlPdfReport").href=`/api/report/${id}?format=pdf`;
          $("cmpScanBtn").hidden=false; $("cmpScanBtn").onclick=()=>loadScanDiff(id);
        }
        $("delScanBtn").hidden=false; $("delScanBtn").onclick=()=>deleteScan(id);
      }
    } catch(e){ console.error(e); }
  }

  /* ------------------------------- Scan comparison and deletion */
  async function loadScanDiff(id) {
    const box = $("diffPanel");
    box.hidden = false;
    box.innerHTML = `<p class="muted">${esc(t("Comparing with the previous scan of this target…"))}</p>`;
    try {
      const d = await api("/api/scan/" + encodeURIComponent(id) + "/diff");
      const n = d.counts || {};
      const list = (items) => items.length ? `<ul class="diff-list">${items.map(f =>
        `<li><span class="sev-dot sev-${esc(f.severity)}"></span>${esc(t(f.title || ""))}</li>`).join("")}</ul>` : `<p class="muted small">${esc(t("None"))}</p>`;
      box.innerHTML = `
        <div class="diff-head"><h3>${esc(t("What changed since the previous scan"))}</h3>
          <span class="muted small">${esc(tf("Baseline {0}", d.baseline_id))}</span></div>
        <div class="diff-cols">
          <div class="diff-col ok"><b>${n.fixed||0}</b><span>${esc(t("Fixed"))}</span>${list(d.fixed||[])}</div>
          <div class="diff-col bad"><b>${n.new||0}</b><span>${esc(t("New"))}</span>${list(d.new||[])}</div>
          <div class="diff-col"><b>${n.still_open||0}</b><span>${esc(t("Still open"))}</span>${list(d.still_open||[])}</div>
        </div>`;
    } catch (e) {
      box.innerHTML = `<p class="muted">${esc(e.message)}</p>`;
    }
  }

  async function deleteScan(id) {
    if (!window.confirm(t("Delete this scan, its findings and its evidence permanently?"))) return;
    try {
      await api("/api/scan/" + encodeURIComponent(id), { method: "DELETE" });
      toast(t("Scan deleted"));
      location.hash = "#/overview";
      setTimeout(() => location.reload(), 400);
    } catch (e) { toast(e.message); }
  }

  /* ------------------------------- Before / After AI panel (derived from the stored scan) */
  const AI_REASON = {no_key:"no API key", disabled:"disabled", payment_402:"no credit", quota:"no credit", auth_401:"invalid key",
    rate_limited_429:"rate limited", timeout:"timeout", bad_response:"bad AI response", error:"error", circuit_open:"temporarily paused"};
  async function loadAIImpact(id, el) {
    const riskEl = el === $("aiImpactPanel") ? $("riskPanel") : $("dashRiskPanel");
    try {
      const d = await api("/api/scan/" + id + "/ai-impact");
      if (el === $("aiImpactPanel")) state.aiImpact = d;
      renderAIImpact(el, d);
      renderRisk(riskEl, d && d.risk, id);
    } catch (e) { if (el) el.hidden = true; if (riskEl) riskEl.hidden = true; }
  }

  /* ------------------------------- Project Risk Score (confirmed issues only) */
  const RISK_COLOR = {A:"#05a06a", B:"#3b82f6", C:"#f59e0b", D:"#ff6b35", F:"#ff2d55"};
  const SEV_RANK = {critical:0, high:1, medium:2, low:3, info:4};
  function renderRisk(el, r, scanId) {
    if (!el) return;
    if (!r || typeof r.score !== "number") { el.hidden = true; el.innerHTML = ""; return; }
    const grade = RISK_COLOR[r.grade] ? r.grade : "A";
    const col = RISK_COLOR[grade];
    const ar = I18N.lang === "ar";
    const label = ar ? (r.label_ar || r.label_en) : (r.label_en || r.label_ar);
    const bs = r.by_severity || {};
    const sevChips = ["critical","high","medium","low","info"].filter(k => bs[k]).map(k =>
      `<span class="chip sev-chip-${k}">${esc(t(k))}: ${bs[k]}</span>`).join("");
    const pdf = scanId ? `<a class="btn btn-primary pdf-cta" href="/api/report/${esc(scanId)}?format=pdf" download><span aria-hidden="true">⬇</span> ${esc(t("Download PDF report"))}</a>` : "";
    let h = `<div class="panel-head"><h3>${esc(t("Project Risk Score"))}</h3>${pdf}</div>`;
    h += `<div class="risk-main">
      <div class="risk-grade" style="background:${col}">${esc(grade)}</div>
      <div class="risk-score"><b style="color:${col}" data-no-i18n>${esc(r.score)}<small>/100</small></b><span>${esc(label)}</span></div>
    </div>`;
    if (r.no_issues) {
      h += `<p class="risk-clean">✔ ${esc(t("No issues found — low risk"))}</p>`;
    } else {
      h += `<div class="chips">${sevChips}</div>`;
      const pr = (r.priorities || []).slice(0, 5);
      if (pr.length) h += `<div class="risk-prio-h">${esc(t("Top priorities (highest severity first)"))}</div><ol class="risk-prio">` + pr.map(p =>
        `<li><span class="badge ${esc(p.severity)}">${esc(t(p.severity))}</span> <span>${esc(t(p.title))}</span> <small class="muted rp-cvss" data-no-i18n>CVSS ${esc(p.cvss)}</small></li>`).join("") + `</ol>`;
    }
    const fp = r.excluded_ai_false_positive ? " · " + tf("{0} AI-flagged false positive(s) excluded", r.excluded_ai_false_positive) : "";
    h += `<p class="muted small risk-formula" title="${esc(AR_MODE_FN() ? t("Score = 10 × worst CVSS + up to 20 for the other issues (diminishing)") : (r.formula || ""))}">${esc(t("Based on confirmed findings only") + fp)} · ${esc(t("Score = 10 × worst CVSS + up to 20 for the other issues (diminishing)"))}</p>`;
    el.innerHTML = h; el.hidden = false;
  }
  function renderAIImpact(el, d) {
    if (!el) return;
    if (!d || d.state === "error" || !d.raw) { el.hidden = true; el.innerHTML = ""; return; }
    const n = (b) => (b && b.findings) || 0, g = (b) => (b && b.groups) || 0;
    const tile = (num, label, sub, cls) => `<div class="aii-tile${cls?" "+cls:""}"><b data-no-i18n>${esc(num)}</b><span>${esc(t(label))}</span>${sub?`<small>${esc(sub)}</small>`:""}</div>`;
    const sub = (b) => tf("{0} issue(s)", g(b));
    let h = `<div class="panel-head"><h3>${esc(t("Before / After AI"))}</h3>${d.model?`<span class="pill" data-no-i18n dir="ltr">${esc(d.model)}</span>`:""}</div>`;
    h += `<div class="aii-row">
      <div class="aii-side"><div class="aii-cap">${esc(t("Before AI"))}</div>
        ${tile(n(d.raw), "Raw findings (plain scanner)", sub(d.raw))}
        ${tile(n(d.confirmed), "Confirmed by live replay", sub(d.confirmed))}
      </div>
      <div class="aii-arrow" aria-hidden="true">➜</div>
      <div class="aii-side aii-after"><div class="aii-cap">${esc(t("After AI"))}</div>`;
    if (d.ai_ran) {
      h += tile(n(d.ai_reviewed), "Reviewed by AI", tf("of {0} confirmed important", n(d.important)))
        + tile(n(d.ai_false_positive), "AI false positives removed", sub(d.ai_false_positive), "aii-fp")
        + tile(n(d.ai_true_positive), "Real vulnerabilities confirmed by AI", sub(d.ai_true_positive), "aii-tp")
        + tile(n(d.remediation), "AI remediation suggested", sub(d.remediation))
        + tile(n(d.poc), "Safe PoCs generated", sub(d.poc));
    } else {
      h += tile(n(d.important), "Confirmed important findings", sub(d.important));
    }
    h += `</div></div>`;
    if (d.ai_ran) {
      h += `<div class="aii-head">${esc(tf("PENTRIX cut noise by {0}%: {1} raw findings → {2} actionable", d.noise_reduction_pct || 0, n(d.raw), n(d.actionable)))}</div>`;
      h += `<div class="chips"><span class="chip chip-fp">${esc(tf("Removed {0} false positive(s)", g(d.ai_false_positive)))}</span>`
        + `<span class="chip chip-tp">${esc(tf("Confirmed {0} real vulnerabilit(ies)", g(d.ai_true_positive)))}</span>`
        + `<span class="chip">${esc(tf("Suggested {0} fix(es)", g(d.remediation)))}</span></div>`;
    } else {
      const why = d.state === "no_findings" ? t("No findings in this scan.")
        : d.state === "nothing_eligible" ? t("No confirmed important findings — nothing for the AI layer to review.")
        : tf("AI layer did not run for this scan ({0}) — showing live-replay verified results only.", t(AI_REASON[d.ai_verification_reason] || d.ai_verification_reason || "unavailable"));
      h += `<p class="muted small aii-note">${esc(why)}</p>`;
    }
    el.innerHTML = h; el.hidden = false;
  }

  /* ------------------------------- findings table + drawer */
  function filteredFindings() {
    const q = ($("globalSearch").value||"").toLowerCase();
    const sev = $("sevFilter").value;
    const ver = $("verdictFilter").value;
    const st = $("stateFilter").value;
    const eng = $("engineFilter").value;
    let rows = [...(state.findings||[])];
    if (sev) rows = rows.filter(f=>(f.severity||"").toLowerCase()===sev);
    if (ver) rows = rows.filter(f=>(f.verdict||"")===ver);
    if (st) rows = rows.filter(f=>(f.remediation_state||"Open")===st);
    if (eng) rows = rows.filter(f=>engineOf(f)===eng);
    if (q) rows = rows.filter(f => (f.title||"").toLowerCase().includes(q) || (f.url||"").toLowerCase().includes(q) || (f.cwe||"").toLowerCase().includes(q));
    const k = state.sortKey, dir = state.sortDir;
    rows.sort((a,b)=>{
      if (k==="priority") {
        const ra = SEV_RANK[(a.severity||"info").toLowerCase()] ?? 9, rb = SEV_RANK[(b.severity||"info").toLowerCase()] ?? 9;
        if (ra !== rb) return (ra - rb) * -dir;
        return ((b.cvss_score||0) - (a.cvss_score||0)) * -dir;
      }
      let av = k==="engine" ? engineOf(a) : a[k], bv = k==="engine" ? engineOf(b) : b[k];
      if (k==="cvss_score"){ av=av||0; bv=bv||0; }
      if (av==bv) return 0;
      return av>bv?dir:-dir;
    });
    return rows;
  }
  function engineBadge(f) {
    const e = engineOf(f);
    return `<span class="eng eng-${e}">${esc(t(ENGINE_LABEL[e]))}</span>`;
  }
  function renderEngineEvidence(f) {
    const cf = f.case_file || {}, e = engineOf(f), pr = cf.probe || {};
    const row = (k, v) => (v == null || v === "" || (Array.isArray(v) && !v.length)) ? "" :
      `<dt>${esc(t(k))}</dt><dd dir="ltr" data-no-i18n><code>${esc(Array.isArray(v) ? v.join(", ") : (typeof v === "object" ? JSON.stringify(v) : v))}</code></dd>`;
    const ev = f.evidence ? `<pre data-no-i18n>${esc(String(f.evidence).slice(0, 4000))}</pre>` : "";
    const rp = cf.replay || {};
    const replayRow = rp.executed != null ? row("Replay", (rp.matched ? "matched" : "not reproduced") + (rp.status != null ? " · HTTP " + rp.status : "")) : "";
    if (e === "aggressive") {
      return `<h5>${esc(t("Active Exploitation Evidence (Aggressive mode)"))}</h5>
        <dl class="cf-grid">${row("Request", (pr.method || "GET") + " " + (pr.url || f.url || ""))}${row("Payload / body", pr.body)}${row("Request headers", pr.headers && Object.keys(pr.headers).length ? pr.headers : null)}${row("Detection", (pr.assertion || {}).kind)}${row("Injection point", pr.candidate && pr.candidate !== pr.url ? pr.candidate : null)}${replayRow}</dl>${ev}`;
    }
    if (e === "sqlmap") {
      const sq = cf.sqlmap || {};
      return `<h5>${esc(t("Active Exploitation Evidence (Aggressive mode)"))} · sqlmap</h5>
        <dl class="cf-grid">${row("Request", (pr.method || "GET") + " " + (pr.url || f.url || ""))}${row("Request data", pr.data)}${row("Parameter", sq.param || pr.param)}${row("Place", sq.place)}${row("DBMS", sq.dbms)}${row("Techniques", sq.techniques)}${row("Payload titles", sq.titles)}${row("Current user", sq.current_user)}${row("Current database", sq.current_db)}${row("DBA", sq.is_dba == null ? null : String(sq.is_dba))}${row("DB hostname", sq.hostname)}${replayRow}</dl>${ev}`;
    }
    if (e === "nmap") {
      const nm = cf.nmap || {};
      return `<h5>${esc(t("Port scan evidence (nmap)"))}</h5>
        <dl class="cf-grid">${row("Host", nm.host)}${row("IP", nm.ip)}${row("Port", nm.port != null ? nm.port + "/" + (nm.proto || "tcp") : null)}${row("Service", nm.service)}${row("Product / version", [nm.product, nm.version].filter(Boolean).join(" "))}${row("State", nm.state)}${replayRow}</dl>${ev}`;
    }
    return ev ? `<h5>${esc(t("Evidence"))}</h5>${ev}` : "";
  }
  // Phase 1: AI second opinion + demonstration-only PoC (additive; absent when AI did not run)
  function renderAIVerdict(f) {
    const st = f.ai_status, why = f.ai_reason || "", v = f.ai_verification;
    if (!st) return "";
    const ar = I18N.lang === "ar";
    if (!v || typeof v !== "object") {
      if (why === "no_key" || why === "disabled" || st === "skipped") return "";
      return `<h5>${esc(t("AI verification"))}</h5><p class="small"><span class="chip chip-warn">${esc(t("AI unavailable"))}</span> ${esc(why)} — ${esc(t("finding kept as confirmed by live replay"))}</p>`;
    }
    const tp = !!v.is_true_positive;
    const str = (x) => typeof x === "string" ? x : "";
    const reasoning = (ar && str(v.reasoning_ar)) ? v.reasoning_ar : (str(v.reasoning_en) || str(v.reasoning_ar));
    return `<h5>${esc(t("AI verification"))}</h5>
      <div class="chips"><span class="chip ${tp ? "chip-auth" : "chip-warn"}">${esc(tp ? t("True positive") : t("Likely false positive"))}</span>
      ${v.confidence != null ? `<span class="chip">${esc(t("confidence"))} ${esc(v.confidence)}${v.confidence_label ? ` (${esc(t(v.confidence_label))})` : ""}</span>` : ""}
      ${v.model ? `<span class="chip chip-gen" data-no-i18n>${esc(v.model)}</span>` : ""}</div>
      ${reasoning ? `<p ${ar ? 'dir="rtl"' : ""} data-no-i18n>${esc(reasoning)}</p>` : ""}`;
  }
  function renderPoC(f) {
    const poc = f.poc, ar = I18N.lang === "ar";
    if (!poc || typeof poc !== "object") {
      return f.ai_status === "rejected_unsafe" ? `<p class="small"><span class="chip chip-warn">${esc(t("PoC withheld by safety filter"))}</span> ${esc(f.ai_reason || "")}</p>` : "";
    }
    const sa = (x) => Array.isArray(x) ? x.filter(v => typeof v === "string" && v.trim()) : [];
    const steps = (ar && sa(poc.steps_ar).length) ? sa(poc.steps_ar) : sa(poc.steps_en);
    const str = (x) => typeof x === "string" ? x : "";
    const exp = (ar && str(poc.expected_ar)) ? poc.expected_ar : str(poc.expected_en);
    poc.curl = str(poc.curl);
    if (!steps.length && !poc.curl && !exp) return "";
    return `<h5>${esc(t("Proof of Concept"))}</h5>
      ${(poc.label || poc.label_ar) ? `<p class="small"><span class="chip chip-warn">${esc(ar ? (poc.label_ar || poc.label) : (poc.label || poc.label_ar))}</span></p>` : ""}
      ${steps.length ? `<ol ${ar ? 'dir="rtl"' : ""} data-no-i18n>${steps.map(x => `<li>${esc(x)}</li>`).join("")}</ol>` : ""}
      ${poc.curl ? `<pre dir="ltr" data-no-i18n>${esc(poc.curl)}</pre>` : ""}
      ${exp ? `<p class="small" ${ar ? 'dir="rtl"' : ""}><strong>${esc(t("Expected"))}:</strong> <span data-no-i18n>${esc(exp)}</span></p>` : ""}`;
  }
  // kept for compatibility: verdict + PoC together
  function renderAIVerification(f) { return renderAIVerdict(f) + renderPoC(f); }

  // Phase 2: AI remediation guidance (additive; the static Ready fix below stays the fallback)
  function renderAIRemediation(f) {
    const st = f.ai_remediation_status, why = f.ai_remediation_reason || "", r = f.ai_remediation;
    if (!st || st === "skipped") return "";
    const ar = I18N.lang === "ar";
    if (!r) {
      if (why === "no_key" || why === "disabled") return "";
      return `<h5>${esc(t("AI remediation"))}</h5><p class="small"><span class="chip chip-warn">${esc(t("AI unavailable"))}</span> ${esc(why)} — ${esc(t("use the static fix below"))}</p>`;
    }
    if (typeof r !== "object") return "";
    const sa = (x) => Array.isArray(x) ? x.filter(v => typeof v === "string" && v.trim()) : [];
    const str = (x) => typeof x === "string" ? x : "";
    const steps = (ar && sa(r.steps_ar).length) ? sa(r.steps_ar) : sa(r.steps_en);
    const cause = (ar && str(r.root_cause_ar)) ? r.root_cause_ar : str(r.root_cause_en);
    const ex = (r.example && typeof r.example === "object") ? r.example : {};
    const refs = Array.isArray(r.references) ? r.references.filter(x => typeof x === "string") : [];
    const lbl = ar ? (r.label_ar || r.label) : (r.label || r.label_ar);
    const chips = [lbl ? `<span class="chip chip-gen">${esc(lbl)}</span>` : "",
      r.priority ? `<span class="chip">${esc(t("Priority"))} ${esc(r.priority)}</span>` : "",
      r.effort ? `<span class="chip">${esc(t("Effort"))} ${esc(t(r.effort))}</span>` : ""].join("");
    if (!cause && !steps.length && !(typeof ex.code === "string" && ex.code)) return "";
    return `<h5>${esc(t("AI remediation"))}</h5>
      ${chips ? `<div class="chips">${chips}</div>` : ""}
      ${cause ? `<p ${ar ? 'dir="rtl"' : ""}><strong>${esc(t("Root cause"))}:</strong> <span data-no-i18n>${esc(cause)}</span></p>` : ""}
      ${steps.length ? `<ol ${ar ? 'dir="rtl"' : ""} data-no-i18n>${steps.map(x => `<li>${esc(x)}</li>`).join("")}</ol>` : ""}
      ${typeof ex.code === "string" && ex.code ? `<h5>${esc(t("Example"))}${ex.title ? " — " + esc(ex.title) : ""}${ex.kind ? ` <span class="small">(${esc(ex.kind)})</span>` : ""}</h5><pre dir="ltr" data-no-i18n>${esc(ex.code)}</pre>` : ""}
      ${refs.length ? `<p class="small">${esc(t("References"))}: <span dir="ltr" data-no-i18n>${refs.map(x => esc(x)).join(", ")}</span></p>` : ""}`;
  }

  function renderFindingsTable() {
    const rows = filteredFindings();
    const counts={critical:0,high:0,medium:0,low:0,info:0}; let conf=0,unv=0;
    rows.forEach(f=>{ const s=(f.severity||"info").toLowerCase(); if(counts[s]!=null)counts[s]++; if(f.verdict==="CONFIRMED")conf++; if(f.verdict==="UNVERIFIED")unv++; });
    $("severityChips").innerHTML = Object.entries(counts).filter(([,n])=>n).map(([k,n])=>`<span class="chip">${esc(t(k))}: ${n}</span>`).join("")
      + (conf?`<span class="chip" style="color:var(--accent)">✔ ${conf}</span>`:"")
      + (unv?`<span class="chip" style="color:var(--med)">◌ ${unv}</span>`:"");
    if (!rows.length) {
      const msg = state.scanId ? t("No findings match.") : t("No findings yet. Start a New scan, or open a previous one from the Dashboard.");
      $("findingsBody").innerHTML = `<tr><td colspan="7" class="empty">${esc(msg)}</td></tr>`; return;
    }
    $("findingsBody").innerHTML = rows.map(f => `
      <tr>
        <td><span class="badge ${(f.severity||"info").toLowerCase()}">${esc((f.severity||"").toUpperCase())}</span></td>
        <td>${esc(f.title)} ${proofBadge(f)}</td>
        <td>${engineBadge(f)}</td>
        <td>${f.cvss_score!=null?esc(f.cvss_score):"—"}</td>
        <td><span class="badge verdict-${(f.verdict||"").toLowerCase()}">${esc(f.verdict)}</span></td>
        <td>${esc(f.remediation_state||"Open")}</td>
        <td><button class="btn btn-ghost btn-sm" data-open="${f.id}">Details</button></td>
      </tr>`).join("");
  }

  /* ---- T-39: proof indicator + case-file view (only real recorded data; every section is optional) */
  function proofOf(f) {
    const cf = (f && f.case_file) || {}, rp = cf.replay || {};
    const replay = !!(rp.executed && rp.matched);
    const arr = (x) => Array.isArray(x) && x.some(v => typeof v === "string" && v.trim());
    const poc = !!(f && f.poc && typeof f.poc === "object" && (arr(f.poc.steps_en) || arr(f.poc.steps_ar) || (typeof f.poc.curl === "string" && f.poc.curl.trim())));
    if (!replay && !poc) return null;
    return {replay, poc, status: rp.status};
  }
  function proofBadge(f) {
    const p = proofOf(f); if (!p) return "";
    const tip = [p.replay ? t("Live replay reproduced it") : "", p.poc ? t("Safe PoC recorded") : ""].filter(Boolean).join(" · ");
    return `<span class="proof-badge" title="${esc(tip)}"><svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 3v5c0 4.500-3 8.500-7 10-4-1.500-7-5.500-7-10V6z"/><path d="M9 12l2 2 4-4"/></svg>${esc(t("Proof"))}</span>`;
  }
  function agentTiesFor(f) {
    // Agent rounds whose recorded action produced this finding's check / path / URL (from the stored trace only).
    const sc = state.scan || {}; if (sc.id && f.scan_id && sc.id !== f.scan_id) return [];
    const tr = (sc.summary || {}).ai_agent; if (!tr) return [];
    const ct = f.check_type || (f.case_file || {}).check_type || "";
    let pth = ""; try { const u = new URL(f.url || ""); pth = u.pathname + (u.search || ""); } catch {}
    const out = [];
    (tr.iterations || []).forEach(it => (it.actions || []).forEach(a => {
      if (!a.new) return;
      const hit = (a.type === "run_check" && a.check === ct)
        || (a.type === "probe_paths" && ct === "exposed_paths" && (a.paths || []).some(x => pth === x || pth === "/" + String(x).replace(/^\//, "")))
        || (a.type === "probe_params" && (a.checks || []).includes(ct) && (a.urls || []).some(x => pth === x || pth.split("?")[0] === String(x).split("?")[0]));
      if (hit) out.push({it, a});
    }));
    return out;
  }
  function cfSec(icon, title, body) {
    return body ? `<section class="cf-sec"><h4 class="cf-sec-h"><span aria-hidden="true">${icon}</span>${esc(t(title))}</h4>${body}</section>` : "";
  }
  function openDrawer(f) {
    state.currentFinding = f;
    state.playerIdx = 0;
    clearInterval(state.playerTimer); state.playerTimer=null;
    $("drawer").hidden=false; $("backdrop").hidden=false;
    $("drawerTitle").textContent = f.title || "Finding";
    window.dispatchEvent(new CustomEvent("pentrix:finding", { detail: { id: f.id, title: f.title } }));
    const ar = I18N.lang === "ar";
    const cf=f.case_file||{}, std=f.standards||{}, rf=f.ready_fix||{}, path=Array.isArray(f.exploit_path)?f.exploit_path:[];
    const pr = proofOf(f), probe = cf.probe || {}, gate = cf.gate || {};
    const has = (v) => v != null && v !== "" && v !== "—";
    // header
    const meta = [
      ["Target", f.url ? `<code dir="ltr" data-no-i18n>${esc(f.url)}</code>` : ""],
      ["CWE", has(f.cwe) ? `<code data-no-i18n>${esc(f.cwe)}</code>` : ""],
      ["Class", [f.category, f.check_type].filter(has).map(x=>`<code data-no-i18n>${esc(x)}</code>`).join(" ")],
      ["CVSS", f.cvss_score != null ? `<span dir="ltr" class="cf-ltr"><b>${esc(f.cvss_score)}</b>${f.cvss_vector ? ` <code class="small" data-no-i18n>${esc(f.cvss_vector)}</code>` : ""}</span>` : ""],
      ["Priority", f.ai_remediation && f.ai_remediation.priority ? esc(f.ai_remediation.priority) : ""],
    ].filter(r=>r[1]).map(([k,v])=>`<dt>${esc(t(k))}</dt><dd>${v}</dd>`).join("");
    const header = `<div class="cf-head">
        <div class="chips">
          <span class="badge ${(f.severity||"").toLowerCase()}">${esc((f.severity||"").toUpperCase())}</span>
          <span class="badge verdict-${(f.verdict||"").toLowerCase()}">${esc(f.verdict)}</span>
          ${proofBadge(f)}
          <span class="chip">${esc(t(f.remediation_state||"Open"))}</span>
          ${engineBadge(f)}
        </div>
        ${meta ? `<dl class="cf-grid cf-meta">${meta}</dl>` : ""}
        ${f.description ? `<p class="cf-desc">${esc(f.description)}</p>` : ""}
      </div>`;
    // 1) proof: exploit / verification path
    const basis = pr ? `<div class="cf-basis">${pr.replay ? `<span class="chip chip-ok">${esc(t("Live replay reproduced it"))}${pr.status != null ? " · HTTP " + esc(pr.status) : ""}</span>` : ""}${pr.poc ? `<span class="chip chip-ok">${esc(t("Safe PoC recorded"))}</span>` : ""}</div>` : "";
    const timeline = path.length ? `<div class="cf-tl-ctl">
          <button class="btn btn-ghost btn-sm" id="pPrev" type="button">Prev</button>
          <button class="btn btn-primary btn-sm" id="pPlay" type="button">Play</button>
          <button class="btn btn-ghost btn-sm" id="pNext" type="button">Next</button>
        </div>
        <ol class="cf-tl" id="cfTimeline">${path.map((s,i)=>`<li data-step="${i}">
          <div class="cf-tl-h"><span class="cf-tl-n">${esc(s.n != null ? s.n : i+1)}</span><b>${esc(t(s.title||""))}</b>${s.t ? `<span class="muted small" dir="ltr">${esc(s.t)}</span>` : ""}</div>
          ${s.note ? `<div class="muted small cf-tl-note">${esc(t(s.note))}</div>` : ""}
          ${s.request ? `<pre dir="ltr" data-no-i18n>${esc(s.request)}</pre>` : ""}
          ${s.response_excerpt ? `<pre dir="ltr" data-no-i18n class="cf-resp">${esc(String(s.response_excerpt).slice(0,1500))}</pre>` : ""}
        </li>`).join("")}</ol>` : "";
    const cfRows = [
      ["Probe", probe.url ? `<code dir="ltr" data-no-i18n>${esc((probe.method||"GET")+" "+probe.url)}</code>` : ""],
      ["Gate", gate.verdict ? `${esc(gate.verdict)}${gate.reason ? " — " + esc(gate.reason) : ""}` : ""],
      ["Hash", f.evidence_hash ? `<code dir="ltr" data-no-i18n>${esc(f.evidence_hash)}</code>` : ""],
    ].filter(r=>r[1]).map(([k,v])=>`<dt>${esc(t(k))}</dt><dd>${v}</dd>`).join("");
    const proofBody = basis + timeline + renderEngineEvidence(f) + renderPoC(f) + (cfRows ? `<dl class="cf-grid">${cfRows}</dl>` : "");
    // 2) AI decision / reasoning log
    const ties = agentTiesFor(f).map(({it,a}) => {
      const th = (ar ? (it.thought_ar || it.thought_en) : (it.thought_en || it.thought_ar)) || "";
      const lbl = a.type === "run_check" ? tf("Run check: {0}", a.check) : a.type === "probe_paths" ? tf("Probe {0} targeted path(s)", (a.paths||[]).length) : tf("Targeted {0} on {1} URL(s)", (a.checks||[]).join(" + "), (a.urls||[]).length);
      return `<li><div><b>${esc(tf("Round {0}", it.n))}</b> <span class="chip chip-hit">${esc(lbl)} · +${esc(a.new)}</span></div>${th ? `<div class="small" data-no-i18n ${ar && it.thought_ar ? 'dir="rtl"' : ""}>${esc(th)}</div>` : ""}</li>`;
    }).join("");
    const logs = ((state.scan && state.scan.id === f.scan_id && state.scan.logs) || []).filter(l => f.title && String(l.message||"").includes(f.title)).slice(0, 6)
      .map(l => `<div class="log-line ${esc(l.level||"")}">${esc(t(l.message))}</div>`).join("");
    const memo = (cf.memory || {}).note;
    const decisionBody = renderAIVerdict(f)
      + (ties ? `<h5>${esc(t("Autonomous agent decisions that led here"))}</h5><ol class="cf-agent">${ties}</ol>` : "")
      + (logs ? `<h5>${esc(t("Scan log"))}</h5><div class="cf-logs">${logs}</div>` : "")
      + (memo ? `<p class="small"><strong>${esc(t("Memory"))}:</strong> ${esc(t(memo))}</p>` : "");
    // 3) remediation
    const snips = Object.entries(rf.snippets||{}).map(([k,v])=>`<h5>${esc(k)}</h5><pre dir="ltr" data-no-i18n>${esc(v)}</pre>`).join("");
    const stdRows = [["OWASP", std.owasp_top10],["ATT&CK", [std.mitre_attack, std.mitre_attack_name].filter(Boolean).join(" ")],["SOC 2", std.soc2],["ISO 27001", std.iso27001]]
      .filter(r=>has(r[1])).map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
    const staticFix = (rf.summary || snips) ? `<h5>${esc(t("Ready fix"))}</h5>${rf.summary ? `<p>${esc(rf.summary)}</p>` : ""}${snips}` : (f.remediation ? `<h5>${esc(t("Ready fix"))}</h5><p>${esc(f.remediation)}</p>` : "");
    const remBody = renderAIRemediation(f) + staticFix + (stdRows ? `<h5>${esc(t("Standards"))}</h5><dl class="cf-grid">${stdRows}</dl>` : "");
    const lifecycle = `<div class="row-actions">
        <button class="btn btn-ghost btn-sm" id="markFixBtn" type="button">Mark fix deployed</button>
        <button class="btn btn-primary btn-sm" id="retestBtn" type="button">Retest</button>
      </div>
      ${(f.remediation_history||[]).length ? `<ol id="remHistory">${f.remediation_history.map(e=>`<li><code>${esc(e.at||"")}</code> <b>${esc(t(e.state))}</b> — ${esc(e.note||"")}</li>`).join("")}</ol>` : `<ol id="remHistory" hidden></ol>`}`;
    $("drawerBody").innerHTML = `<div class="case-file">${header}
      ${cfSec("🧪", "Proof: exploit & verification path", proofBody)}
      ${cfSec("🤖", "AI decision log", decisionBody)}
      ${cfSec("🛠", "Developer-ready remediation", remBody)}
      ${cfSec("🔁", "Remediation lifecycle", lifecycle)}</div>`;
    const steps = () => document.querySelectorAll("#cfTimeline > li");
    const renderStep = () => {
      steps().forEach((li,i)=>li.classList.toggle("on", i===state.playerIdx));
      const cur = steps()[state.playerIdx]; if (cur && state.playerTimer) cur.scrollIntoView({block:"nearest", behavior:"smooth"});
    };
    if (path.length) {
      renderStep();
    $("pPrev").onclick = () => { state.playerIdx=Math.max(0,state.playerIdx-1); renderStep(); };
    $("pNext").onclick = () => { state.playerIdx=Math.min(path.length-1,state.playerIdx+1); renderStep(); };
    $("pPlay").onclick = () => {
      if (state.playerTimer) { clearInterval(state.playerTimer); state.playerTimer=null; $("pPlay").textContent=t("Play"); return; }
      $("pPlay").textContent=t("Pause");
      state.playerTimer = setInterval(()=>{
        if (state.playerIdx >= path.length-1) { clearInterval(state.playerTimer); state.playerTimer=null; $("pPlay").textContent=t("Play"); return; }
        state.playerIdx++; renderStep();
      }, 1200);
    };
    }
    $("markFixBtn").onclick = async () => {
      try {
        const r = await api(`/api/finding/${f.id}/fix-deployed`, {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({note:"Marked from console"})});
        toast("Marked Fix Deployed");
        const updated = await api("/api/scan/"+f.scan_id); state.findings=updated.findings||[]; openDrawer(state.findings.find(x=>x.id===f.id)||f); renderFindingsTable();
      } catch(e){ toast(String(e.message||e)); }
    };
    $("retestBtn").onclick = async () => {
      try {
        toast("Retesting…");
        const r = await api(`/api/finding/${f.id}/retest`, {method:"POST"});
        toast(tf("Retest: {0}", t(r.state)));
        const updated = await api("/api/scan/"+(state.scanId||f.scan_id)); state.findings=updated.findings||[];
        openDrawer(state.findings.find(x=>x.id===f.id)||r.finding||f); renderFindingsTable();
      } catch(e){ toast(String(e.message||e)); }
    };
  }
  function closeDrawer(){ $("drawer").hidden=true; $("backdrop").hidden=true; clearInterval(state.playerTimer); state.playerTimer=null; }

  /* ------------------------------- coverage / memory */
  function renderCoverage(cov) {
    if (!cov) { $("covKpis").innerHTML=""; $("covCols").innerHTML='<div class="empty">No coverage data yet.</div>'; $("covTable").innerHTML=""; return; }
    const c=cov.counts||{};
    $("covKpis").innerHTML = ["Pending","Testing","Tested-Safe","Tested-Vulnerable"].map(k=>`<div><b>${c[k]||0}</b><span>${k}</span></div>`).join("");
    const groups={}; (cov.assets||[]).forEach(a=>{ (groups[a.state]=groups[a.state]||[]).push(a); });
    $("covCols").innerHTML = ["Pending","Testing","Tested-Safe","Tested-Vulnerable"].map(k =>
      `<div class="cov-col"><h4>${k} (${(groups[k]||[]).length})</h4><ul>${(groups[k]||[]).slice(0,8).map(a=>`<li>${esc(a.asset_url)}</li>`).join("")||"<li class='muted'>—</li>"}</ul></div>`
    ).join("");
    $("covTable").innerHTML = `<table class="data"><thead><tr><th>Asset</th><th>Kind</th><th>State</th><th>Scan</th></tr></thead><tbody>${
      (cov.assets||[]).map(a=>`<tr><td>${esc(a.asset_url)}</td><td>${esc(a.asset_kind)}</td><td>${esc(a.state)}</td><td>${esc(a.scan_id||"—")}</td></tr>`).join("")
    }</tbody></table>`;
  }
  function renderMemory(m) {
    if (!m) return;
    $("memHost").textContent = m.host || "—";
    $("memFacts").textContent = m.learned_facts_count || 0;
    $("memScans").textContent = m.scans_run || 0;
    $("memFertile").textContent = (m.fertile||[]).length;
    $("memBarren").textContent = (m.barren||[]).length;
    if (!m.known) { $("memChecks").innerHTML='<p class="muted">No memory yet.</p>'; $("memFoot").textContent=""; return; }
    $("memChecks").innerHTML = (m.checks||[]).map(c=>`
      <div class="mem-row ${c.status}">
        <div class="lbl"><span>${esc(c.label)}</span><em>${esc(c.status)}</em></div>
        <div class="score">${Number(c.effective_score).toFixed(2)}</div>
        <div class="mem-bar"><span style="width:${Math.round((c.effective_score||0)*100)}%"></span></div>
      </div>`).join("");
    const d=m.decay||{};
    $("memFoot").textContent = tf("Decay ×{0} per scan · {1}-day half-life.", d.per_scan, d.half_life_days);
  }

  /* ------------------------------- ownership */
  $("issueTokenBtn").onclick = async () => {
    try {
      const host = $("ownHost").value.trim();
      const r = await api("/api/ownership/issue", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({host})});
      $("ownResult").textContent = [tf("Publish this DNS TXT record on {0}:", r.host), "", tf("Type: TXT · Name: {0} · Value:", r.host), "pentrix-verify="+r.token, "", t("The TXT record must stay in place: it is re-checked every time a scan starts.")].join("\n");
      toast("Token issued");
    } catch(e){ toast(String(e.message||e)); }
  };
  $("verifyTokenBtn").onclick = async () => {
    try {
      const host = $("ownHost").value.trim();
      const r = await api("/api/ownership/verify", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({host})});
      const recs = ((r.dns||{}).records || r.records || []);
      $("ownResult").textContent = r.ok ? tf("Ownership verified for {0} (method: {1}).", r.host, r.method||"dns")
        : (r.token ? [tf("Not verified yet for {0}. DNS changes can take a few minutes to propagate.", r.host), "", tf("Type: TXT · Name: {0} · Value:", r.host), "pentrix-verify="+r.token, "", t("TXT records found:"), ...(recs.length?recs:[t("(none)")])].join("\n") : t(r.detail||""));
      toast(r.ok ? t("Ownership verified") : t("Not verified"));
    } catch(e){ toast(String(e.message||e)); }
  };
  /* ------------------------------- owner mode */
  async function refreshOwner(){
    try { const j=await api("/api/owner/status"); state.owner=!!j.owner; }
    catch { state.owner=false; }
    if ($("ownerPill")) $("ownerPill").textContent = state.owner ? "Unlocked" : "Locked";
    updateModeGate();
    updateDemoLabel();
    if ($("wsName")) $("wsName").textContent = t(state.owner ? "Owner workspace" : "Guest workspace");
  }
  $("ownerLoginBtn").onclick = async () => {
    try {
      await api("/api/owner/login", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({token:$("ownerToken").value.trim()})});
      $("ownerToken").value=""; toast("Owner mode unlocked"); refreshOwner();
    } catch(e){ toast(String(e.message||e)); }
  };
  $("ownerLogoutBtn").onclick = async () => {
    try { await api("/api/owner/logout", {method:"POST"}); toast("Owner mode locked"); refreshOwner(); }
    catch(e){ toast(String(e.message||e)); }
  };

  /* ------------------------------- scan form / stop */
  function updateDemoLabel() {
    const v=($("target").value||"").toLowerCase();
    const demos=DEMO_HOSTS;
    $("demoLabel").textContent = state.owner ? "Owner mode — DNS ownership verification bypassed (authorized targets only)." : (demos.some(d=>v.includes(d)) ? "Demo target — ownership proof skipped." : "Non-demo target — DNS TXT ownership proof required.");
  }
  function isDemoTarget() {
    const v=($("target").value||"").toLowerCase().trim();
    if (!v) return false;
    let host = v;
    try { host = new URL(/^https?:\/\//.test(v) ? v : "http://" + v).hostname; } catch (e) {}
    return DEMO_HOSTS.some(d => host === d || host.endsWith("." + d));
  }
  async function loadMeta() {
    try { state.meta = await api("/api/meta"); } catch (e) { state.meta = null; }
    updateModeGate();
    refreshDemoLab();
    const ai = (state.meta && state.meta.ai) || {};
    if ($("aiStatusPill")) {
      $("aiStatusPill").textContent = t(ai.configured ? "AI on" : "Offline mode");
      $("aiStatusPill").classList.toggle("pill-on", !!ai.configured);
      $("aiStatusText").textContent = t(ai.configured
        ? "An AI provider key is configured on this server. Turn on the Autonomous AI agent in New Scan to let it plan the scan."
        : "No AI key is configured on this server, so scans use the rule-based engine and template summaries. Everything still works offline.");
    }
  }
  /* ------------------------------- hackathon: seeded demo-lab preset (owner mode required) */
  async function refreshDemoLab() {
    const box = $("demoLabBox"); if (!box) return;
    const lab = (state.meta || {}).demo_lab;
    if (!lab || !lab.url) { box.hidden = true; return; }
    box.hidden = false; $("demoLabUrl").textContent = lab.url;
    try {
      const s = await api("/api/demo/lab");
      state.demoLab = s;
      $("demoLabState").textContent = s.reachable ? t("Lab online") : t("Lab offline");
      $("demoLabState").className = "chip " + (s.reachable ? "chip-tp" : "chip-warn");
    } catch (e) { $("demoLabState").textContent = t("Lab offline"); $("demoLabState").className = "chip chip-warn"; }
  }
  async function runDemoScan(modeOverride, agent) {
    const lab = (state.meta || {}).demo_lab;
    if (!lab || !lab.url) return;
    await refreshOwner();
    if (!state.owner) { toast(t("Unlock owner mode (Ownership page) to run the demo scan.")); return; }
    $("target").value = lab.url; updateDemoLabel(); updateModeGate();
    const r = document.querySelector(`input[name=scanmode][value="${modeOverride || lab.mode || "light"}"]`);
    if (r && !r.disabled) r.checked = true;
    document.querySelectorAll('input[name=layer]').forEach(x => { if (["1","2"].includes(x.value)) x.checked = true; });
    if ($("authKind")) { $("authKind").value = "none"; showAuthFields(); }
    $("authorized").checked = true;
    if ($("autonomous")) $("autonomous").checked = !!agent;
    updateModeGate();
    const f = $("scanForm");
    if (f.requestSubmit) f.requestSubmit(); else f.dispatchEvent(new Event("submit", {cancelable:true}));
  }
  if ($("demoScanBtn")) $("demoScanBtn").onclick = () => runDemoScan(null);
  if ($("demoDeepBtn")) $("demoDeepBtn").onclick = () => runDemoScan("deep");
  if ($("demoAgentBtn")) $("demoAgentBtn").onclick = () => runDemoScan(null, true);
  function updateModeGate() {
    const meta = state.meta || {};
    const nuc = meta.nuclei || null;
    const modes = meta.scan_modes || ["light","deep","aggressive"];
    const nucOk = !nuc || nuc.available !== false;
    const demo = isDemoTarget();
    const blockDemo = !state.owner && demo;
    let hint = "";
    document.querySelectorAll('input[name=scanmode]').forEach(r => {
      if (r.value === "light") return;
      const off = !modes.includes(r.value) || !nucOk || blockDemo;
      r.disabled = off;
      r.parentElement.classList.toggle("disabled", off);
      if (off && r.checked) { r.checked = false; const l = document.querySelector('input[name=scanmode][value=light]'); if (l) l.checked = true; }
    });
    if (!nucOk) hint = t("Deep and Aggressive are unavailable: the nuclei engine is not ready on this server.");
    else if (state.owner) hint = t("Owner mode unlocked — Deep and Aggressive are available on authorized targets.");
    else if (blockDemo) hint = t("Deep and Aggressive are disabled for demo targets unless owner mode is unlocked.");
    else hint = t("Deep and Aggressive need owner mode (Ownership page) or a DNS-verified domain.");
    if ($("modeHint")) $("modeHint").textContent = hint;
    if ($("engineStatus")) {
      let es = "";
      if (nuc) {
        es += nuc.available
          ? `<span class="chip">${esc(tf("nuclei ready · templates {0}", nuc.templates_version || "—"))}</span>`
          : `<span class="chip chip-warn">${esc(t("nuclei unavailable"))}</span>`;
      }
      es += `<span class="chip">${esc(state.owner ? t("Owner mode: unlocked") : t("Owner mode: locked"))}</span>`;
      $("engineStatus").innerHTML = es;
    }
    const ag = document.querySelector('input[name=scanmode][value=aggressive]');
    if ($("aggrWarn")) $("aggrWarn").classList.toggle("on", !!(ag && ag.checked));
  }
  document.querySelectorAll('input[name=scanmode]').forEach(r => r.addEventListener("change", updateModeGate));
  $("target").addEventListener("input", () => { updateDemoLabel(); updateModeGate(); }); updateDemoLabel();

  /* ------------------------------- authenticated session (credentials live only in the form + request body) */
  function showAuthFields() {
    const k = $("authKind").value;
    document.querySelectorAll(".auth-fields").forEach(el => { el.hidden = el.dataset.auth !== k; });
    $("authPanel").classList.toggle("active", k !== "none");
  }
  $("authKind").addEventListener("change", showAuthFields); showAuthFields();
  function parseLines(txt, sep) {
    const out = {};
    String(txt||"").split(/\r?\n/).forEach(line => {
      const l = line.trim(); if (!l) return;
      const i = l.indexOf(sep); if (i <= 0) throw new Error(tf("Invalid line (expected {0}): {1}", sep === ":" ? "Name: value" : "name=value", l.slice(0, 40)));
      const k = l.slice(0, i).trim(), v = l.slice(i + 1).trim();
      if (!k) throw new Error(tf("Invalid line (expected {0}): {1}", sep === ":" ? "Name: value" : "name=value", l.slice(0, 40)));
      out[k] = v;
    });
    return out;
  }
  function buildAuth() {
    const k = $("authKind").value;
    if (k === "none") return null;
    if (k === "cookies") {
      const c = $("authCookies").value.replace(/\s*\r?\n\s*/g, " ").trim().replace(/^cookie\s*:\s*/i, "");
      if (!c) throw new Error(t("Enter the Cookie header value."));
      return {kind:"session", cookies:c};
    }
    if (k === "bearer") {
      const b = $("authBearer").value.trim().replace(/^bearer\s+/i, "");
      if (!b) throw new Error(t("Enter the bearer token."));
      return {kind:"bearer", bearer_token:b};
    }
    if (k === "headers") {
      const h = parseLines($("authHeaders").value, ":");
      if (!Object.keys(h).length) throw new Error(t("Enter at least one header."));
      if (Object.keys(h).length > 20) throw new Error(t("Too many headers (max 20)."));
      return {kind:"session", headers:h};
    }
    if (k === "form") {
      const a = {kind:"form", login_url:$("authLoginUrl").value.trim(), username_field:$("authUserField").value.trim(),
        password_field:$("authPassField").value.trim(), username:$("authUser").value, password:$("authPass").value};
      if (!a.login_url || !a.username_field || !a.password_field || !a.username || !a.password) throw new Error(t("Fill in all form-login fields."));
      const ex = parseLines($("authExtra").value, "=");
      if (Object.keys(ex).length) a.extra_fields = ex;
      return a;
    }
    return null;
  }
  function clearAuthSecrets() {
    ["authCookies","authBearer","authHeaders","authUser","authPass","authExtra"].forEach(id => { if ($(id)) $(id).value = ""; });
  }
  function confirmAggressive(target) {
    return new Promise(resolve => {
      const dlg = $("aggrDialog");
      if (!dlg || typeof dlg.showModal !== "function") { resolve(window.confirm(t("Confirm Aggressive scan") + "\n\n" + target)); return; }
      $("aggrDialogTarget").textContent = target;
      dlg.returnValue = "";
      dlg.addEventListener("close", () => resolve(dlg.returnValue === "ok"), {once:true});
      dlg.showModal();
    });
  }
  function resetSession() {
    if (state.polls) clearInterval(state.polls);
    if (state.clock) clearInterval(state.clock);
    Object.assign(state, {scanId:null, viewScanId:null, scan:null, findings:[], polls:null, clock:null, startedAt:null, endedAt:null, authSent:null, modeSent:null});
    $("progressWrap").hidden = true; $("progressBar").style.width = "0%";
    $("logBox").innerHTML = ""; $("scanIdPill").textContent = "—";
    $("sessionMeta").textContent = t("No active session"); $("sessionStatus").textContent = t("idle");
    $("sessionElapsed").textContent = "00:00"; $("liveDot").classList.remove("on");
    $("summaryBox").innerHTML = '<p class="muted">Summary appears when the scan finishes.</p>';
    ["openHtmlReport","openMdReport","openJsonReport","dlHtmlReport","dlPdfReport"].forEach(id => { $(id).hidden = true; $(id).href = "#"; });
    $("sessionChips").innerHTML = ""; renderAttackChips([]);
    state.agentData = null; state.logsData = null; if ($("agentPanel")) { $("agentPanel").hidden = true; $("agentPanel").innerHTML = ""; }
    state.aiImpact = null; if ($("aiImpactPanel")) { $("aiImpactPanel").hidden = true; $("aiImpactPanel").innerHTML = ""; }
    if ($("riskPanel")) { $("riskPanel").hidden = true; $("riskPanel").innerHTML = ""; }
    renderPipeline([]); renderFindingsTable();
    $("stopBtn").hidden = true; $("startBtn").disabled = false;
  }
  function clearForm() {
    $("scanForm").reset(); clearAuthSecrets(); $("authKind").value = "none"; showAuthFields();
    $("authPanel").open = false; updateDemoLabel(); updateModeGate();
  }
  function startNewScan() {
    // Stop any polling and wipe session/findings so nothing stale leaks into the next run
    resetSession();
    clearForm();
    setRoute("scan");
    try { $("target").focus(); } catch (e) {}
  }
  $("clearFormBtn").onclick = clearForm;
  $("newScanBtn").onclick = startNewScan;
  if ($("topNewScanBtn")) $("topNewScanBtn").onclick = startNewScan;

  $("scanForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!$("authorized").checked) { toast("Authorization confirmation is required"); return; }
    const layers = [...document.querySelectorAll('input[name=layer]:checked')].map(x=>Number(x.value));
    const mode = (document.querySelector('input[name=scanmode]:checked')||{}).value||"light";
    let auth = null;
    try { auth = buildAuth(); } catch (err) { toast(String(err.message||err)); return; }
    if (mode === "aggressive" && !(await confirmAggressive($("target").value.trim()))) { toast(t("Aggressive scan cancelled")); return; }
    // Drop any previously opened session before starting a fresh one
    if (state.polls) clearInterval(state.polls);
    if (state.clock) clearInterval(state.clock);
    state.polls = null; state.clock = null;
    state.findings = []; state.scan = null; state.memory = null; state.coverage = null;
    state.authSent = null; state.modeSent = null;
    $("startBtn").disabled=true;
    state.startedAt=null; state.endedAt=null;
    try {
      const body = {target_url:$("target").value.trim(), authorized:true, layers, mode};
      if ($("autonomous") && $("autonomous").checked) body.autonomous = true;
      state.agentSent = !!body.autonomous;
      if (auth) body.auth = auth;   // credentials go ONLY in this request body — never to storage
      const j = await api("/api/scan", {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify(body)});
      auth = null; clearAuthSecrets();
      state.scanId = j.id; state.modeSent = mode;
      state.authSent = body.auth ? $("authKind").value : null;
      ["openHtmlReport","openMdReport","openJsonReport","dlHtmlReport","dlPdfReport"].forEach(id => { $(id).hidden = true; });
      $("newScanBtn").hidden = true;
      toast((j.is_demo?t("Demo target · "):"")+tf("Scan started: {0}", j.id));
      setRoute("session");
      $("stopBtn").hidden=false;
      if (state.polls) clearInterval(state.polls);
      if (state.clock) clearInterval(state.clock);
      state.startedAt = Date.now();
      state.polls = setInterval(()=>pollScan(j.id), 1000);
      state.clock = setInterval(tickClock, 500);
      pollScan(j.id);
    } catch(err){ $("startBtn").disabled=false; toast(String(err.message||err)); }
  });

  $("stopBtn").onclick = async () => {
    if (!state.scanId) return;
    try { await api("/api/scan/"+state.scanId+"/stop", {method:"POST"}); toast("Stop requested"); }
    catch(e){ toast(String(e.message||e)); }
  };

  /* ------------------------------- events */
  document.querySelectorAll(".side-nav a").forEach(a => a.addEventListener("click", (e)=>{ e.preventDefault(); setRoute(a.dataset.route); }));
  // ---- Presenter mode (UI-only; persists a harmless localStorage flag) ----
  function setPresenter(on, persist) {
    document.documentElement.classList.toggle("presenting", !!on);
    const b = $("presentBtn"); if (b) b.setAttribute("aria-pressed", on ? "true" : "false");
    if (persist) { try { localStorage.setItem("pentrix_present", on ? "1" : "0"); } catch (e) {} }
  }
  setPresenter(document.documentElement.classList.contains("presenting"), false);
  $("presentBtn").onclick = () => setPresenter(!document.documentElement.classList.contains("presenting"), true);
  $("presentExit").onclick = () => setPresenter(false, true);
  if ($("presenterSetBtn")) $("presenterSetBtn").onclick = () => setPresenter(true, true);
  document.addEventListener("keydown", (e) => {
    if ((e.key === "p" || e.key === "P") && !e.ctrlKey && !e.metaKey && !e.altKey && e.target && !["INPUT","TEXTAREA","SELECT"].includes(e.target.tagName)) {
      setPresenter(!document.documentElement.classList.contains("presenting"), true);
    }
  });
  $("collapseSide").onclick = () => { if (isNarrow()) closeNavDrawer(); else $("sidebar").classList.toggle("collapsed"); };
  $("drawerClose").onclick = closeDrawer;
  $("backdrop").onclick = closeDrawer;
  $("findingsBody").addEventListener("click", (e) => {
    const id = e.target.getAttribute("data-open");
    if (!id) return;
    const f = state.findings.find(x=>String(x.id)===String(id));
    if (f) openDrawer(f);
  });
  ["sevFilter","verdictFilter","stateFilter","engineFilter","globalSearch"].forEach(id => $(id).addEventListener("input", renderFindingsTable));
  document.querySelectorAll("#findingsTable th[data-sort]").forEach(th => th.addEventListener("click", () => {
    const k=th.dataset.sort;
    if (k==="severity") k="priority";   // severity column sorts by severity rank, then CVSS
    if (state.sortKey===k) state.sortDir*=-1; else { state.sortKey=k; state.sortDir=-1; }
    renderFindingsTable();
  }));

  document.addEventListener("keydown", (e) => {
    if (e.target && ["INPUT","TEXTAREA","SELECT"].includes(e.target.tagName) && e.key!=="Escape") {
      if (e.key==="/" && e.target.id!=="globalSearch") return;
      if (e.key!=="Escape") return;
    }
    if (e.key==="n" || e.key==="N") { if(e.target.tagName==="INPUT") return; e.preventDefault(); startNewScan(); }
    if (e.key==="/" && e.target.tagName!=="INPUT") { e.preventDefault(); $("globalSearch").focus(); }
    if (e.key==="Escape") closeDrawer();
  });

  async function checkHealth(){
    try { const j=await api("/api/health"); $("healthPill").textContent = j.status==="ok"?"Online":"Down"; }
    catch { $("healthPill").textContent="Offline"; }
  }

  document.addEventListener("pentrix:lang", () => {
    renderPipeline((state.scan||{}).stages||[]);
    updateDemoLabel(); refreshOwner(); checkHealth(); updateModeGate();
    if (state.polls && state.scanId) pollScan(state.scanId);
    else if (state.scanId && state.scan) { renderSummary(state.scan); renderFindingsTable(); }
    if (state.agentData) renderAgent(state.agentData);
    if (state.logsData && $("logBox")) renderLogs(state.logsData.logs, state.logsData.summary);
    if (state.aiImpact) { renderAIImpact($("aiImpactPanel"), state.aiImpact); renderRisk($("riskPanel"), state.aiImpact.risk, state.scanId); }
    refreshDemoLab();
    if (state.route === "dashboard") refreshDashboard();
    $("crumb").textContent = t(CRUMBS[state.route] || state.route);
    if (state.overview) renderOverview(state.overview);
    renderAudits();
    if ($("wsName")) $("wsName").textContent = t(state.owner ? "Owner workspace" : "Guest workspace");
  });

  // Open a previous scan only when the user asks (Dashboard → Open)
  document.addEventListener("click", (e) => {
    const btn = e.target && e.target.closest && e.target.closest("[data-open-scan]");
    if (!btn) return;
    e.preventDefault();
    openPastScan(btn.getAttribute("data-open-scan"));
  });

  // init — always land on a clean New Scan; never auto-resume the last session
  renderPipeline([]);
  resetSession();
  clearForm();
  if (!location.hash || location.hash === "#" || location.hash === "#/" || location.hash === "#/dashboard") {
    location.hash = "#/overview";
  }
  if (isNarrow()) $("sidebar").classList.add("collapsed");   // mobile: sidebar starts as a closed drawer
  $("menuBtn").onclick = toggleNavDrawer;
  $("navBackdrop").onclick = closeNavDrawer;
  setInterval(() => { if (state.route === "overview" && !document.hidden) refreshOverview(); }, 15000);
  parseHash();
  checkHealth();
  refreshOwner();
  loadMeta();
  $("newScanBtn").hidden = true;
  setInterval(checkHealth, 15000);
  // Dashboard history is loaded on demand when the user opens that view (setRoute)
})();
