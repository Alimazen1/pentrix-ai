/* PENTRIX Copilot — console assistant UI.
   Read-only, workspace-scoped. Talks only to /api/copilot/* (the server holds any AI key and builds the
   authorized context). Streams answers over SSE, renders a safe Markdown subset (HTML is always escaped). */
(function () {
  "use strict";
  const I18N = window.PX_I18N || { t: (x) => x, tf: (s, ...a) => a.reduce((x, v, i) => x.split("{" + i + "}").join(v), s), lang: "en" };
  const t = (s) => I18N.t(s);
  // UI labels are written in English and translated by the page's i18n observer, so switching language
  // live keeps working. Text the user sends or that we show in alerts uses t() directly.
  const L = (s) => s;
  const tf = (s, ...a) => I18N.tf(s, ...a);
  const APP = window.PX_APP || { clientId: () => "", context: () => ({ page: "overview" }) };
  const $ = (sel, root) => (root || document).querySelector(sel);
  const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const isMac = /Mac|iPhone|iPad/.test(navigator.platform || "");

  /* ------------------------------------------------------------ preferences (this browser) */
  const PREF_KEY = "pentrix_copilot_prefs";
  const DEFAULT_PREFS = { enabled: true, language: "auto", detail: "balanced", expertise: "intermediate", history: true, evidence: true };
  let prefs = Object.assign({}, DEFAULT_PREFS);
  try { Object.assign(prefs, JSON.parse(localStorage.getItem(PREF_KEY) || "{}")); } catch (e) { /* default */ }
  const savePrefs = () => { try { localStorage.setItem(PREF_KEY, JSON.stringify(prefs)); } catch (e) { /* private mode */ } };

  /* ------------------------------------------------------------ suggestions (keys come from the server) */
  const SUGGEST = {
    summary: ["Summarize my latest security report", "📄"],
    fix_first: ["What should I fix first?", "🎯"],
    critical: ["Explain my critical findings", "⚠️"],
    compare: ["Compare my last two reports", "⇄"],
    roadmap: ["Create a remediation roadmap", "🗺"],
    explain_finding: ["Explain this vulnerability", "🔎"],
    executive: ["Generate an executive summary", "📊"],
    unresolved: ["Which issues remain unresolved?", "⏳"],
    posture: ["How has my security posture changed?", "📈"],
    score: ["Explain my security score", "🛡"],
  };

  /* ------------------------------------------------------------ state */
  const S = { status: null, ready: false, open: false, full: false, conv: null, messages: [], ctrl: null,
              streaming: false, stick: true, focusFinding: null, lastFocus: null };

  /* ------------------------------------------------------------ API */
  function headers(extra) {
    const h = Object.assign({ "Content-Type": "application/json" }, extra || {});
    const cid = APP.clientId && APP.clientId();
    if (cid) h["X-Pentrix-Client"] = cid;
    return h;
  }
  async function api(path, opts) {
    const r = await fetch(path, Object.assign({ credentials: "same-origin" }, opts || {}, { headers: headers((opts || {}).headers) }));
    let j = {};
    try { j = await r.json(); } catch (e) { /* empty */ }
    if (!r.ok) { const err = new Error(j.detail || r.statusText); err.status = r.status; throw err; }
    return j;
  }
  async function bootstrap() {
    try {
      S.status = await api("/api/copilot/session", { method: "POST" });
      S.ready = true;
    } catch (e) {
      S.status = null; S.ready = false;
    }
    renderStatus();
  }

  /* ------------------------------------------------------------ DOM */
  const LOGO = '<img src="/static/pentrix-logo.png" alt="" width="26" height="26">';
  const I = {
    history: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 4v5h5"/><path d="M12 7v5l3 2"/></svg>',
    plus: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>',
    expand: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/></svg>',
    shrink: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 14h6v6M20 10h-6V4M14 10l7-7M3 21l7-7"/></svg>',
    close: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>',
    send: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg>',
    stop: '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>',
    copy: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>',
    redo: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-3-6.7"/><path d="M21 4v5h-5"/></svg>',
    trash: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/></svg>',
  };

  const fab = document.createElement("button");
  fab.className = "cp-fab"; fab.type = "button"; fab.id = "cpFab";
  fab.setAttribute("aria-haspopup", "dialog"); fab.setAttribute("aria-controls", "cpPanel");
  fab.innerHTML = `${LOGO}<span class="cp-fab-label">${esc(L("Copilot"))}</span>`;
  fab.title = `${L("PENTRIX Copilot")} (${isMac ? "⌘" : "Ctrl"}+I)`;

  const panel = document.createElement("aside");
  panel.className = "cp-panel"; panel.id = "cpPanel";
  panel.setAttribute("role", "dialog"); panel.setAttribute("aria-modal", "false"); panel.setAttribute("aria-labelledby", "cpTitle");
  panel.hidden = true;
  panel.innerHTML = `
    <header class="cp-head">
      <div class="cp-id">${LOGO}<div><h2 id="cpTitle">PENTRIX Copilot</h2><span class="cp-mode" id="cpMode"></span></div></div>
      <div class="cp-tools">
        <button type="button" class="cp-ib" id="cpHist" aria-label="${esc(L("Conversation history"))}" title="${esc(L("Conversation history"))}">${I.history}</button>
        <button type="button" class="cp-ib" id="cpNew" aria-label="${esc(L("New conversation"))}" title="${esc(L("New conversation"))}">${I.plus}</button>
        <button type="button" class="cp-ib cp-hide-m" id="cpFull" aria-label="${esc(L("Full screen"))}" title="${esc(L("Full screen"))}">${I.expand}</button>
        <button type="button" class="cp-ib" id="cpClose" aria-label="${esc(L("Close"))}" title="${esc(L("Close"))} (Esc)">${I.close}</button>
      </div>
    </header>
    <div class="cp-context" id="cpContext" hidden></div>
    <div class="cp-scroll" id="cpScroll" aria-live="polite" aria-relevant="additions">
      <div class="cp-empty" id="cpEmpty"></div>
      <div class="cp-msgs" id="cpMsgs"></div>
    </div>
    <button type="button" class="cp-jump" id="cpJump" hidden aria-label="${esc(L("Scroll to latest"))}">↓</button>
    <form class="cp-compose" id="cpForm" autocomplete="off">
      <div class="cp-box">
        <textarea id="cpInput" rows="1" maxlength="2000" placeholder="${esc(L("Ask about your findings, reports or fixes…"))}" aria-label="${esc(L("Message Copilot"))}"></textarea>
        <button type="submit" class="cp-send" id="cpSend" aria-label="${esc(L("Send"))}">${I.send}</button>
        <button type="button" class="cp-stop" id="cpStop" aria-label="${esc(L("Stop generating"))}" hidden>${I.stop}<span>${esc(L("Stop"))}</span></button>
      </div>
      <p class="cp-disclose" id="cpDisclose"></p>
    </form>
    <div class="cp-history" id="cpHistory" hidden>
      <div class="cp-hhead"><h3>${esc(L("Conversation history"))}</h3>
        <button type="button" class="cp-ib" id="cpHistClose" aria-label="${esc(L("Close"))}">${I.close}</button></div>
      <ul class="cp-hlist" id="cpHlist"></ul>
      <div class="cp-hfoot"><button type="button" class="btn btn-ghost btn-sm btn-danger-ghost" id="cpHistClear">${esc(L("Clear all conversations"))}</button></div>
    </div>`;
  document.body.appendChild(fab);
  document.body.appendChild(panel);

  const el = {
    mode: $("#cpMode", panel), scroll: $("#cpScroll", panel), msgs: $("#cpMsgs", panel), empty: $("#cpEmpty", panel),
    input: $("#cpInput", panel), send: $("#cpSend", panel), stop: $("#cpStop", panel), form: $("#cpForm", panel),
    disclose: $("#cpDisclose", panel), full: $("#cpFull", panel), hist: $("#cpHistory", panel), hlist: $("#cpHlist", panel),
    jump: $("#cpJump", panel), ctx: $("#cpContext", panel),
  };

  /* ------------------------------------------------------------ safe Markdown */
  const KW = /\b(const|let|var|function|return|if|else|for|while|import|from|export|class|def|async|await|try|catch|except|finally|with|as|new|true|false|null|None|True|False|public|private|static|void|int|string|select|from|where|insert|update|delete|into|values|and|or|not|header|set|add_header|location|server|use|require|package|echo)\b/gi;
  function highlight(code, lang) {
    const rx = /(\/\*[\s\S]*?\*\/|\/\/[^\n]*|#[^\n]*|<!--[\s\S]*?-->|--[^\n]*)|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)|(\b\d+(?:\.\d+)?\b)/g;
    const hashComments = /^(py|python|sh|bash|shell|yaml|yml|toml|ini|conf|nginx|apache|dockerfile|ruby|rb|r)$/i.test(lang || "");
    const dashComments = /^(sql|lua|haskell)$/i.test(lang || "");
    let out = "", last = 0, m;
    while ((m = rx.exec(code))) {
      if (m[1] && ((m[1][0] === "#" && !hashComments) || (m[1].startsWith("--") && !dashComments))) continue;
      out += esc(code.slice(last, m.index)).replace(KW, '<span class="tk-k">$1</span>');
      const cls = m[1] ? "tk-c" : m[2] ? "tk-s" : "tk-n";
      out += `<span class="${cls}">${esc(m[0])}</span>`;
      last = rx.lastIndex;
    }
    return out + esc(code.slice(last)).replace(KW, '<span class="tk-k">$1</span>');
  }
  const LINK_HOSTS = ["owasp.org", "cwe.mitre.org", "nvd.nist.gov", "cve.org", "first.org", "developer.mozilla.org",
    "portswigger.net", "rfc-editor.org", "w3.org", "nist.gov", "cisa.gov", "attack.mitre.org", "capec.mitre.org", "github.com", "pentrix.dev"];
  function inline(s, sources) {
    // s is already HTML-escaped
    s = s.replace(/`([^`]+)`/g, (_, c) => `<code>${c}</code>`);
    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    s = s.replace(/(^|[\s(])_([^_\n]+)_(?=[\s).,;:!?]|$)/g, "$1<em>$2</em>");
    s = s.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, "$1<em>$2</em>");
    // Links: https only, to well-known security references, with a character set that cannot carry markup.
    // Everything else (model text or scanned content such as a finding title) stays plain text.
    s = s.replace(/\[([^\]]+)\]\((https:\/\/[A-Za-z0-9._~:\/?#@!$&=+%;-]+)\)/g, (whole, txt, url) => {
      let host = "";
      try { host = new URL(url.replace(/&amp;/g, "&")).hostname.toLowerCase(); } catch (e) { return whole; }
      if (!LINK_HOSTS.some((h) => host === h || host.endsWith("." + h))) return whole;
      return '<a href="' + url + '" target="_blank" rel="noopener noreferrer nofollow">' + txt + "</a>";
    });
    s = s.replace(/\[((?:S|F)\d+)\]/g, (whole, ref) => {
      const src = (sources || []).find((x) => x.ref === ref);
      if (!src) return whole;
      return `<button type="button" class="cp-ref" data-ref="${ref}" title="${esc(src.label || "")}">${ref}</button>`;
    });
    return s;
  }
  function md(text, sources) {
    const lines = String(text || "").replace(/\r/g, "").split("\n");
    let html = "", i = 0;
    const para = [];
    const flush = () => { if (para.length) { html += `<p>${inline(esc(para.join(" ")), sources)}</p>`; para.length = 0; } };
    while (i < lines.length) {
      const ln = lines[i];
      const fence = ln.match(/^\s*```\s*([\w+#.-]*)\s*$/);
      if (fence) {
        flush();
        const lang = fence[1] || "";
        const buf = [];
        i++;
        while (i < lines.length && !/^\s*```\s*$/.test(lines[i])) buf.push(lines[i++]);
        i++;
        html += `<div class="cp-code"><div class="cp-code-h"><span>${esc(lang || "code")}</span><button type="button" class="cp-code-copy">${esc(t("Copy"))}</button></div><pre dir="ltr"><code>${highlight(buf.join("\n"), lang)}</code></pre></div>`;
        continue;
      }
      const h = ln.match(/^(#{1,4})\s+(.*)$/);
      if (h) { flush(); const lv = Math.min(4, h[1].length + 1); html += `<h${lv}>${inline(esc(h[2]), sources)}</h${lv}>`; i++; continue; }
      if (/^\s*>/.test(ln)) {
        flush(); const buf = [];
        while (i < lines.length && /^\s*>/.test(lines[i])) buf.push(lines[i++].replace(/^\s*>\s?/, ""));
        html += `<blockquote>${inline(esc(buf.join(" ")), sources)}</blockquote>`; continue;
      }
      if (/^\s*\|.*\|\s*$/.test(ln) && i + 1 < lines.length && /^\s*\|?\s*:?-{2,}/.test(lines[i + 1])) {
        flush();
        const row = (r) => r.trim().replace(/^\||\|$/g, "").split("|").map((c) => inline(esc(c.trim()), sources));
        const head = row(ln); i += 2;
        let body = "";
        while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) { body += `<tr>${row(lines[i]).map((c) => `<td>${c}</td>`).join("")}</tr>`; i++; }
        html += `<div class="cp-table"><table><thead><tr>${head.map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>${body}</tbody></table></div>`;
        continue;
      }
      const li = ln.match(/^(\s*)([-*•]|\d+[.)])\s+(.*)$/);
      if (li) {
        flush();
        const ordered = /\d/.test(li[2]);
        let items = "";
        while (i < lines.length) {
          const m = lines[i].match(/^(\s*)([-*•]|\d+[.)])\s+(.*)$/);
          if (!m) { if (lines[i].trim() && /^\s{2,}/.test(lines[i])) { items = items.replace(/<\/li>$/, " " + inline(esc(lines[i].trim()), sources) + "</li>"); i++; continue; } break; }
          items += `<li${m[1].length >= 2 ? ' class="sub"' : ""}>${inline(esc(m[3]), sources)}</li>`;
          i++;
        }
        html += ordered ? `<ol>${items}</ol>` : `<ul>${items}</ul>`;
        continue;
      }
      if (/^\s*(---|\*\*\*)\s*$/.test(ln)) { flush(); html += "<hr>"; i++; continue; }
      if (!ln.trim()) { flush(); i++; continue; }
      para.push(ln.trim()); i++;
    }
    flush();
    return html;
  }

  /* ------------------------------------------------------------ rendering */
  function modeLabel(mode) {
    if (mode === "ai") return t("AI");
    if (mode === "local") return t("Local summary · not AI");
    if (mode === "refusal") return t("Policy");
    return "";
  }
  function renderStatus() {
    const st = S.status;
    // the page translator skips <textarea>, so its placeholder is localised here
    el.input.placeholder = t("Ask about your findings, reports or fixes…");
    el.input.setAttribute("aria-label", t("Message Copilot"));
    if (!st) {
      el.mode.textContent = L("Unavailable");
      el.mode.className = "cp-mode off";
      el.disclose.textContent = L("Copilot could not start. Reload the page to try again.");
    } else if (!st.enabled) {
      el.mode.textContent = L("Turned off");
      el.mode.className = "cp-mode off";
      el.disclose.textContent = L("Copilot is turned off on this instance.");
    } else if (st.mode === "ai") {
      el.mode.textContent = L("AI connected");
      el.mode.className = "cp-mode ai";
      el.disclose.textContent = tf("Answers use your scan data. Redacted excerpts are sent to the AI provider ({0}). Copilot is read-only and can be wrong — check important decisions.", st.ai.provider_host || "AI");
    } else {
      el.mode.textContent = L("Local mode");
      el.mode.className = "cp-mode local";
      el.disclose.textContent = L("No AI provider is configured, so answers are local report summaries built from your stored data. Nothing is sent outside this server.");
    }
    fab.hidden = !prefs.enabled;
    syncSettings();
  }
  function setStreaming(on) {
    S.streaming = on;
    el.send.hidden = on; el.stop.hidden = !on;
    el.input.disabled = false;
    panel.classList.toggle("busy", on);
  }
  function scrollEnd(force) {
    if (force || S.stick) el.scroll.scrollTop = el.scroll.scrollHeight;
  }
  el.scroll.addEventListener("scroll", () => {
    const near = el.scroll.scrollHeight - el.scroll.scrollTop - el.scroll.clientHeight < 60;
    S.stick = near;
    el.jump.hidden = near;
  }, { passive: true });
  el.jump.addEventListener("click", () => { S.stick = true; scrollEnd(true); });

  function msgNode(m) {
    const div = document.createElement("div");
    div.className = "cp-msg " + (m.role === "user" ? "me" : "bot");
    div.dataset.id = m.id || "";
    if (m.role === "user") {
      div.innerHTML = `<div class="cp-bubble" dir="auto" data-no-i18n>${esc(m.content)}</div>`;
      return div;
    }
    const status = m.status && m.status !== "complete" ? `<span class="cp-tag warn">${esc(L(m.status === "stopped" ? "Stopped" : "Interrupted"))}</span>` : "";
    div.innerHTML = `
      <div class="cp-avatar">${LOGO}</div>
      <div class="cp-body">
        <div class="cp-meta"><span class="cp-tag ${esc(m.mode || "")}">${esc(modeLabel(m.mode))}</span>${status}</div>
        <div class="cp-md" dir="auto" data-no-i18n>${md(m.content, m.sources)}</div>
        <div class="cp-sources"></div>
        <div class="cp-actions">
          <button type="button" class="cp-act" data-act="copy">${I.copy}<span>${esc(L("Copy"))}</span></button>
          <button type="button" class="cp-act" data-act="regen">${I.redo}<span>${esc(L("Regenerate"))}</span></button>
        </div>
      </div>`;
    renderSources(div, m.sources);
    div._msg = m;
    return div;
  }
  function renderSources(div, sources) {
    const box = $(".cp-sources", div);
    if (!box) return;
    const list = (sources || []).filter((s) => s.type === "finding" || s.type === "scan");
    box.innerHTML = list.length ? `<span class="cp-src-k">${esc(L("Sources"))}</span>` + list.map((s) =>
      `<button type="button" class="cp-src ${esc(s.type)}" data-ref="${esc(s.ref)}"><b>${esc(s.ref)}</b>${esc((s.label || "").slice(0, 48))}</button>`).join("") : "";
  }
  function renderAll() {
    el.msgs.innerHTML = "";
    S.messages.forEach((m) => el.msgs.appendChild(msgNode(m)));
    updateRegen();
    el.empty.hidden = S.messages.length > 0;
    if (!S.messages.length) renderEmpty();
    scrollEnd(true);
  }
  function updateRegen() {
    const bots = el.msgs.querySelectorAll(".cp-msg.bot");
    bots.forEach((b, i) => { const r = $('[data-act="regen"]', b); if (r) r.hidden = i !== bots.length - 1 || !S.conv; });
  }
  function thinkingNode() {
    const d = document.createElement("div");
    d.className = "cp-msg bot thinking";
    d.innerHTML = `<div class="cp-avatar">${LOGO}</div><div class="cp-body"><div class="cp-think" role="status"><span class="cp-scan"><i></i><i></i><i></i><i></i></span><span>${esc(L("Reading your reports…"))}</span></div></div>`;
    return d;
  }

  async function renderEmpty() {
    const ctx = APP.context ? APP.context() : {};
    const name = S.status && S.status.workspace === "owner" ? t("Owner workspace") : t("Your workspace");
    el.empty.innerHTML = `
      <div class="cp-hello">
        <div class="cp-orb">${LOGO}</div>
        <h3>${esc(L("Your AI security analyst, in context."))}</h3>
        <p>${esc(L("Ask about your findings, risk score, fixes or changes between scans. Every fact links back to a stored finding."))}</p>
        <p class="cp-ws">${esc(name)}</p>
      </div>
      <div class="cp-sugs" id="cpSugs"><div class="cp-sug-skel"></div><div class="cp-sug-skel"></div><div class="cp-sug-skel"></div></div>`;
    if (!S.ready) return;
    try {
      const q = new URLSearchParams({ page: ctx.page || "overview" });
      if (ctx.scanId) q.set("scan_id", ctx.scanId);
      if (ctx.findingId) q.set("finding_id", ctx.findingId);
      const r = await api("/api/copilot/suggestions?" + q.toString());
      const box = $("#cpSugs", el.empty);
      if (!box) return;
      if (!r.suggestions.length) {
        box.innerHTML = `<div class="cp-nodata">${esc(r.has_data ? t("Suggestions appear when a scan has finished.") : t("No scans yet. Start a scan, then ask Copilot about the results."))}
          ${r.has_data ? "" : `<a class="btn btn-primary btn-sm" href="#/scan">${esc(L("New scan"))}</a>`}</div>`;
        return;
      }
      box.innerHTML = r.suggestions.map((k) => SUGGEST[k] ? `<button type="button" class="cp-sug" data-sug="${k}"><span aria-hidden="true">${SUGGEST[k][1]}</span>${esc(L(SUGGEST[k][0]))}</button>` : "").join("");
    } catch (e) {
      const box = $("#cpSugs", el.empty); if (box) box.innerHTML = "";
    }
  }

  function renderContextChip() {
    const ctx = APP.context ? APP.context() : {};
    if (ctx.findingId && ctx.findingTitle) {
      el.ctx.hidden = false;
      el.ctx.innerHTML = `<span>${esc(L("Looking at"))}</span><b dir="auto" data-no-i18n>${esc(ctx.findingTitle)}</b>`;
    } else el.ctx.hidden = true;
  }

  /* ------------------------------------------------------------ open / close */
  function open(opts) {
    if (!prefs.enabled) { prefs.enabled = true; savePrefs(); renderStatus(); }
    S.lastFocus = document.activeElement;
    panel.hidden = false;
    requestAnimationFrame(() => panel.classList.add("on"));
    document.documentElement.classList.add("cp-open");
    fab.setAttribute("aria-expanded", "true");
    S.open = true;
    renderContextChip();
    if (!S.messages.length) renderEmpty();
    if (!(opts && opts.noFocus)) setTimeout(() => el.input.focus(), 60);
  }
  function close() {
    panel.classList.remove("on");
    document.documentElement.classList.remove("cp-open");
    fab.setAttribute("aria-expanded", "false");
    S.open = false;
    setTimeout(() => { if (!S.open) panel.hidden = true; }, reduceMotion ? 0 : 220);
    if (S.lastFocus && S.lastFocus.focus) S.lastFocus.focus();
  }
  function toggleFull(on) {
    S.full = on === undefined ? !S.full : on;
    panel.classList.toggle("full", S.full);
    el.full.innerHTML = S.full ? I.shrink : I.expand;
    el.full.setAttribute("aria-label", L(S.full ? "Exit full screen" : "Full screen"));
  }
  function newConversation() {
    if (S.streaming) stop();
    S.conv = null; S.messages = [];
    renderAll();
    el.input.focus();
  }

  /* ------------------------------------------------------------ chat */
  function parseSSE(buffer, onEvent) {
    let idx;
    while ((idx = buffer.indexOf("\n\n")) >= 0) {
      const block = buffer.slice(0, idx); buffer = buffer.slice(idx + 2);
      const data = block.split("\n").filter((l) => l.startsWith("data: ")).map((l) => l.slice(6)).join("\n");
      if (data) { try { onEvent(JSON.parse(data)); } catch (e) { /* ignore partial */ } }
    }
    return buffer;
  }

  async function send(text, extra) {
    if (S.streaming) return;
    text = (text || "").trim();
    const regenerate = !!(extra && extra.regenerate);
    if (!text && !regenerate) return;
    if (!S.ready) { await bootstrap(); if (!S.ready) return; }
    const ctx = APP.context ? APP.context() : {};
    const findingId = extra && extra.findingId !== undefined ? extra.findingId : ctx.findingId;
    if (!regenerate) {
      const um = { role: "user", content: text };
      S.messages.push(um);
      el.empty.hidden = true;
      el.msgs.appendChild(msgNode(um));
    }
    const think = thinkingNode();
    el.msgs.appendChild(think);
    S.stick = true; scrollEnd(true);
    el.input.value = ""; autosize();
    setStreaming(true);

    const bot = { role: "assistant", content: "", mode: "", sources: [], status: "complete" };
    let node = null, mdBox = null, allSources = [], raf = 0;
    const paint = () => { raf = 0; if (mdBox) { mdBox.innerHTML = md(bot.content, allSources) + '<span class="cp-caret"></span>'; scrollEnd(); } };
    const ctrl = new AbortController(); S.ctrl = ctrl;
    const body = {
      message: regenerate ? "" : text, conversation_id: S.conv, page: ctx.page || "overview", scan_id: ctx.scanId || null,
      finding_id: findingId || null, language: prefs.language, detail: prefs.detail, expertise: prefs.expertise,
      store_history: !!prefs.history, share_evidence: !!prefs.evidence, regenerate,
    };
    try {
      const r = await fetch("/api/copilot/chat", { method: "POST", credentials: "same-origin", headers: headers(), body: JSON.stringify(body), signal: ctrl.signal });
      if (r.status === 401) { S.ready = false; await bootstrap(); throw new Error(t("Your Copilot session was refreshed. Send the question again.")); }
      if (!r.ok || !r.body) { let j = {}; try { j = await r.json(); } catch (e) { /* */ } throw new Error(j.detail ? String(j.detail[0] && j.detail[0].msg || j.detail) : t("Copilot is unavailable right now.")); }
      const reader = r.body.getReader();
      const dec = new TextDecoder();
      let buf = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf = parseSSE(buf + dec.decode(value, { stream: true }), (ev) => {
          if (ev.type === "error") { throw new Error(t(ev.message)); }
          if (ev.type === "meta") {
            if (ev.conversation_id) S.conv = ev.conversation_id;
            bot.mode = ev.mode; allSources = ev.sources || [];
          }
          if (ev.type === "mode") bot.mode = ev.mode;
          if (ev.type === "delta") {
            if (!node) { think.remove(); node = msgNode(bot); el.msgs.appendChild(node); mdBox = $(".cp-md", node); node.classList.add("streaming"); }
            bot.content += ev.text;
            $(".cp-tag", node).textContent = modeLabel(bot.mode);
            $(".cp-tag", node).className = "cp-tag " + bot.mode;
            if (!raf) raf = requestAnimationFrame(paint);
          }
          if (ev.type === "done") { bot.sources = ev.sources || []; bot.status = ev.status; bot.id = ev.message_id; }
        });
      }
    } catch (e) {
      if (e.name === "AbortError") bot.status = "stopped";
      else {
        think.remove();
        if (!node) {
          if (!regenerate && S.messages.length && S.messages[S.messages.length - 1].role === "user") {
            // keep the question so the user can retry; show the error inline
          }
          const err = document.createElement("div");
          err.className = "cp-msg sys"; err.innerHTML = `<div class="cp-err" role="alert">${esc(e.message || t("Something went wrong."))}</div>`;
          el.msgs.appendChild(err); scrollEnd(true);
        } else bot.status = "error";
      }
    } finally {
      think.remove();
      if (raf) cancelAnimationFrame(raf);
      S.ctrl = null;
      setStreaming(false);
      if (node) {
        node.classList.remove("streaming");
        S.messages.push(bot);
        const fresh = msgNode(bot);
        node.replaceWith(fresh);
        updateRegen();
        if (!reduceMotion) fresh.classList.add("arrive");
      }
      scrollEnd();
      el.input.focus();
    }
  }
  function stop() { if (S.ctrl) S.ctrl.abort(); }

  /* ------------------------------------------------------------ history */
  async function showHistory() {
    el.hist.hidden = false;
    el.hlist.innerHTML = `<li class="cp-hempty">${esc(L("Loading…"))}</li>`;
    try {
      const r = await api("/api/copilot/conversations");
      if (!r.conversations.length) { el.hlist.innerHTML = `<li class="cp-hempty">${esc(L("No saved conversations."))}</li>`; return; }
      el.hlist.innerHTML = r.conversations.map((c) => `
        <li><button type="button" class="cp-hitem" data-conv="${esc(c.id)}"><b dir="auto">${esc(c.title || t("Untitled conversation"))}</b>
          <span>${esc(new Date(c.updated_at).toLocaleString(I18N.lang === "ar" ? "ar" : undefined, { dateStyle: "medium", timeStyle: "short" }))} · ${esc(tf("{0} messages", c.messages))}</span></button>
          <button type="button" class="cp-ib cp-hdel" data-del="${esc(c.id)}" aria-label="${esc(L("Delete conversation"))}" title="${esc(L("Delete conversation"))}">${I.trash}</button></li>`).join("");
    } catch (e) {
      el.hlist.innerHTML = `<li class="cp-hempty">${esc(e.message)}</li>`;
    }
  }
  async function loadConversation(id) {
    try {
      const r = await api("/api/copilot/conversations/" + encodeURIComponent(id));
      S.conv = id; S.messages = r.messages.map((m) => ({ id: m.id, role: m.role, content: m.content, mode: m.mode, sources: m.sources, status: m.status }));
      el.hist.hidden = true;
      renderAll();
    } catch (e) { toast(e.message); }
  }
  async function clearAll() {
    if (!confirm(t("Delete all saved Copilot conversations in this workspace?"))) return;
    try { await api("/api/copilot/conversations", { method: "DELETE" }); newConversation(); showHistory(); toast(t("Conversation history cleared")); }
    catch (e) { toast(e.message); }
  }
  function toast(msg) {
    const tEl = document.getElementById("toast");
    if (tEl) { tEl.textContent = msg; tEl.classList.add("show"); setTimeout(() => tEl.classList.remove("show"), 2600); }
  }

  /* ------------------------------------------------------------ events */
  fab.addEventListener("click", () => (S.open ? close() : open()));
  $("#cpClose", panel).addEventListener("click", close);
  $("#cpNew", panel).addEventListener("click", newConversation);
  el.full.addEventListener("click", () => toggleFull());
  $("#cpHist", panel).addEventListener("click", () => (el.hist.hidden ? showHistory() : (el.hist.hidden = true)));
  $("#cpHistClose", panel).addEventListener("click", () => { el.hist.hidden = true; });
  $("#cpHistClear", panel).addEventListener("click", clearAll);
  el.hlist.addEventListener("click", async (e) => {
    const del = e.target.closest("[data-del]");
    if (del) {
      try { await api("/api/copilot/conversations/" + encodeURIComponent(del.dataset.del), { method: "DELETE" });
        if (S.conv === del.dataset.del) newConversation();
        showHistory(); toast(t("Conversation deleted")); } catch (err) { toast(err.message); }
      return;
    }
    const it = e.target.closest("[data-conv]");
    if (it) loadConversation(it.dataset.conv);
  });
  el.form.addEventListener("submit", (e) => { e.preventDefault(); send(el.input.value); });
  el.stop.addEventListener("click", stop);
  function autosize() { el.input.style.height = "auto"; el.input.style.height = Math.min(180, el.input.scrollHeight) + "px"; }
  el.input.addEventListener("input", autosize);
  el.input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); send(el.input.value); }
  });
  panel.addEventListener("click", async (e) => {
    const sug = e.target.closest("[data-sug]");
    if (sug) { send(t(SUGGEST[sug.dataset.sug][0])); return; }
    const ref = e.target.closest("[data-ref]");
    if (ref) {
      const msgEl = ref.closest(".cp-msg");
      const m = msgEl && msgEl._msg;
      const src = ((m && m.sources) || []).find((s) => s.ref === ref.dataset.ref);
      if (src && src.type === "finding") { if (!(APP.openFinding && APP.openFinding(src.finding_id))) { APP.openScan && APP.openScan(src.scan_id); } }
      else if (src && src.type === "scan" && APP.openScan) APP.openScan(src.scan_id);
      return;
    }
    const act = e.target.closest("[data-act]");
    if (act) {
      const msgEl = act.closest(".cp-msg");
      if (act.dataset.act === "copy") {
        try { await navigator.clipboard.writeText((msgEl._msg || {}).content || ""); act.classList.add("done"); $("span", act).textContent = L("Copied"); setTimeout(() => { act.classList.remove("done"); $("span", act).textContent = L("Copy"); }, 1600); }
        catch (err) { toast(t("Copy failed")); }
      }
      if (act.dataset.act === "regen" && S.conv && !S.streaming) {
        const last = S.messages[S.messages.length - 1];
        if (last && last.role === "assistant") { S.messages.pop(); msgEl.remove(); send("", { regenerate: true }); }
      }
      return;
    }
    const cc = e.target.closest(".cp-code-copy");
    if (cc) {
      const code = cc.closest(".cp-code").querySelector("code").innerText;
      try { await navigator.clipboard.writeText(code); cc.textContent = t("Copied"); setTimeout(() => { cc.textContent = t("Copy"); }, 1500); } catch (err) { toast(t("Copy failed")); }
    }
  });
  // "Ask Copilot" buttons anywhere in the console
  document.addEventListener("click", (e) => {
    const b = e.target.closest(".ask-copilot[data-ask]");
    if (!b) return;
    e.preventDefault();
    const key = b.dataset.ask;
    const ctx = APP.context ? APP.context() : {};
    newConversation();
    open({ noFocus: true });
    if (key === "explain_finding" && !ctx.findingId) { renderEmpty(); return; }
    send(t(SUGGEST[key] ? SUGGEST[key][0] : "Summarize my latest security report"), { findingId: key === "explain_finding" ? ctx.findingId : null });
  });
  window.addEventListener("pentrix:finding", () => { if (S.open) renderContextChip(); });
  window.addEventListener("hashchange", () => { if (S.open) { renderContextChip(); if (!S.messages.length) renderEmpty(); } });
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && (e.key === "i" || e.key === "I")) {
      e.preventDefault(); S.open ? close() : open(); return;
    }
    if (!S.open) return;
    if (e.key === "Escape") {
      if (!el.hist.hidden) { el.hist.hidden = true; e.stopPropagation(); return; }
      if (S.streaming) { stop(); e.stopPropagation(); return; }
      if (S.full) { toggleFull(false); e.stopPropagation(); return; }
      close(); e.stopPropagation();
    }
  }, true);
  // open from a link such as /app#/overview?copilot=1
  if (window.__cpOpen || /[?&]copilot=1/.test(location.hash + location.search)) setTimeout(() => open(), 400);

  /* ------------------------------------------------------------ settings section */
  const set = (id) => document.getElementById(id);
  function syncSettings() {
    if (!set("cpSetEnabled")) return;
    set("cpSetEnabled").checked = !!prefs.enabled;
    set("cpSetLang").value = prefs.language;
    set("cpSetDetail").value = prefs.detail;
    set("cpSetExpertise").value = prefs.expertise;
    set("cpSetHistory").checked = !!prefs.history;
    set("cpSetEvidence").checked = !!prefs.evidence;
    const st = S.status;
    const pill = set("cpStatusPill"), txt = set("cpStatusText");
    if (!st) { pill.textContent = L("Unavailable"); txt.textContent = L("Copilot could not start. Reload the page to try again."); }
    else if (!st.enabled) { pill.textContent = L("Turned off"); txt.textContent = L("Copilot is turned off on this instance."); }
    else if (st.mode === "ai") { pill.textContent = L("AI connected"); pill.classList.add("pill-on"); txt.textContent = tf("Connected to {0} ({1}). Redacted scan data is sent to this provider when you ask a question.", st.ai.provider_host || "AI", st.ai.model || ""); }
    else { pill.textContent = L("Local mode"); txt.textContent = L("No AI provider is configured, so answers are local report summaries built from your stored data. Nothing is sent outside this server."); }
    set("cpRetention").textContent = st ? (st.retention_days ? tf("Saved conversations are deleted automatically after {0} days without activity.", st.retention_days) : t("Saved conversations are kept until you delete them.")) : "";
    if (st && st.workspace === "owner") loadAdmin(); else set("cpAdmin").hidden = true;
  }
  function bindSettings() {
    if (!set("cpSetEnabled")) return;
    const map = { cpSetEnabled: ["enabled", "checked"], cpSetLang: ["language", "value"], cpSetDetail: ["detail", "value"],
                  cpSetExpertise: ["expertise", "value"], cpSetHistory: ["history", "checked"], cpSetEvidence: ["evidence", "checked"] };
    Object.keys(map).forEach((id) => set(id).addEventListener("change", () => {
      prefs[map[id][0]] = set(id)[map[id][1]]; savePrefs();
      fab.hidden = !prefs.enabled; if (!prefs.enabled && S.open) close();
      toast(t("Copilot preferences saved"));
    }));
    set("cpClearAll").addEventListener("click", clearAll);
    set("cpAdmSave").addEventListener("click", async () => {
      try {
        await api("/api/copilot/admin", { method: "PUT", body: JSON.stringify({
          enabled: set("cpAdmEnabled").checked, model: set("cpAdmModel").value.trim(),
          max_tokens: parseInt(set("cpAdmTokens").value, 10) || 1100, retention_days: parseInt(set("cpAdmRetention").value, 10) || 0 }) });
        toast(t("Administrator settings saved")); bootstrap();
      } catch (e) { toast(e.message); }
    });
  }
  let adminLoaded = false;
  async function loadAdmin() {
    if (adminLoaded) return;
    try {
      const r = await api("/api/copilot/admin");
      adminLoaded = true;
      set("cpAdmin").hidden = false;
      set("cpAdmEnabled").checked = !!r.settings.enabled;
      set("cpAdmModel").value = r.settings.model || "";
      set("cpAdmModel").placeholder = r.provider.default_model || t("default model");
      set("cpAdmTokens").value = r.settings.max_tokens;
      set("cpAdmRetention").value = r.settings.retention_days;
      set("cpAdmProvider").textContent = r.provider.configured ? tf("Provider: {0}", r.provider.base_host) : t("No provider key configured on the server.");
    } catch (e) { set("cpAdmin").hidden = true; }
  }

  document.addEventListener("pentrix:lang", () => { adminLoaded = false; renderStatus(); if (S.open && !S.messages.length) renderEmpty(); });
  bindSettings();
  renderStatus();
  bootstrap();
  window.PXCopilot = { open, close, ask: (q, opts) => { open({ noFocus: true }); send(q, opts); } };
})();
