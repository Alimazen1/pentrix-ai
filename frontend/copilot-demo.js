/* PENTRIX AI landing — Copilot demonstration chat.
   A scripted, clearly labelled example about the public demo lab (not the visitor's data, not a live AI call). */
(function () {
  const box = document.getElementById("cplMsgs");
  const fig = document.getElementById("cplChat");
  if (!box || !fig) return;
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const lang = () => (document.documentElement.lang === "ar" ? "ar" : "en");
  const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

  // [text, kind] blocks. kind: p | li | code | note. {F1} renders as a source chip.
  const DEMOS = [
    {
      q: { en: "What should I fix first?", ar: "ماذا أصلح أولاً؟" },
      a: {
        en: [["Start with the confirmed issues that expose data, in this order:", "p"],
             ["**Exposed .env file** — Critical · CVSS 9.1 · confirmed by live replay {F1}", "li"],
             ["**Exposed database backup** — High · confirmed {F3}", "li"],
             ["**Database error disclosure (id)** — High · confirmed {F4}", "li"],
             ["Recommendation: rotate every secret from the .env file today. Deleting the file alone does not undo the exposure.", "note"]],
        ar: [["ابدأ بالثغرات المؤكَّدة التي تكشف بيانات، بهذا الترتيب:", "p"],
             ["**ملف ‎.env مكشوف** — حرجة · CVSS 9.1 · مؤكَّدة بإعادة التجربة الحية {F1}", "li"],
             ["**نسخة احتياطية مكشوفة لقاعدة البيانات** — عالية · مؤكَّدة {F3}", "li"],
             ["**كشف أخطاء قاعدة البيانات (id)** — عالية · مؤكَّدة {F4}", "li"],
             ["توصية: غيّر كل الأسرار الموجودة في ملف ‎.env اليوم. حذف الملف وحده لا يلغي كشفها.", "note"]],
      },
      src: [["F1", "Exposed .env environment file"], ["F3", "Exposed database backup"], ["F4", "Database error disclosure"]],
    },
    {
      q: { en: "Explain this vulnerability", ar: "اشرح هذه الثغرة" },
      a: {
        en: [["**CORS misconfiguration** {F5} — High · CVSS 7.1 · confirmed.", "p"],
             ["The site echoes any Origin back and allows credentials, so another website can read a logged-in visitor’s responses.", "p"],
             ["Fix: allow only your own origins.", "p"],
             ["app.use(cors({\n  origin: [\"https://shop.example\"],\n  credentials: true\n}));", "code"]],
        ar: [["**خطأ في إعداد CORS** {F5} — عالية · CVSS 7.1 · مؤكَّدة.", "p"],
             ["الموقع يعيد أي قيمة Origin ويسمح ببيانات الاعتماد، فيستطيع موقع آخر قراءة ردود الخادم لزائر مسجّل الدخول.", "p"],
             ["الإصلاح: اسمح بمصادرك أنت فقط.", "p"],
             ["app.use(cors({\n  origin: [\"https://shop.example\"],\n  credentials: true\n}));", "code"]],
      },
      src: [["F5", "CORS misconfiguration"]],
    },
    {
      q: { en: "Compare my last two reports", ar: "قارن آخر تقريرين" },
      a: {
        en: [["Between {S1} and {S2}: **16** no longer reported, **0** new, **1** still open.", "p"],
             ["Still open: the site is served over plain HTTP {F2}.", "li"],
             ["“No longer reported” is not a verified fix. Run a retest on each finding to mark it Fixed.", "note"]],
        ar: [["بين {S1} و{S2}: **16** لم تعد تظهر، **0** جديدة، **1** ما زالت مفتوحة.", "p"],
             ["ما زالت مفتوحة: الموقع يعمل عبر HTTP دون تشفير {F2}.", "li"],
             ["«لم تعد تظهر» ليست إصلاحاً مؤكَّداً. أعد اختبار كل ثغرة لتصبح حالتها «مُصلَحة».", "note"]],
      },
      src: [["S1", "northwind · before"], ["S2", "northwind · after"], ["F2", "Served over HTTP"]],
    },
  ];

  const inline = (s) => esc(s).replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>").replace(/\{((?:F|S)\d)\}/g, '<span class="cpl-ref">$1</span>');
  function blockHTML(text, kind) {
    if (kind === "code") return `<pre dir="ltr"><code>${esc(text)}</code></pre>`;
    if (kind === "li") return `<div class="cpl-li">${inline(text)}</div>`;
    if (kind === "note") return `<p class="cpl-reco">${inline(text)}</p>`;
    return `<p>${inline(text)}</p>`;
  }

  let token = 0;
  const wait = (ms, my) => new Promise((r) => setTimeout(() => r(my === token), ms));

  async function play(i) {
    const my = ++token;
    const d = DEMOS[i], L = lang();
    document.querySelectorAll(".cpl-prompts button").forEach((b) => b.setAttribute("aria-pressed", String(+b.dataset.demo === i)));
    box.innerHTML = "";
    const q = document.createElement("div");
    q.className = "cpl-q"; q.textContent = d.q[L];
    box.appendChild(q);
    const a = document.createElement("div");
    a.className = "cpl-a";
    a.innerHTML = `<span class="cpl-av"><img src="/static/pentrix-logo.png" alt="" width="18" height="18"></span><div class="cpl-body"><span class="cpl-tag">AI</span><div class="cpl-text"></div><div class="cpl-srcs"></div></div>`;
    const text = a.querySelector(".cpl-text");
    if (reduce) {
      box.appendChild(a);
      text.innerHTML = d.a[L].map(([t, k]) => blockHTML(t, k)).join("");
    } else {
      if (!(await wait(450, my))) return;
      const think = document.createElement("div");
      think.className = "cpl-think"; think.innerHTML = "<i></i><i></i><i></i>";
      box.appendChild(think);
      if (!(await wait(1100, my))) return;
      think.remove();
      box.appendChild(a);
      for (const [t, k] of d.a[L]) {
        if (k === "code") { text.insertAdjacentHTML("beforeend", blockHTML(t, k)); if (!(await wait(260, my))) return; continue; }
        const words = t.split(/(\s+)/);
        const holder = document.createElement("div");
        text.appendChild(holder);
        let acc = "";
        for (let w = 0; w < words.length; w += 2) {
          acc += words[w] + (words[w + 1] || "");
          holder.innerHTML = blockHTML(acc, k);
          if (!(await wait(32, my))) return;
        }
        if (!(await wait(120, my))) return;
      }
    }
    a.querySelector(".cpl-srcs").innerHTML = d.src.map(([r, l]) => `<span class="cpl-src"><b>${r}</b>${esc(l)}</span>`).join("");
  }

  document.querySelectorAll(".cpl-prompts button").forEach((b) => b.addEventListener("click", () => play(+b.dataset.demo)));
  document.addEventListener("pentrix:lang", () => { const cur = document.querySelector('.cpl-prompts [aria-pressed="true"]'); play(cur ? +cur.dataset.demo : 0); });
  if ("IntersectionObserver" in window && !reduce) {
    const io = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) { io.disconnect(); play(0); } }, { threshold: 0.35 });
    io.observe(fig);
  } else play(0);
})();
