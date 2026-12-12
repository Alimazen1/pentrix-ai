/* PENTRIX AI — live demo client, shared by the landing page and the /stage view.
   Starts (or joins) a real Light scan of the server's demo lab and streams its state by polling the public API. */
(function () {
  const API = "";
  async function req(path, opts) {
    let r;
    try { r = await fetch(API + path, opts); } catch (e) { throw new Error("network"); }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { const err = new Error(j.detail || r.statusText); err.status = r.status; throw err; }
    return j;
  }
  const STAGE_KEYS = ["target", "audit", "scan", "analysis", "finding", "evidence", "verification", "memory", "report"];
  const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const confirmed = (f) => f.verified === true || f.verified === 1 || String(f.verdict || "").toUpperCase() === "CONFIRMED";

  function watch(id, onUpdate, interval) {
    let stop = false, timer = null;
    const seen = new Map();
    async function tick() {
      if (stop) return;
      try {
        const d = await req("/api/scan/" + encodeURIComponent(id));
        const fresh = [], flipped = [];
        (d.findings || []).forEach((f) => {
          const was = seen.get(f.id);
          if (was === undefined) fresh.push(f);
          else if (!was && confirmed(f)) flipped.push(f);
          seen.set(f.id, confirmed(f));
        });
        const done = ["completed", "failed", "stopped", "error"].includes(d.status);
        onUpdate(d, { fresh, flipped, done });
        if (done) return;
      } catch (e) { /* transient: keep polling */ }
      timer = setTimeout(tick, interval || 650);
    }
    tick();
    return () => { stop = true; clearTimeout(timer); };
  }

  // keep file and path tokens such as ".env" or ".git/HEAD" left-to-right inside Arabic text
  const bidi = (s) => String(s || "").replace(/[\u2066-\u2069]/g, "").replace(/(^|[\s(])(\.[\w.\/-]+)/g, "$1\u200E$2\u200E");

  window.PXLive = {
    bidi,
    STAGE_KEYS, SEV_RANK, confirmed,
    status: () => req("/api/demo/live"),
    start: (variant) => req("/api/demo/live", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ variant: variant || "vulnerable" }) }),
    compare: (before, after) => req(`/api/demo/compare?before=${encodeURIComponent(before)}&after=${encodeURIComponent(after)}`),
    watch,
    pdfUrl: (id) => `/api/report/${encodeURIComponent(id)}?format=pdf`,
  };
})();
