/* PENTRIX AI — EN/AR localisation (English default, choice saved in localStorage "pentrix_lang") */
(function () {
  const KEY = "pentrix_lang";
  const AR = {
    /* ---------- shared / nav ---------- */
    "Features":"المزايا","How it works":"كيف يعمل","Safety":"الأمان","Depth":"العمق","FAQ":"الأسئلة الشائعة",
    "Launch Console":"افتح لوحة التحكم","See how it works":"شاهد كيف يعمل","Menu":"القائمة",
    "PENTRIX AI — Authorized Web Vulnerability Detection":"PENTRIX AI — كشف ثغرات الويب المصرّح به",
    "PENTRIX AI Console":"لوحة تحكم PENTRIX AI","404 — PENTRIX AI":"404 — PENTRIX AI",
    "PENTRIX AI runs staged, non-destructive assessments with verification gates, CVSS scoring, remediation lifecycle and per-target memory. Authorization required.":"يُجري PENTRIX AI تقييمات مرحلية غير تدميرية مع بوابات تحقق وتقييم CVSS ودورة معالجة وذاكرة لكل هدف. يتطلب تصريحًا مسبقًا.",
    /* ---------- landing ---------- */
    "Offensive Security · Verification Gates · CVSS":"الأمن الهجومي · بوابات التحقق · CVSS",
    "PENTRIX AI runs a staged assessment pipeline — audit, scan, score, verify, remember and report — with GET-only probes, ownership checks and a kill switch. Built for authorized testing.":"يشغّل PENTRIX AI مسار تقييم على مراحل — تدقيق، فحص، تقييم، تحقق، تذكّر، ثم تقرير — باستخدام طلبات GET فقط، والتحقق من الملكية، ومفتاح إيقاف فوري. مصمَّم للاختبار المصرّح به.",
    "Authorization required":"يتطلب تصريحًا","Non-destructive probes":"فحوص غير تدميرية","CVSS v3.1 · Case files":"CVSS v3.1 · ملفات الحالة",
    "pentrix · live session":"pentrix · جلسة مباشرة",
    "Built for serious assessments":"مصمَّم للتقييمات الجادة",
    "Everything from coverage ledger to remediation retest — in one console.":"كل شيء من سجل التغطية إلى إعادة اختبار الإصلاح — في لوحة تحكم واحدة.",
    "Live staged pipeline":"مسار مرحلي مباشر",
    "Nine stages stream into the session UI: Target → Audit → Scan → Analysis → Finding → Evidence → Verification → Memory → Report.":"تسع مراحل تظهر مباشرة في واجهة الجلسة: الهدف ← التدقيق ← الفحص ← التحليل ← الثغرة ← الدليل ← التحقق ← الذاكرة ← التقرير.",
    "Verification gates":"بوابات التحقق",
    "Every finding is replayed against the live target. Confirmed or Unverified — never silently dropped.":"تُعاد تجربة كل ثغرة على الهدف المباشر. مؤكَّدة أو غير مؤكَّدة — ولا تُحذف أي نتيجة بصمت.",
    "CVSS + case file":"CVSS + ملف الحالة",
    "Base score, vector, evidence hash, probe and ready-fix snippets mapped to OWASP, ATT&CK, SOC 2 and ISO 27001.":"الدرجة الأساسية والمتجه وبصمة الدليل والفحص ومقتطفات إصلاح جاهزة، مربوطة بمعايير OWASP وATT&CK وSOC 2 وISO 27001.",
    "Coverage ledger":"سجل التغطية",
    "Pending, Testing, Tested-Safe or Tested-Vulnerable for every asset in scope.":"قيد الانتظار، قيد الاختبار، آمن بعد الاختبار، أو مصاب بعد الاختبار — لكل أصل ضمن النطاق.",
    "Evidence player":"مشغّل الأدلة",
    "Numbered T+00s exploit-path steps with request/response excerpts — play, pause, step through.":"خطوات مسار الاستغلال مرقّمة زمنيًا (T+00s) مع مقتطفات من الطلب والاستجابة — تشغيل وإيقاف وتنقّل خطوة بخطوة.",
    "Remediation lifecycle":"دورة المعالجة",
    "Open → Fix Deployed → Retest → Fixed or Still Vulnerable, with timeline history.":"مفتوحة ← تم نشر الإصلاح ← إعادة الاختبار ← تم الإصلاح أو لا تزال مصابة، مع سجل زمني.",
    "Per-target memory":"ذاكرة لكل هدف",
    "Yield scores strengthen what pays off and decay what goes stale across scans.":"درجات العائد تعزّز ما ينجح وتُضعف ما يتقادم عبر عمليات الفحص.",
    "Ownership + kill switch":"الملكية + مفتاح الإيقاف",
    "DNS TXT proof for non-demo targets. Stop a running scan mid-step.":"إثبات عبر سجل DNS TXT للأهداف غير التجريبية. أوقف أي فحص جارٍ في منتصف الخطوة.",
    "Attack":"الهجوم","Verify":"التحقق","Fix":"الإصلاح","Retest":"إعادة الاختبار",
    "Safe, layered probes map the perimeter and application surface.":"فحوص آمنة متعددة الطبقات ترسم المحيط وسطح التطبيق.",
    "Each finding is replayed. Gates mark Confirmed or Unverified.":"تُعاد تجربة كل ثغرة، وتصنّفها البوابات مؤكَّدة أو غير مؤكَّدة.",
    "Developer-ready snippets and standards mapping guide remediation.":"مقتطفات جاهزة للمطوّرين وربط بالمعايير يوجّهان عملية المعالجة.",
    "One click re-runs the probe and updates the lifecycle state.":"نقرة واحدة تعيد تشغيل الفحص وتحدّث حالة دورة المعالجة.",
    "Safety & guardrails":"الأمان وضوابط الحماية",
    "Authorization gate":"بوابة التصريح","Ownership proof":"إثبات الملكية","Command checker":"مدقّق الأوامر","Kill switch":"مفتاح الإيقاف",
    "Destructive methods and patterns are blocked before any request is sent.":"تُحظر الأساليب والأنماط التدميرية قبل إرسال أي طلب.",
    "Stop a running scan between requests; the audit log records the halt.":"أوقف الفحص الجاري بين الطلبات، ويسجّل سجل التدقيق عملية الإيقاف.",
    "Depth layers":"طبقات العمق",
    "Scan mode":"وضع الفحص","Light — passive built-in checks":"خفيف — فحوصات مدمجة سلبية",
    "Deep — + asset discovery, CVE matching & nuclei templates (owner / DNS-verified only)":"عميق — + اكتشاف الأصول ومطابقة CVE وقوالب nuclei (للمالك أو النطاقات الموثّقة بـ DNS فقط)",
    "Deep mode discovers subdomains and hidden paths, fingerprints technologies and matches their versions to known CVEs (NVD + CISA KEV), then runs thousands of read-only nuclei templates. It can take up to 30 minutes.":"الوضع العميق يكتشف النطاقات الفرعية والمسارات المخفية، ويتعرّف على التقنيات ويطابق إصداراتها مع ثغرات CVE المعروفة (NVD + CISA KEV)، ثم يشغّل آلاف قوالب nuclei للقراءة فقط. قد يستغرق حتى 30 دقيقة.",
    "Aggressive — + ACTIVE exploitation (SSTI, LFI, SQLi, RCE, SSRF, XXE, XSS, JWT…) (owner / DNS-verified only)":"هجومي — + استغلال فعّال (SSTI، LFI، SQLi، RCE، SSRF، XXE، XSS، JWT…) (للمالك أو النطاقات الموثّقة بـ DNS فقط)",
    "⚠ Aggressive mode sends real exploitation payloads (GET/POST) to confirm vulnerabilities. Use it ONLY on targets you own or have verified via DNS TXT. It never runs destructive methods or DoS, but it actively attacks the target. Not available on demo targets.":"⚠ الوضع الهجومي يرسل حمولات استغلال حقيقية (GET/POST) لتأكيد الثغرات. استخدمه فقط على أهداف تملكها أو أثبتّ ملكيتها عبر سجل DNS TXT. لا يستخدم أبدًا طرقًا مدمِّرة أو هجمات حجب الخدمة، لكنه يهاجم الهدف فعليًا. غير متاح على الأهداف التجريبية.",
    "Active Exploitation Evidence (Aggressive mode)":"أدلة الاستغلال الفعّال (الوضع الهجومي)",
    "Active exploitation (aggressive mode)":"استغلال فعّال (الوضع الهجومي)",
    "Technologies":"التقنيات","Discovered assets":"الأصول المكتشفة","No technologies identified.":"لم يتم التعرّف على أي تقنية.",
    "{0} CVEs":"{0} ثغرة CVE","confirmed by nuclei":"مؤكَّدة بواسطة nuclei","potential (version-based)":"محتملة (حسب الإصدار)",
    "wildcard DNS detected":"تم اكتشاف DNS شامل (wildcard)",
    "Scope *.{0} · {1} names from passive sources · {2} live subdomains · {3} paths":"النطاق *.{0} · {1} اسمًا من مصادر سلبية · {2} نطاقًا فرعيًا نشطًا · {3} مسارًا",
    "Deep — + nuclei templates (owner / DNS-verified only)":"عميق — + قوالب nuclei (للمالك أو النطاقات الموثّقة بـ DNS فقط)",
    "Deep mode runs thousands of read-only nuclei templates (CVEs, misconfigurations, exposures). It can take up to 25 minutes.":"الوضع العميق يشغّل آلاف قوالب nuclei للقراءة فقط (ثغرات CVE، أخطاء الإعداد، الملفات المكشوفة). قد يستغرق حتى 25 دقيقة.",
    "Layer 1 — Perimeter":"الطبقة 1 — المحيط","Layer 2 — Application":"الطبقة 2 — التطبيق",
    "Layer 3 — Authenticated":"الطبقة 3 — بعد تسجيل الدخول","Layer 4 — Business logic":"الطبقة 4 — منطق الأعمال",
    "Layer 5 — Chained simulation":"الطبقة 5 — محاكاة متسلسلة","Coming soon":"قريبًا",
    "TLS/headers · DNS · exposed paths · cookies":"TLS/الترويسات · DNS · المسارات المكشوفة · ملفات تعريف الارتباط",
    "XSS · SQLi errors · CORS · IDOR/SSRF indicators":"XSS · أخطاء SQLi · CORS · مؤشرات IDOR/SSRF",
    "Inside the console":"داخل لوحة التحكم",
    "Dashboard · Live Session · Findings · Coverage · Memory":"لوحة المعلومات · الجلسة المباشرة · الثغرات · التغطية · الذاكرة",
    "Is this only for authorized testing?":"هل الأداة مخصّصة للاختبار المصرّح به فقط؟",
    "Are probes destructive?":"هل الفحوص تدميرية؟",
    "No. Probes are GET-only, rate-limited and inspected by the command checker. Destructive methods and patterns are blocked.":"لا. الفحوص تستخدم طلبات GET فقط، ومحدودة المعدّل، ويفحصها مدقّق الأوامر. وتُحظر الأساليب والأنماط التدميرية.",
    "Do I need an API key?":"هل أحتاج إلى مفتاح API؟",
    "No. The offline rule-based engine runs fully without an LLM key. An optional key enables richer executive summaries.":"لا. يعمل المحرّك المعتمد على القواعد بالكامل دون مفتاح نموذج لغوي، ومفتاح اختياري يتيح ملخصات تنفيذية أغنى.",
    "What is a demo target?":"ما هو الهدف التجريبي؟",
    "Public labs such as demo.testfire.net skip ownership proof and are labelled Demo target in the console.":"المختبرات العامة مثل demo.testfire.net لا تحتاج إلى إثبات ملكية، وتظهر في لوحة التحكم بعلامة «هدف تجريبي».",
    "Ready to assess a target you own?":"هل أنت مستعد لتقييم هدف تملكه؟",
    "Launch the console, confirm authorization, pick depth layers and run a staged session.":"افتح لوحة التحكم، وأكّد التصريح، واختر طبقات العمق، ثم شغّل جلسة مرحلية.",
    "PENTRIX AI":"PENTRIX AI","— authorized web vulnerability detection.":"— كشف ثغرات الويب المصرّح به.",
    "This page is outside the authorized scope.":"هذه الصفحة خارج النطاق المصرّح به.","Back to home":"العودة إلى الرئيسية",
    /* ---------- app: nav / topbar ---------- */
    "Dashboard":"لوحة المعلومات","New Scan":"فحص جديد","Live Session":"الجلسة المباشرة","Findings":"الثغرات",
    "Coverage":"التغطية","Memory":"الذاكرة","Ownership":"الملكية","Console":"لوحة التحكم",
    "Collapse":"طيّ القائمة","Marketing site":"الموقع الرئيسي","Search findings…":"ابحث في الثغرات…","Stop scan":"إيقاف الفحص",
    "Online":"متصل","Down":"متوقف","Offline":"غير متصل",
    /* ---------- dashboard ---------- */
    "Confirmed":"مؤكَّدة","Assets covered":"الأصول المغطّاة","Latest risk":"آخر مستوى خطورة",
    "Severity mix":"توزيع الخطورة","Findings over sessions":"الثغرات عبر الجلسات","Recent scans":"آخر عمليات الفحص",
    "No scans yet — press":"لا توجد عمليات فحص بعد — اضغط","to start.":"للبدء.",
    "No session history yet":"لا يوجد سجل جلسات بعد","ID":"المعرّف","Target":"الهدف","Status":"الحالة","Progress":"التقدّم",
    "Pending":"قيد الانتظار","Testing":"قيد الاختبار","Tested-Safe":"آمن بعد الاختبار","Tested-Vulnerable":"مصاب بعد الاختبار",
    "Safe":"آمن","Vulnerable":"مصاب",
    /* ---------- statuses ---------- */
    "queued":"في الطابور","running":"قيد التشغيل","completed":"مكتمل","failed":"فشل","stopped":"متوقف","error":"خطأ","idle":"خامل",
    "Critical":"حرجة","High":"عالية","Medium":"متوسطة","Low":"منخفضة","Info":"معلوماتية",
    "CRITICAL":"حرجة","HIGH":"عالية","MEDIUM":"متوسطة","LOW":"منخفضة","INFO":"معلوماتية",
    "critical":"حرجة","high":"عالية","medium":"متوسطة","low":"منخفضة","info":"معلوماتية",
    "CONFIRMED":"مؤكَّدة","UNVERIFIED":"غير مؤكَّدة","PENDING":"قيد الانتظار",
    "Open":"مفتوحة","Fix Deployed":"تم نشر الإصلاح","Retesting":"قيد إعادة الاختبار","Fixed":"تم الإصلاح","Still Vulnerable":"لا تزال مصابة",
    /* ---------- new scan ---------- */
    "Authorized testing only":"للاختبار المصرّح به فقط","Target URL":"رابط الهدف (URL)",
    "Layer 3 — Authenticated (Coming soon)":"الطبقة 3 — بعد تسجيل الدخول (قريبًا)",
    "Layer 4 — Business logic (Coming soon)":"الطبقة 4 — منطق الأعمال (قريبًا)",
    "Layer 5 — Chained simulation (Coming soon)":"الطبقة 5 — محاكاة متسلسلة (قريبًا)",
    "I confirm I am legally authorized to test this target.":"أؤكّد أنني مصرَّح لي قانونيًا باختبار هذا الهدف.",
    "Run assessment":"ابدأ التقييم","Waiting…":"بانتظار البدء…",
    "Demo target — ownership proof skipped.":"هدف تجريبي — لا يلزم إثبات الملكية.",
    "Non-demo target — DNS TXT ownership proof required.":"هدف غير تجريبي — يلزم إثبات الملكية عبر سجل DNS TXT.",
    "Owner mode — DNS ownership verification bypassed (authorized targets only).":"وضع المالك — تم تجاوز التحقق من الملكية عبر DNS (للأهداف المصرّح بها فقط).",
    "Authorization confirmation is required":"يجب تأكيد التصريح أولًا",
    "Stage: {0} · {1} · {2}%":"المرحلة: {0} · {1} · {2}%",
    "Scan started: {0}":"بدأ الفحص: {0}","Demo target · ":"هدف تجريبي · ","Stop requested":"تم طلب الإيقاف",
    "Scan completed":"اكتمل الفحص","Scan stopped":"توقّف الفحص","Scan failed: {0}":"فشل الفحص: {0}",
    /* ---------- session ---------- */
    "No active session":"لا توجد جلسة نشطة","Pipeline idle":"المسار في وضع الخمول","Operations Log":"سجل العمليات",
    "Summary":"الملخص","Summary appears when the scan finishes.":"يظهر الملخص عند انتهاء الفحص.",
    "Attack classes appear during the scan":"تظهر فئات الهجوم أثناء الفحص",
    "{0} · {1}session {2}":"الجلسة {2} · {1}{0}",
    "Risk: {0} ({1}/100)":"الخطورة: {0} ({1}/100)","Top CVSS: {0}":"أعلى CVSS: {0}",
    "✔ {0} confirmed":"✔ {0} مؤكَّدة","◌ {0} unverified":"◌ {0} غير مؤكَّدة",
    "Audit":"التدقيق","Scan":"الفحص","Analysis":"التحليل","Finding":"الثغرة","Evidence":"الدليل","Verification":"التحقق","Report":"التقرير",
    /* ---------- findings ---------- */
    "All severities":"كل مستويات الخطورة","All verdicts":"كل الأحكام","All lifecycle":"كل مراحل المعالجة",
    "Severity":"الخطورة","Title":"العنوان","CVSS":"CVSS","Verdict":"الحكم","Lifecycle":"دورة المعالجة",
    "No findings yet.":"لا توجد ثغرات بعد.","No findings match.":"لا توجد ثغرات مطابقة.",
    "AI verification":"التحقق بالذكاء الاصطناعي","AI remediation":"المعالجة بالذكاء الاصطناعي","use the static fix below":"استخدم الإصلاح الثابت أدناه","Priority":"الأولوية","Effort":"الجهد","Root cause":"السبب الجذري","Example":"مثال","References":"المراجع","AI unavailable":"الذكاء الاصطناعي غير متاح","finding kept as confirmed by live replay":"أُبقيت النتيجة مؤكدة عبر إعادة التنفيذ الحي","True positive":"إيجابية حقيقية","Likely false positive":"إيجابية كاذبة محتملة","confidence":"الثقة","Proof of Concept":"إثبات المفهوم","Expected":"النتيجة المتوقعة","PoC withheld by safety filter":"حُجب إثبات المفهوم بواسطة مرشح الأمان","Close":"إغلاق","Details":"التفاصيل","Standards":"المعايير","Ready fix":"الإصلاح الجاهز","Prev":"السابق","Play":"تشغيل","Pause":"إيقاف مؤقت","Next":"التالي",
    "Mark fix deployed":"تعليم كـ«تم نشر الإصلاح»","Case file":"ملف الحالة","Probe":"الفحص","Gate":"البوابة","Hash":"البصمة",
    "No exploit path steps.":"لا توجد خطوات لمسار الاستغلال.","Marked Fix Deployed":"تم التعليم: تم نشر الإصلاح",
    "Retesting…":"جارٍ إعادة الاختبار…","Retest: {0}":"إعادة الاختبار: {0}",
    /* ---------- coverage / memory ---------- */
    "Coverage Ledger":"سجل التغطية","No coverage data yet.":"لا توجد بيانات تغطية بعد.","Asset":"الأصل","Kind":"النوع","State":"الحالة",
    "endpoint":"نقطة نهاية","Target Memory":"ذاكرة الهدف","learned facts":"معلومات مكتسبة","scans":"عمليات فحص",
    "fertile":"مثمرة","barren":"غير مثمرة","No memory yet.":"لا توجد ذاكرة بعد.",
    "Decay ×{0} per scan · {1}-day half-life.":"معامل التلاشي ×{0} لكل فحص · نصف عمر {1} يومًا.",
    /* ---------- ownership / owner mode ---------- */
    "Ownership verification":"التحقق من الملكية","Host":"النطاق (Host)","Issue token":"إصدار رمز",
    "Issue a token to see publish instructions.":"أصدِر رمزًا لعرض تعليمات النشر.",
    "Token issued":"تم إصدار الرمز","Ownership verified":"تم التحقق من الملكية","Not verified":"لم يتم التحقق",
    "Owner mode":"وضع المالك","Locked":"مقفل","Unlocked":"مفتوح",
    "The owner of this PENTRIX instance can scan authorized targets without DNS verification. Enter the owner token to unlock it in this browser.":"يمكن لمالك نسخة PENTRIX هذه فحص الأهداف المصرّح بها دون التحقق عبر DNS. أدخل رمز المالك لتفعيل هذا الوضع في هذا المتصفح.",
    "Owner token":"رمز المالك","Unlock owner mode":"تفعيل وضع المالك","Lock":"قفل",
    "Owner mode unlocked":"تم تفعيل وضع المالك","Owner mode locked":"تم قفل وضع المالك",
    "Publish this DNS TXT record on {0}:":"انشر سجل DNS TXT التالي على {0}:",
    "Type: TXT · Name: {0} · Value:":"النوع: TXT · الاسم: {0} · القيمة:",
    "The TXT record must stay in place: it is re-checked every time a scan starts.":"يجب أن يبقى سجل TXT موجودًا، إذ يُعاد التحقق منه عند بدء كل فحص.",
    "Ownership verified for {0} (method: {1}).":"تم التحقق من ملكية {0} (الطريقة: {1}).",
    "Not verified yet for {0}. DNS changes can take a few minutes to propagate.":"لم يتم التحقق من {0} بعد. قد يستغرق انتشار تغييرات DNS بضع دقائق.",
    "TXT records found:":"سجلات TXT الموجودة:","(none)":"(لا يوجد)",
    /* ---------- backend errors (translated client-side) ---------- */
    "Invalid owner token":"رمز المالك غير صحيح",
    "Ownership proof required. Issue a token in the Ownership page (or /api/ownership/issue), publish it as a DNS TXT record pentrix-verify=<token> on the host, then start the scan.":"يلزم إثبات الملكية. أصدِر رمزًا من صفحة «الملكية»، وانشره كسجل DNS TXT بالقيمة pentrix-verify=<token> على النطاق، ثم ابدأ الفحص.",
    "Ownership not proven. Publish the DNS TXT record pentrix-verify=<token> on the host, then retry.":"لم تثبت الملكية. انشر سجل DNS TXT بالقيمة pentrix-verify=<token> على النطاق ثم أعد المحاولة.",
    "For safety, local/internal addresses cannot be scanned. Use an authorized public target.":"لأسباب أمنية لا يمكن فحص العناوين المحلية أو الداخلية. استخدم هدفًا عامًا مصرّحًا به.",
    "target_url is required":"رابط الهدف مطلوب","Invalid target URL":"رابط الهدف غير صالح","Invalid host":"اسم النطاق غير صالح",
    "Scan not found":"الفحص غير موجود","Not Found":"غير موجود","Internal Server Error":"خطأ داخلي في الخادم",
    "Failed to fetch":"تعذّر الاتصال بالخادم",
    /* ---------- UI v3: auth session, engines, summary, mode gate ---------- */
    "Authenticated session":"جلسة مصادَق عليها",
    "(optional)":"(اختياري)",
    "Scan as a logged-in user to reach pages behind login. Credentials are sent only with this scan request, used in server memory for this scan, and never stored in this browser, the database or the report.":"افحص كمستخدم مسجَّل الدخول للوصول إلى الصفحات المحمية. تُرسَل بيانات الدخول مع طلب هذا الفحص فقط، وتُستخدم في ذاكرة الخادم أثناء الفحص، ولا تُخزَّن أبدًا في هذا المتصفح أو قاعدة البيانات أو التقرير.",
    "Applied only on the owner instance or on DNS-verified domains — ignored for demo targets.":"تُطبَّق فقط في نسخة المالك أو على النطاقات الموثّقة عبر DNS — وتُتجاهل في الأهداف التجريبية.",
    "Session type":"نوع الجلسة",
    "None (unauthenticated)":"بدون (غير مصادَق)",
    "Cookies":"ملفات تعريف الارتباط (Cookies)",
    "Bearer token":"رمز Bearer",
    "Custom headers":"ترويسات مخصّصة",
    "Form login":"تسجيل دخول عبر نموذج",
    "Cookie header":"قيمة ترويسة Cookie",
    "Sent as: Authorization: Bearer <token>":"يُرسَل بالشكل: Authorization: Bearer <token>",
    "Custom headers (one per line, Name: value)":"ترويسات مخصّصة (واحدة في كل سطر، الاسم: القيمة)",
    "Login URL (must be in scope)":"رابط تسجيل الدخول (يجب أن يكون ضمن النطاق)",
    "Username field name":"اسم حقل اسم المستخدم",
    "Password field name":"اسم حقل كلمة المرور",
    "Username":"اسم المستخدم",
    "Password":"كلمة المرور",
    "Extra form fields (optional, one per line, name=value)":"حقول إضافية للنموذج (اختياري، واحد في كل سطر، name=value)",
    "Clear form":"مسح النموذج",
    "Clear session / New scan":"مسح الجلسة / فحص جديد",
    "JSON":"JSON",
    "Download HTML":"تنزيل HTML",
    "All engines":"كل المحرّكات",
    "Engine":"المحرّك",
    "Built-in":"مدمج",
    "Discovery":"الاكتشاف",
    "CVE match":"مطابقة CVE",
    "Aggressive":"هجومي",
    "nuclei":"nuclei",
    "nmap":"nmap",
    "sqlmap":"sqlmap",
    "Confirm Aggressive scan":"تأكيد الفحص الهجومي",
    "Aggressive mode sends real exploitation payloads (SQLi, XSS, LFI, SSTI, SSRF…) and runs sqlmap against the target. Only continue if you own this target or have written permission to attack it.":"يرسل الوضع الهجومي حمولات استغلال حقيقية (SQLi، XSS، LFI، SSTI، SSRF…) ويشغّل sqlmap على الهدف. تابع فقط إذا كنت تملك هذا الهدف أو لديك إذن مكتوب بمهاجمته.",
    "Cancel":"إلغاء",
    "I am authorized — start Aggressive scan":"أنا مصرَّح لي — ابدأ الفحص الهجومي",
    "Aggressive scan cancelled":"تم إلغاء الفحص الهجومي",
    "Mode: {0}":"الوضع: {0}",
    "Light":"خفيف",
    "Deep":"عميق",
    "🔐 Authenticated session active ({0})":"🔐 الجلسة المصادَق عليها مفعّلة ({0})",
    "🔐 Authenticated session requested ({0})":"🔐 تم طلب جلسة مصادَق عليها ({0})",
    "⚠ Authenticated session was not applied — check the operations log":"⚠ لم تُطبَّق الجلسة المصادَق عليها — راجع سجل العمليات",
    "Cookies / headers":"Cookies / ترويسات",
    "AI-generated summary":"ملخص مولَّد بالذكاء الاصطناعي",
    "Template summary":"ملخص قالبي",
    "Engine results":"نتائج المحرّكات",
    "Built-in: {0}":"مدمج: {0}",
    "nuclei: {0}":"nuclei: {0}",
    "Discovery: {0}":"الاكتشاف: {0}",
    "CVE match: {0}":"مطابقة CVE: {0}",
    "katana URLs: {0}":"روابط katana: {0}",
    "Open ports (nmap): {0}":"منافذ مفتوحة (nmap): {0}",
    "Aggressive: {0}":"هجومي: {0}",
    "sqlmap: {0}":"sqlmap: {0}",
    "Deep engines time: {0}s":"زمن المحرّكات العميقة: {0} ث",
    "Open ports & services (nmap)":"المنافذ والخدمات المفتوحة (nmap)",
    "{0} open port(s)":"{0} منفذ مفتوح",
    "Port":"المنفذ",
    "Service":"الخدمة",
    "Product / version":"المنتج / الإصدار",
    "Request":"الطلب",
    "Payload / body":"الحمولة / المتن",
    "Request headers":"ترويسات الطلب",
    "Detection":"طريقة الكشف",
    "Injection point":"نقطة الحقن",
    "Replay":"إعادة التجربة",
    "Request data":"بيانات الطلب",
    "Parameter":"المعامل",
    "Place":"الموضع",
    "DBMS":"نظام قاعدة البيانات",
    "Techniques":"التقنيات المستخدمة",
    "Payload titles":"عناوين الحمولات",
    "Current user":"المستخدم الحالي",
    "Current database":"قاعدة البيانات الحالية",
    "DBA":"صلاحيات DBA",
    "DB hostname":"اسم مضيف قاعدة البيانات",
    "Port scan evidence (nmap)":"أدلة فحص المنافذ (nmap)",
    "IP":"IP",
    "Deep and Aggressive are unavailable: the nuclei engine is not ready on this server.":"الوضعان العميق والهجومي غير متاحين: محرّك nuclei غير جاهز على هذا الخادم.",
    "Owner mode unlocked — Deep and Aggressive are available on authorized targets.":"وضع المالك مفعّل — الوضعان العميق والهجومي متاحان على الأهداف المصرّح بها.",
    "Deep and Aggressive are disabled for demo targets unless owner mode is unlocked.":"الوضعان العميق والهجومي معطّلان للأهداف التجريبية ما لم يُفعَّل وضع المالك.",
    "Deep and Aggressive need owner mode (Ownership page) or a DNS-verified domain.":"يتطلب الوضعان العميق والهجومي وضع المالك (صفحة الملكية) أو نطاقًا موثّقًا عبر DNS.",
    "nuclei ready · templates {0}":"nuclei جاهز · القوالب {0}",
    "nuclei unavailable":"nuclei غير متاح",
    "Owner mode: unlocked":"وضع المالك: مفعّل",
    "Owner mode: locked":"وضع المالك: مقفل",
    "Invalid line (expected {0}): {1}":"سطر غير صالح (المتوقع {0}): {1}",
    "Enter the Cookie header value.":"أدخل قيمة ترويسة Cookie.",
    "Enter the bearer token.":"أدخل رمز Bearer.",
    "Enter at least one header.":"أدخل ترويسة واحدة على الأقل.",
    "Too many headers (max 20).":"عدد الترويسات كبير جدًا (الحد الأقصى 20).",
    "Fill in all form-login fields.":"املأ جميع حقول تسجيل الدخول عبر النموذج.",
    /* ---------- professional PDF ---------- */
    "تنزيل PDF احترافي / Professional PDF":"تنزيل PDF احترافي / Professional PDF",
    "Professional PDF":"PDF احترافي",
    /* ---------- landing v2 (modes, engines, reports, accurate claims) ---------- */
    "Modes":"الأوضاع",
    "Engines":"المحرّكات",
    "Reports":"التقارير",
    "Compare scan modes":"قارن أوضاع الفحص",
    "Authorized Offensive Security · Live Verification · Bilingual Reports":"أمن هجومي مصرّح به · تحقق حيّ · تقارير ثنائية اللغة",
    "PENTRIX AI runs a staged assessment pipeline — Light, Deep or Aggressive — with live re-execution gates, authenticated scanning, ownership checks and a kill switch. Built only for targets you are authorized to test.":"يشغّل PENTRIX AI مسار تقييم مرحلي — خفيف أو عميق أو هجومي — مع بوابات إعادة تنفيذ حيّة، وفحص مصادَق، والتحقق من الملكية، ومفتاح إيقاف. مصمَّم فقط للأهداف المصرّح لك باختبارها.",
    "Live verification gates":"بوابات تحقق حيّة",
    "AR + EN reports":"تقارير عربية وإنجليزية",
    "Three scan modes":"ثلاثة أوضاع للفحص",
    "Pick the intensity that matches your authorization and risk appetite. Safety controls stay on in every mode.":"اختر الشدة التي تناسب تصريحك ومستوى المخاطرة. ضوابط الأمان تبقى مفعّلة في كل وضع.",
    "Minutes":"دقائق",
    "Up to ~30 min":"حتى نحو 30 دقيقة",
    "Authorized only":"للمصرّح فقط",
    "Fast baseline":"خط أساس سريع",
    "Read-only depth":"عمق للقراءة فقط",
    "Active exploitation":"استغلال فعّال",
    "Passive built-in checks for perimeter and application hygiene — TLS/headers, cookies, exposed paths, XSS/SQLi indicators and more.":"فحوصات مدمجة سلبية لمحيط التطبيق ونظافته — TLS/الترويسات، الكوكيز، المسارات المكشوفة، مؤشرات XSS/SQLi وغيرها.",
    "Everything in Light, plus asset discovery, technology fingerprinting with NVD/KEV CVE matching, katana crawl, nmap and thousands of read-only nuclei templates. GET-oriented and non-intrusive.":"كل ما في الوضع الخفيف، إضافةً إلى اكتشاف الأصول، وبصمة التقنيات مع مطابقة CVE عبر NVD/KEV، وزحف katana، وnmap، وآلاف قوالب nuclei للقراءة فقط. موجَّه لطلبات GET وغير تدخّلي.",
    "Everything in Deep, plus non-destructive active exploitation payloads (SSTI, LFI, SQLi, RCE, SSRF, XXE, XSS, JWT…) and sqlmap confirmation. Never DoS or destructive methods — still gated to owner / DNS-verified targets.":"كل ما في الوضع العميق، إضافةً إلى حمولات استغلال فعّال غير تدميرية (SSTI، LFI، SQLi، RCE، SSRF، XXE، XSS، JWT…) وتأكيد sqlmap. بلا حجب خدمة ولا أساليب مدمِّرة — وما زال مقيَّدًا بالمالك أو النطاقات الموثّقة عبر DNS.",
    "Built-in Layer 1 + Layer 2 probes":"فحوصات الطبقات 1 و2 المدمجة",
    "Rate-limited, non-destructive":"محدودة المعدّل وغير تدميرية",
    "Ideal for first pass & demos":"مثالي للجولة الأولى والعروض",
    "subfinder · httpx · ffuf · katana":"subfinder · httpx · ffuf · katana",
    "nuclei (read-only templates)":"nuclei (قوالب قراءة فقط)",
    "nmap ports/services · tech → CVE":"منافذ/خدمات nmap · تقنية ← CVE",
    "Owner instance or DNS-verified domains":"نسخة المالك أو نطاقات موثّقة عبر DNS",
    "Deep engines + active checks":"محرّكات العمق + فحوص فعّالة",
    "sqlmap for advanced SQLi":"sqlmap لتأكيد حقن SQL المتقدم",
    "Not available on demo targets":"غير متاح على الأهداف التجريبية",
    "Confirm in the console before start":"أكّد في لوحة التحكم قبل البدء",
    "Everything in one console":"كل شيء في لوحة تحكم واحدة",
    "From discovery to a professional bilingual PDF — staged, verified and ready for remediation.":"من الاكتشاف إلى PDF احترافي ثنائي اللغة — مرحلي ومُتحقَّق منه وجاهز للمعالجة.",
    "Authenticated scanning":"فحص مصادَق عليه",
    "Scan as a logged-in user with cookies, bearer tokens, custom headers or form login. Credentials stay in memory for that scan only.":"افحص كمستخدم مسجَّل الدخول عبر الكوكيز أو رموز Bearer أو ترويسات مخصّصة أو تسجيل دخول بنموذج. تبقى بيانات الدخول في الذاكرة لهذا الفحص فقط.",
    "Asset discovery":"اكتشاف الأصول",
    "Passive subdomains (subfinder), live probing (httpx), content discovery (ffuf) and in-scope crawling with katana.":"نطاقات فرعية سلبية (subfinder)، واستكشاف حي (httpx)، واكتشاف محتوى (ffuf)، وزحف ضمن النطاق بـ katana.",
    "nuclei + CVE matching":"nuclei + مطابقة CVE",
    "Thousands of curated read-only nuclei templates, plus technology fingerprinting matched to NVD and CISA KEV.":"آلاف قوالب nuclei منتقاة للقراءة فقط، إضافةً إلى بصمة التقنيات المطابقة مع NVD وCISA KEV.",
    "nmap + sqlmap":"nmap + sqlmap",
    "Perimeter port/service inventory with nmap. Advanced SQLi confirmation with sqlmap in Aggressive mode.":"جرد المنافذ والخدمات بـ nmap. وتأكيد متقدم لحقن SQL بـ sqlmap في الوضع الهجومي.",
    "Full Arabic UI (RTL)":"واجهة عربية كاملة (RTL)",
    "Switch the entire console and landing page to Arabic with proper right-to-left layout — saved in your browser.":"بدّل لوحة التحكم والصفحة الرئيسية بالكامل إلى العربية مع تخطيط من اليمين لليسار — ويُحفظ في متصفحك.",
    "Engines under the hood":"المحرّكات تحت الغطاء",
    "Industry-grade open-source tooling, orchestrated with budgets, scope guards and live verification.":"أدوات مفتوحة المصدر بمستوى صناعي، منسَّقة بميزانيات زمنية وحراس نطاق وتحقق حيّ.",
    "Read-only templates":"قوالب قراءة فقط",
    "Passive DNS":"DNS سلبي",
    "Live probing":"استكشاف حي",
    "Content discovery":"اكتشاف المحتوى",
    "In-scope crawler":"زاحف ضمن النطاق",
    "Ports & services":"المنافذ والخدمات",
    "Aggressive SQLi":"حقن SQL هجومي",
    "CVE matching":"مطابقة CVE",
    "A repeatable pipeline from authorization to a remediable report.":"مسار قابل للتكرار من التصريح إلى تقرير قابل للمعالجة.",
    "Authorize":"التصريح",
    "Choose mode":"اختيار الوضع",
    "Scan & verify":"الفحص والتحقق",
    "Report & fix":"التقرير والإصلاح",
    "Confirm permission. Non-demo targets need DNS TXT ownership proof (or owner mode on this instance).":"أكّد التصريح. الأهداف غير التجريبية تحتاج إثبات ملكية عبر DNS TXT (أو وضع المالك في هذه النسخة).",
    "Light for a fast baseline, Deep for read-only depth, Aggressive for authorized active exploitation.":"خفيف لخط أساس سريع، وعميق للعمق بالقراءة فقط، وهجومي للاستغلال الفعّال المصرّح به.",
    "Engines run under scope and rate limits. Every finding is replayed live → Confirmed or Unverified.":"تعمل المحرّكات ضمن النطاق وحدود المعدّل. وتُعاد تجربة كل ثغرة حيًّا ← مؤكَّدة أو غير مؤكَّدة.",
    "Bilingual summary, HTML/Markdown/JSON and a professional PDF of confirmed-important findings — then retest.":"ملخص ثنائي اللغة، وHTML/Markdown/JSON، وPDF احترافي للثغرات المؤكدة المهمة — ثم إعادة الاختبار.",
    "Bilingual professional reports":"تقارير احترافية ثنائية اللغة",
    "Executive summaries in Arabic and English, plus a downloadable PDF built for stakeholders.":"ملخصات تنفيذية بالعربية والإنجليزية، إضافةً إلى PDF قابل للتنزيل موجَّه لأصحاب المصلحة.",
    "AI / template summaries":"ملخصات بالذكاء الاصطناعي / القوالب",
    "Arabic + English narrative grounded in the findings.":"سرد عربي وإنجليزي مبني على النتائج.",
    "cover, KPIs, scope, per-finding CVSS/CWE/evidence/remediation, priority plan.":"غلاف، مؤشرات، نطاق، وتفاصيل كل ثغرة (CVSS/CWE/دليل/معالجة) وخطة أولويات.",
    "Confirmed-important filter":"تصفية الثغرات المؤكدة المهمة",
    "drops version-inference-only CVEs and bulk informational noise.":"تستبعد ثغرات CVE المبنية على الإصدار فقط والضوضاء المعلوماتية الكثيفة.",
    "Also export":"يمكن أيضًا تصدير",
    "HTML, Markdown and JSON from the live session.":"HTML وMarkdown وJSON من الجلسة المباشرة.",
    "Open the console":"افتح لوحة التحكم",
    "Top CVSS":"أعلى CVSS",
    "Grouped items":"بنود مجمَّعة",
    "Bilingual":"ثنائي اللغة",
    "Cover · Summary · Findings · Remediation plan":"غلاف · ملخص · ثغرات · خطة معالجة",
    "Security Assessment Report":"تقرير تقييم أمني",
    "Confirmed Important Findings":"الثغرات المؤكدة المهمة",
    "Aggressive does not mean careless — every mode keeps the same hard limits.":"الهجومي لا يعني التهوّر — كل وضع يحتفظ بالحدود الصارمة نفسها.",
    "Destructive methods (DELETE/PUT/…) and dangerous patterns are blocked before any request is sent.":"تُحظر الأساليب التدميرية (DELETE/PUT/…) والأنماط الخطرة قبل إرسال أي طلب.",
    "No. Light and Deep stay non-intrusive (Deep is read-only / GET-oriented). Aggressive sends real exploitation payloads to confirm issues, but never runs destructive methods, DoS or credential stuffing — and only on owner / DNS-verified targets.":"لا. الوضعان الخفيف والعميق يبقيان غير تدخّليين (العميق للقراءة فقط / موجَّه لـ GET). أما الهجومي فيرسل حمولات استغلال حقيقية لتأكيد المشاكل، لكنه لا يستخدم أساليب مدمِّرة ولا حجب خدمة ولا حشو بيانات اعتماد — وفقط على أهداف المالك أو الموثّقة عبر DNS.",
    "What is authenticated scanning?":"ما هو الفحص المصادَق عليه؟",
    "Optional cookies, bearer token, custom headers or form login so engines test the target as a logged-in user. Credentials are used in memory for that scan only and never stored in the browser, database or report.":"كوكيز اختيارية أو رمز Bearer أو ترويسات مخصّصة أو تسجيل دخول بنموذج حتى تختبر المحرّكات الهدف كمستخدم مسجَّل. تُستخدم بيانات الدخول في الذاكرة لهذا الفحص فقط ولا تُخزَّن في المتصفح أو قاعدة البيانات أو التقرير.",
    "No. The offline rule-based engine and template bilingual summaries run without an LLM key. An optional key enables richer AI executive summaries.":"لا. يعمل المحرّك القواعدي دون اتصال وملخصات القوالب الثنائية اللغة بدون مفتاح نموذج لغوي. ويتيح مفتاح اختياري ملخصات تنفيذية أغنى بالذكاء الاصطناعي.",
    "Public labs such as demo.testfire.net skip ownership proof, run in Light mode for non-owners, and are labelled Demo target in the console.":"المختبرات العامة مثل demo.testfire.net تتجاوز إثبات الملكية، وتعمل بالوضع الخفيف لغير المالكين، وتُوسم كهدف تجريبي في لوحة التحكم.",
    "Launch the console, confirm authorization, pick Light / Deep / Aggressive and run a staged session.":"افتح لوحة التحكم، وأكّد التصريح، واختر خفيفًا / عميقًا / هجوميًا، وشغّل جلسة مرحلية.",
    /* ---------- clean New Scan on open ---------- */
    "New scan":"فحص جديد",
    "Previous scans":"الفحوصات السابقة",
    "Open one to review — not shown automatically":"افتح أحدها للمراجعة — لا تُعرض تلقائيًا",
    "Opened previous scan: {0}":"تم فتح الفحص السابق: {0}",
    /* ---------- empty findings ---------- */
    "No findings match.":"لا توجد نتائج مطابقة.",
    "No findings yet. Start a New scan, or open a previous one from the Dashboard.":"لا توجد ثغرات بعد. ابدأ فحصًا جديدًا، أو افتح فحصًا سابقًا من لوحة المعلومات.",
    /* ---------- language switch ---------- */
    "العربية":"العربية","English":"English",
    /* ---------- hackathon: before/after AI + demo lab ---------- */
    "Before / After AI":"قبل / بعد الذكاء الاصطناعي",
    "Before AI":"قبل الذكاء الاصطناعي",
    "After AI":"بعد الذكاء الاصطناعي",
    "Raw findings (plain scanner)":"نتائج خام (فاحص عادي)",
    "Confirmed by live replay":"أكّدها إعادة التنفيذ الحي",
    "AI false positives removed":"إيجابيات كاذبة رفعها الذكاء الاصطناعي",
    "Real vulnerabilities confirmed by AI":"ثغرات حقيقية أكّدها الذكاء الاصطناعي",
    "AI remediation suggested":"معالجات اقترحها الذكاء الاصطناعي",
    "Safe PoCs generated":"إثباتات مفهوم آمنة مولّدة",
    "Confirmed important findings":"ثغرات مهمة مؤكَّدة",
    "{0} issue(s)":"{0} مشكلة",
    "PENTRIX cut noise by {0}%: {1} raw findings → {2} actionable":"قلّل PENTRIX الضجيج بنسبة {0}%: من {1} نتيجة خام إلى {2} قابلة للمعالجة",
    "Reviewed by AI":"راجعها الذكاء الاصطناعي",
    "of {0} confirmed important":"من أصل {0} مهمة مؤكَّدة",
    "Removed {0} false positive(s)":"رفع {0} إيجابية كاذبة",
    "Confirmed {0} real vulnerabilit(ies)":"أكّد {0} ثغرة حقيقية",
    "Suggested {0} fix(es)":"اقترح {0} معالجة",
    "No findings in this scan.":"لا توجد نتائج في هذا الفحص.",
    "No confirmed important findings — nothing for the AI layer to review.":"لا توجد ثغرات مهمة مؤكَّدة — لا شيء لتراجعه طبقة الذكاء الاصطناعي.",
    "AI layer did not run for this scan ({0}) — showing live-replay verified results only.":"لم تعمل طبقة الذكاء الاصطناعي في هذا الفحص ({0}) — تُعرض النتائج المؤكَّدة بإعادة التنفيذ الحي فقط.",
    "no API key":"لا يوجد مفتاح API",
    "disabled":"معطّلة",
    "no credit":"نفد الرصيد",
    "invalid key":"مفتاح غير صالح",
    "rate limited":"تجاوز حد الطلبات",
    "timeout":"انتهت المهلة",
    "bad AI response":"رد غير صالح من الذكاء الاصطناعي",
    "temporarily paused":"متوقفة مؤقتًا",
    "unavailable":"غير متاحة",
    "Demo scan":"فحص تجريبي",
    "⚡ Run demo scan (seeded lab)":"⚡ شغّل الفحص التجريبي (المختبر المزروع)",
    "Seeded vulnerable lab on this server — live, reliable findings for demos.":"مختبر ضعيف مزروع على هذا الخادم — نتائج حيّة ومضمونة للعروض.",
    "Lab online":"المختبر يعمل",
    "Deep demo (all engines, slower)":"فحص تجريبي عميق (كل المحرّكات، أبطأ)",
    "Lab offline":"المختبر متوقف",
    "Unlock owner mode (Ownership page) to run the demo scan.":"افتح وضع المالك (صفحة الملكية) لتشغيل الفحص التجريبي.",
    /* ---------- hackathon batch 2: PDF button + risk score ---------- */
    "Download PDF report":"تنزيل تقرير PDF",
    "Project Risk Score":"درجة الخطورة الإجمالية",
    "No issues found — low risk":"لا توجد مشاكل — خطورة منخفضة",
    "Top priorities (highest severity first)":"أهم الأولويات (الأعلى خطورة أولاً)",
    "Based on confirmed findings only":"محسوبة من الثغرات المؤكَّدة فقط",
    "{0} AI-flagged false positive(s) excluded":"استُبعدت {0} إيجابية كاذبة رصدها الذكاء الاصطناعي",
    "Score = 10 × worst CVSS + up to 20 for the other issues (diminishing)":"الدرجة = 10 × أعلى CVSS + حتى 20 لبقية الثغرات (بتناقص)",
  };
  const HTML_AR = {
    hero_h1: "اكتشف ثغرات الويب<br/>بكل <em>ثقة</em>",
    safe_auth: "الخيار <code>authorized=true</code> إلزامي، ويُرفض فحص الأهداف المحلية والداخلية.",
    safe_own: "تحتاج النطاقات غير التجريبية إلى رمز في سجل DNS TXT بالشكل <code>pentrix-verify=&lt;token&gt;</code>.",
    faq_auth: "نعم. تُرفض عمليات الفحص بدون <code>authorized=true</code>، كما تتطلب الأهداف غير التجريبية إثباتًا للملكية.",
    own_intro: "تتطلب الأهداف غير التجريبية سجل DNS TXT بالقيمة <code>pentrix-verify=&lt;token&gt;</code> على نطاق الهدف قبل الفحص، ويُعاد التحقق منه عند بدء كل فحص.",
    shortcut_hint: "الاختصارات: <kbd>N</kbd> فحص جديد · <kbd>/</kbd> بحث · <kbd>Esc</kbd> إغلاق",
    empty_scans: "لا توجد عمليات فحص بعد — اضغط <kbd>N</kbd> للبدء.",
  };
  /* ---- dynamic-string layer (i18n-dyn.js, optional): exact dict + regex patterns ---- */
  const EX = window.PX_I18N_EXTRA || {};
  if (EX.html) Object.assign(HTML_AR, EX.html);
  if (EX.dict) for (const k in EX.dict) if (!Object.prototype.hasOwnProperty.call(AR, k)) AR[k] = EX.dict[k];
  const PATS = EX.pats || [], pcache = new Map(), hasOwn = Object.prototype.hasOwnProperty;
  function L(key) {
    if (hasOwn.call(AR, key)) return AR[key];
    if (!PATS.length || key.length > 4000 || !/[A-Za-z]/.test(key)) return null;
    if (pcache.has(key)) return pcache.get(key);
    let r = null;
    for (const pr of PATS) { const m = pr[0].exec(key); if (m) { try { r = pr[1](m, L) || null; } catch (e) { r = null; } if (r) break; } }
    if (pcache.size > 4000) pcache.clear();
    pcache.set(key, r); return r;
  }
  const SKIP = new Set(["SCRIPT","STYLE","CODE","KBD","PRE","TEXTAREA","SVG","TITLE"]);
  const ATTRS = ["placeholder","title","aria-label","alt"];
  const orig = new WeakMap();
  let lang = "en";
  try { lang = localStorage.getItem(KEY) === "ar" ? "ar" : "en"; } catch (e) {}

  const norm = (s) => s.replace(/\s+/g, " ").trim();
  function t(en) { if (lang !== "ar") return en; const raw = String(en); const v = AR[raw] != null ? AR[raw] : L(norm(raw)); return v != null ? v : en; }
  function tf(tpl, ...args) { let s = lang === "ar" && AR[tpl] != null ? AR[tpl] : tpl; args.forEach((a, i) => { s = s.split("{" + i + "}").join(a == null ? "" : String(a)); }); return s; }

  function skipNode(el) {
    for (let e = el; e && e !== document.body; e = e.parentElement) {
      if (SKIP.has(e.tagName) || SKIP.has(String(e.tagName).toUpperCase()) || (e.hasAttribute && e.hasAttribute("data-no-i18n"))) return true;
    }
    return false;
  }
  function translateText(node) {
    const p = node.parentElement; if (!p || skipNode(p)) return;
    let o = orig.get(node);
    if (o == null || (node.nodeValue !== o.en && node.nodeValue !== o.ar)) { o = { en: node.nodeValue, ar: null }; orig.set(node, o); }
    const key = norm(o.en); if (!key) return;
    if (lang === "ar") {
      const v = L(key);
      if (v != null && v !== key) { const lead = o.en.match(/^\s*/)[0], trail = o.en.match(/\s*$/)[0]; o.ar = lead + v + trail; if (node.nodeValue !== o.ar) node.nodeValue = o.ar; }
    } else if (node.nodeValue !== o.en) node.nodeValue = o.en;
  }
  function translateEl(el) {
    if (el.hasAttribute("data-i18n-html")) {
      if (!el.__enHTML) el.__enHTML = el.innerHTML;
      const v = HTML_AR[el.getAttribute("data-i18n-html")];
      const want = lang === "ar" && v ? v : el.__enHTML;
      if (el.innerHTML !== want) el.innerHTML = want;
      return true;
    }
    ATTRS.forEach((a) => {
      if (!el.hasAttribute(a)) return;
      const k = "data-en-" + a;
      if (!el.hasAttribute(k)) el.setAttribute(k, el.getAttribute(a));
      const en = el.getAttribute(k);
      const want = lang === "ar" ? (L(norm(en)) || en) : en;
      if (el.getAttribute(a) !== want) el.setAttribute(a, want);
    });
    return false;
  }
  function walk(root) {
    if (!root) return;
    if (root.nodeType === 3) { translateText(root); return; }
    if (root.nodeType !== 1 || SKIP.has(root.tagName)) return;
    if (translateEl(root)) return;
    for (const c of Array.from(root.childNodes)) walk(c);
  }
  let busy = false;
  function applyAll() {
    busy = true;
    const html = document.documentElement;
    html.lang = lang; html.dir = lang === "ar" ? "rtl" : "ltr";
    if (!document.__enTitle) document.__enTitle = document.title;
    document.title = lang === "ar" ? (AR[norm(document.__enTitle)] || document.__enTitle) : document.__enTitle;
    const md = document.querySelector('meta[name="description"]');
    if (md) { if (!md.__en) md.__en = md.content; md.content = lang === "ar" ? (AR[norm(md.__en)] || md.__en) : md.__en; }
    walk(document.body);
    document.querySelectorAll("[data-lang-toggle]").forEach((b) => { b.textContent = lang === "ar" ? "English" : "العربية"; b.setAttribute("lang", lang === "ar" ? "en" : "ar"); });
    busy = false;
  }
  function setLang(l) {
    lang = l === "ar" ? "ar" : "en";
    try { localStorage.setItem(KEY, lang); } catch (e) {}
    applyAll();
    document.dispatchEvent(new CustomEvent("pentrix:lang", { detail: { lang } }));
  }
  const mo = new MutationObserver((muts) => {
    if (busy) return;
    busy = true;
    try {
      for (const m of muts) {
        if (m.type === "characterData") translateText(m.target);
        else m.addedNodes.forEach(walk);
      }
    } finally { busy = false; }
  });
  function init() {
    applyAll();
    mo.observe(document.body, { childList: true, subtree: true, characterData: true });
    document.addEventListener("click", (e) => {
      const b = e.target.closest && e.target.closest("[data-lang-toggle]");
      if (b) { e.preventDefault(); setLang(lang === "ar" ? "en" : "ar"); }
    });
  }
  window.PX_I18N = { t, tf, setLang, get lang() { return lang; } };
  // set direction early to avoid a flash of LTR layout
  document.documentElement.lang = lang; document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();
