/* PENTRIX AI — Arabic strings for the public site (landing + trust pages).
   Merged into the main dictionary by i18n.js. Load after i18n-dyn.js and before i18n.js. */
(function () {
  const X = (window.PX_I18N_EXTRA = window.PX_I18N_EXTRA || { dict: {}, pats: [] });
  X.dict = X.dict || {};
  X.html = X.html || {};
  const D = {
    /* meta */
    "PENTRIX AI — Web vulnerability scanning with proof": "PENTRIX AI — فحص ثغرات الويب بالدليل",
    "PENTRIX AI scans web apps you are authorized to test and replays every finding against the live target, so you get confirmed issues, evidence and fixes in Arabic and English.":
      "يفحص PENTRIX AI تطبيقات الويب المصرّح لك باختبارها ويعيد تجربة كل ثغرة على الهدف الحي، فتحصل على ثغرات مؤكَّدة وأدلة وحلول بالعربية والإنجليزية.",
    "Detects. Proves. Explains. Fixes.": "يكتشف. يثبت. يشرح. يصلّح.",
    "Illustration of a scan in the terminal. The findings and evidence shown come from the benchmark lab.": "توضيح لفحص في نافذة الأوامر. الثغرات والأدلة المعروضة مأخوذة من مختبر القياس.",
    "Skip to content": "انتقل إلى المحتوى",
    /* nav */
    "How it verifies": "كيف يتحقق", "The AI": "الذكاء الاصطناعي", "Scan modes": "أوضاع الفحص",
    "Benchmark": "القياس", "CI/CD": "CI/CD", "FAQ": "الأسئلة", "Open the console": "افتح لوحة التحكم",
    "Menu": "القائمة", "Main": "الرئيسية", "PENTRIX AI home": "الصفحة الرئيسية لـ PENTRIX AI",
    /* hero */
    "Every finding comes with proof.": "كل ثغرة تأتي مع دليلها.",
    "PENTRIX AI scans web applications you are authorized to test, then replays each finding against the live target. You get what is confirmed, what is not, the evidence, and how to fix it — in Arabic and English.":
      "يفحص PENTRIX AI تطبيقات الويب المصرّح لك باختبارها، ثم يعيد تجربة كل ثغرة على الهدف الحي. تعرف ما تأكَّد وما لم يتأكَّد، وترى الدليل وطريقة الإصلاح — بالعربية والإنجليزية.",
    "See the benchmark": "اطّلع على نتائج القياس",
    "Example case file": "مثال على ملف قضية",
    "Critical": "حرجة", "Exposed .env environment file": "ملف البيئة .env مكشوف",
    "Target": "الهدف", "Probe": "الفحص", "Evidence": "الدليل", "Live replay": "إعادة التجربة الحية", "Fix": "الإصلاح",
    "Remove the file from the web root and rotate every secret it contained.": "احذف الملف من جذر الموقع وغيّر كل الأسرار التي كان يحتويها.",
    "Confirmed by live replay": "مؤكَّدة بإعادة التجربة الحية",
    "Example case file from the benchmark lab. Secrets are masked in every report.": "مثال على ملف قضية من مختبر القياس. الأسرار مخفية في كل التقارير.",
    /* pipeline */
    "How a finding earns its label": "كيف تستحق الثغرة تصنيفها",
    "Most scanners stop at “this might be vulnerable.” PENTRIX keeps going until it can show you. Every scan runs the same nine stages, and three of them are gates a finding has to pass.":
      "تتوقف معظم أدوات الفحص عند «قد يكون هنا ثغرة». أما PENTRIX فيكمل حتى يستطيع أن يريك إياها. كل فحص يمر بالمراحل التسع نفسها، وثلاث منها بوابات يجب أن تعبرها الثغرة.",
    "Audit": "التدقيق", "Scan": "الفحص", "Analysis": "التحليل", "Finding": "الثغرة", "Verification": "التحقق", "Memory": "الذاكرة", "Report": "التقرير",
    "scope locked, ownership checked": "تثبيت النطاق والتحقق من الملكية", "headers, TLS, tech stack": "الترويسات وTLS والتقنيات",
    "built-in checks and engines": "الفحوص المدمجة والمحركات", "CVSS v3.1, CWE, OWASP": "CVSS v3.1 وCWE وOWASP",
    "grouped across assets": "مجمّعة عبر الأصول", "request, response, hash": "الطلب والاستجابة والبصمة",
    "live replay → Confirmed or Unverified": "إعادة تجربة حية ← مؤكَّدة أو غير مؤكَّدة",
    "learns what pays off per target": "يتعلّم ما ينجح مع كل هدف", "AR + EN, PDF, JSON, Markdown": "عربي + إنجليزي، PDF وJSON وMarkdown",
    "Confirmed": "مؤكَّدة", "Unverified": "غير مؤكَّدة",
    "The replay reproduced the issue on the live target. This is what goes into the report and what a CI build can fail on.":
      "أعادت التجربةُ إنتاجَ المشكلة على الهدف الحي. هذا ما يدخل التقرير، وما يمكن أن يُفشل به بناء CI.",
    "The signal was seen once but could not be reproduced. It stays visible for a human to judge; nothing is silently dropped.":
      "ظهرت الإشارة مرة لكن لم يمكن إعادة إنتاجها. تبقى ظاهرة ليحكم عليها إنسان؛ لا يُحذف شيء بصمت.",
    /* AI */
    "What the AI actually does": "ماذا يفعل الذكاء الاصطناعي فعلاً",
    "The AI works on top of the deterministic engine, never instead of it. It cannot change a severity, skip a gate or widen what a scan mode allows. Without an API key, every scan still runs fully offline.":
      "يعمل الذكاء الاصطناعي فوق المحرك القائم على القواعد، ولا يحل محله أبداً. لا يستطيع تغيير درجة خطورة أو تجاوز بوابة أو توسيع ما يسمح به وضع الفحص. ومن دون مفتاح API يعمل كل فحص دون اتصال بالكامل.",
    "Plans the scan": "يخطّط للفحص",
    "An autonomous agent reads what recon found and chooses which checks, paths and parameters to try next, within a fixed request budget and a closed list of read-only actions.":
      "يقرأ وكيل ذاتي نتائج الاستطلاع ويختار الفحوص والمسارات والمعاملات التالية، ضمن ميزانية طلبات ثابتة وقائمة مغلقة من الإجراءات للقراءة فقط.",
    "Gives a second opinion": "يقدّم رأياً ثانياً",
    "Each important finding is reviewed with its redacted evidence. Likely false positives are demoted and the reason is written into the case file, so the report shows what is worth fixing first.":
      "تُراجَع كل ثغرة مهمة مع دليلها بعد حجب البيانات الحساسة. تُخفَّض الإنذارات الكاذبة المحتملة ويُكتب السبب في ملف القضية، فيُظهر التقرير ما يستحق الإصلاح أولاً.",
    "Writes the fix": "يكتب الإصلاح",
    "For every confirmed issue, developer-ready remediation for the detected stack, plus an executive summary in Arabic and English that a manager can read.":
      "لكل ثغرة مؤكَّدة: إصلاح جاهز للمطوّر يناسب التقنيات المكتشفة، وملخّص تنفيذي بالعربية والإنجليزية يفهمه المدير.",
    "Before and after AI": "قبل الذكاء الاصطناعي وبعده", "Illustration": "توضيح",
    "Raw signals": "إشارات أولية", "Confirmed by live replay": "مؤكَّدة بإعادة التجربة الحية", "Important, after AI review": "مهمة، بعد مراجعة الذكاء الاصطناعي",
    "The console shows these numbers for every scan you run, under “AI impact”.": "تعرض لوحة التحكم هذه الأرقام لكل فحص تجريه، تحت «أثر الذكاء الاصطناعي».",
    "Before and after AI, example": "قبل الذكاء الاصطناعي وبعده، مثال",
    /* modes */
    "Three scan modes": "ثلاثة أوضاع للفحص",
    "Choose how hard to push. The safety controls are identical in all three.": "اختر مدى عمق الفحص. ضوابط الأمان نفسها في الأوضاع الثلاثة.",
    "Capability": "القدرة", "Light": "خفيف", "Deep": "عميق", "Aggressive": "هجومي",
    "Typical duration": "المدة المعتادة", "Under 2 minutes": "أقل من دقيقتين", "Up to 30 minutes": "حتى 30 دقيقة", "30 minutes or more": "30 دقيقة أو أكثر",
    "Who can run it": "من يستطيع تشغيله", "Anyone, on demo or verified targets": "أي أحد، على الأهداف التجريبية أو الموثّقة",
    "Owner or DNS-verified domain": "المالك أو نطاق موثّق عبر DNS", "Owner or DNS-verified domain, with confirmation": "المالك أو نطاق موثّق عبر DNS، مع تأكيد",
    "Headers, TLS, cookies, CORS, exposed files": "الترويسات وTLS والكوكيز وCORS والملفات المكشوفة",
    "XSS and SQL error indicators": "مؤشرات XSS وأخطاء SQL", "Yes": "نعم",
    "Subdomains, crawling, content discovery": "النطاقات الفرعية والزحف واكتشاف المحتوى",
    "Known CVEs for the detected stack": "ثغرات CVE المعروفة للتقنيات المكتشفة", "nuclei templates, NVD + CISA KEV": "قوالب nuclei، وNVD + CISA KEV",
    "Open ports and services": "المنافذ والخدمات المفتوحة",
    "Active payloads (SQLi, SSTI, LFI, SSRF, XXE, JWT…)": "حمولات فعّالة (SQLi وSSTI وLFI وSSRF وXXE وJWT…)",
    "Yes, plus sqlmap confirmation": "نعم، مع تأكيد عبر sqlmap",
    "Request methods sent": "أنواع الطلبات المرسلة", "GET only": "GET فقط", "GET and POST, never DELETE or PUT": "GET وPOST، ولا DELETE أو PUT أبداً",
    "Aggressive payloads prove a vulnerability exists (a reflected marker, a delayed response, an error) and stop there. They never write data, delete anything or attempt denial of service, and the command checker blocks destructive methods before a request leaves the server.":
      "تُثبت حمولات الوضع الهجومي وجود الثغرة (علامة منعكسة، أو استجابة متأخرة، أو رسالة خطأ) وتتوقف عند ذلك. لا تكتب بيانات ولا تحذف شيئاً ولا تحاول حجب الخدمة، ويمنع مدقّق الأوامر الطرق التدميرية قبل أن يغادر أي طلب الخادم.",
    /* benchmark */
    "Measured, not claimed": "أرقام مقاسة، لا ادعاءات",
    "The repository ships a benchmark you can run yourself: one shop with 16 planted weaknesses, and a hardened twin of the same shop where everything is fixed and a few safe pages are made to look suspicious.":
      "يأتي المستودع مع اختبار قياس يمكنك تشغيله بنفسك: متجر فيه 16 ثغرة مزروعة، ونسخة مُحصَّنة من المتجر نفسه أُصلح فيها كل شيء، مع صفحات آمنة صُمّمت لتبدو مريبة.",
    "Any finding on the hardened twin counts against PENTRIX. The first run caught a real bug — a friendly error page served with status 200 was reported as an exposed file — and the scanner was fixed before these numbers were taken.":
      "أي ثغرة تُكتشف في النسخة المُحصَّنة تُحسب ضد PENTRIX. كشف التشغيل الأول خطأً حقيقياً — صفحة خطأ ودّية تُرسَل بالحالة 200 صُنّفت ملفاً مكشوفاً — فأُصلحت أداة الفحص قبل أخذ هذه الأرقام.",
    "Read the method and run it": "اقرأ المنهجية وشغّله بنفسك",
    "Light mode, rule-based engine, no API key": "الوضع الخفيف، المحرك القائم على القواعد، بدون مفتاح API",
    "Planted weaknesses found": "الثغرات المزروعة المكتشفة", "False positives on the hardened twin": "الإنذارات الكاذبة في النسخة المُحصَّنة",
    "Precision": "الدقة", "True findings confirmed by live replay": "الثغرات الصحيحة المؤكَّدة بإعادة التجربة", "Scan time": "مدة الفحص",
    "16 / 16": "16 / 16", "14 s": "14 ثانية",
    "The lab exercises PENTRIX’s built-in checks, so these numbers show that the checks work and stay quiet on safe look-alikes. They are not a promise about every website.":
      "يختبر المختبر فحوص PENTRIX المدمجة، لذا تُظهر هذه الأرقام أن الفحوص تعمل ولا تُطلق إنذاراً على الصفحات الآمنة المشابهة. وهي ليست وعداً بشأن كل موقع.",
    /* reports */
    "Reports your manager can read": "تقارير يقرؤها مديرك",
    "Every scan produces a bilingual PDF built for the people who decide, and exports for the people who fix.":
      "ينتج كل فحص تقرير PDF ثنائي اللغة لصاحب القرار، وملفات تصدير لمن يُصلح.",
    "Executive summary in Arabic and English, grounded in the findings": "ملخّص تنفيذي بالعربية والإنجليزية مبني على النتائج",
    "Per finding: CVSS v3.1 vector, CWE, evidence hash, remediation and standards mapping (OWASP Top 10, MITRE ATT&CK, SOC 2, ISO 27001)":
      "لكل ثغرة: متجه CVSS v3.1 وCWE وبصمة الدليل والإصلاح والربط بالمعايير (OWASP Top 10 وMITRE ATT&CK وSOC 2 وISO 27001)",
    "Version-only CVE guesses and informational noise are filtered out of the PDF": "تُستبعد من ملف PDF تخمينات CVE المبنية على الإصدار فقط والضجيج المعلوماتي",
    "HTML, Markdown and JSON exports for tickets and pipelines": "تصدير HTML وMarkdown وJSON للتذاكر وخطوط CI",
    "Sample report cover": "غلاف تقرير نموذجي", "Sample": "نموذج", "High": "عالية", "Top CVSS": "أعلى CVSS",
    /* CI */
    "Fits into your pipeline": "يندمج في خط النشر لديك",
    "Scan your staging site on every push and block the deploy when a confirmed high-severity issue appears. Then compare scans to see exactly what a fix changed.":
      "افحص موقع الاختبار مع كل دفع للكود، وأوقف النشر عند ظهور ثغرة مؤكَّدة عالية الخطورة. ثم قارن بين عمليتي فحص لترى بالضبط ما غيّره الإصلاح.",
    "GitHub Action with a severity gate and the PDF attached to the run": "إجراء GitHub مع بوابة خطورة وتقرير PDF مرفق بالتشغيل",
    "Scan comparison: fixed, new and still-open findings": "مقارنة الفحوص: ما أُصلح، وما هو جديد، وما زال مفتوحاً",
    "GitHub Action": "إجراء GitHub", "CLI": "سطر الأوامر",
    /* safety */
    "Built to be used responsibly": "مصمَّم ليُستخدم بمسؤولية",
    "A scanner that is easy to point at someone else’s site is a liability. These limits are enforced by the server, not by the interface.":
      "أداة الفحص التي يسهل توجيهها إلى موقع شخص آخر تشكّل خطراً. هذه الحدود يفرضها الخادم، لا الواجهة.",
    "Authorization is required": "التصريح إلزامي",
    "Every scan request must confirm the user is authorized to test the target, or it is refused.": "يجب أن يؤكد كل طلب فحص أن المستخدم مصرّح له باختبار الهدف، وإلا يُرفض.",
    "Ownership is proven": "الملكية مُثبَتة",
    "Except for public practice labs, a target must carry a DNS TXT token before the first request is sent, and it is re-checked at the start of every scan.":
      "باستثناء مختبرات التدريب العامة، يجب أن يحمل الهدف رمزاً في سجل DNS TXT قبل إرسال أول طلب، ويُعاد التحقق منه عند بدء كل فحص.",
    "Internal networks are off limits": "الشبكات الداخلية ممنوعة",
    "Localhost, private ranges and cloud metadata addresses are refused, and every redirect hop is checked against the scope.":
      "تُرفض العناوين المحلية والنطاقات الخاصة وعناوين بيانات السحابة الوصفية، وتُفحص كل خطوة إعادة توجيه مقابل النطاق.",
    "Destructive requests are blocked": "الطلبات التدميرية محظورة",
    "A command checker inspects each request before it is sent and blocks destructive methods and patterns.": "يفحص مدقّق الأوامر كل طلب قبل إرساله ويحظر الطرق والأنماط التدميرية.",
    "Secrets stay secret": "الأسرار تبقى سرّية",
    "Login credentials for authenticated scans live in memory for one scan, and are never stored, logged or written to a report.":
      "بيانات الدخول للفحص الموثّق تبقى في الذاكرة لفحص واحد فقط، ولا تُخزَّن أو تُسجَّل أو تُكتب في تقرير أبداً.",
    "One button stops everything": "زر واحد يوقف كل شيء",
    "The kill switch halts a scan between requests and the audit log records when it was stopped.": "يوقف مفتاح الإيقاف الفحص بين الطلبات، ويسجّل سجل التدقيق وقت الإيقاف.",
    /* FAQ */
    "Questions": "أسئلة شائعة",
    "Can I scan any website?": "هل أستطيع فحص أي موقع؟",
    "No. You can scan public practice labs, sites on this instance’s owner account, and domains you prove you control with a DNS TXT record. Everything else is refused.":
      "لا. يمكنك فحص مختبرات التدريب العامة، والمواقع التابعة لمالك هذه النسخة، والنطاقات التي تُثبت سيطرتك عليها بسجل DNS TXT. وكل ما عدا ذلك يُرفض.",
    "Do I need an API key for the AI?": "هل أحتاج مفتاح API لميزات الذكاء الاصطناعي؟",
    "No. Without a key PENTRIX runs its rule-based engine and template summaries fully offline. With an OpenAI-compatible key, the planning agent, second-opinion review and written fixes turn on.":
      "لا. من دون مفتاح يعمل PENTRIX بمحركه القائم على القواعد وملخّصاته الجاهزة دون اتصال. ومع مفتاح متوافق مع OpenAI تعمل ميزات وكيل التخطيط والرأي الثاني وكتابة الإصلاحات.",
    "What does Unverified mean?": "ماذا تعني «غير مؤكَّدة»؟",
    "PENTRIX saw a signal once but could not reproduce it when it replayed the request. It is shown so a person can judge it, but it is kept out of the PDF and does not fail a CI build when you use the confirmed-only setting.":
      "رأى PENTRIX إشارة مرة واحدة لكنه لم يستطع إعادة إنتاجها عند تكرار الطلب. تُعرض ليحكم عليها إنسان، لكنها لا تدخل ملف PDF ولا تُفشل بناء CI عند استخدام خيار المؤكَّدة فقط.",
    "Will a scan break my site?": "هل يمكن أن يعطّل الفحص موقعي؟",
    "Light and Deep send only GET requests at a limited rate. Aggressive sends proof payloads that confirm a vulnerability without changing data, and never uses destructive methods or denial of service.":
      "يرسل الوضعان الخفيف والعميق طلبات GET فقط بمعدل محدود. ويرسل الوضع الهجومي حمولات إثبات تؤكد الثغرة دون تغيير البيانات، ولا يستخدم أبداً طرقاً تدميرية أو حجب الخدمة.",
    "Can I scan pages behind a login?": "هل أستطيع فحص صفحات تتطلب تسجيل الدخول؟",
    "Yes. Provide a cookie, bearer token, custom header or form login. The credentials are used for that scan only and never stored.":
      "نعم. قدّم ملف تعريف ارتباط أو رمز Bearer أو ترويسة مخصّصة أو نموذج دخول. تُستخدم بيانات الدخول لذلك الفحص فقط ولا تُخزَّن.",
    "Is the code open?": "هل الكود مفتوح المصدر؟",
    "Yes. The source, the benchmark and the safety rules are on GitHub, so you can check every claim on this page.":
      "نعم. الكود واختبار القياس وقواعد الأمان موجودة على GitHub، لتتحقق بنفسك من كل ادعاء في هذه الصفحة.",
    "Scan a site you own and see the proof for yourself.": "افحص موقعاً تملكه وشاهد الدليل بنفسك.",
    /* footer */
    "Web vulnerability scanning with proof, for authorized testing only.": "فحص ثغرات الويب بالدليل، للاختبار المصرّح به فقط.",
    "Product": "المنتج", "Console": "لوحة التحكم", "API reference": "مرجع API", "Source code": "الكود المصدري",
    "Trust": "الثقة", "Security and disclosure": "الأمان والإبلاغ عن الثغرات", "Privacy": "الخصوصية", "Terms of use": "شروط الاستخدام",
    "Contact": "التواصل", "Language": "اللغة",
    /* trust pages */
    "Back to home": "العودة إلى الرئيسية", "Last updated: 12 December 2026": "آخر تحديث: 12 ديسمبر 2026",
    "Page not found": "الصفحة غير موجودة",
    "This address is outside the scope of this site. Check the link, or start again from the home page.": "هذا العنوان خارج نطاق الموقع. تحقّق من الرابط، أو ابدأ من الصفحة الرئيسية.",
  };
  Object.assign(D, {
    "Compare with previous scan": "قارن مع الفحص السابق", "Delete scan": "احذف الفحص",
    "Comparing with the previous scan of this target…": "جارٍ المقارنة مع الفحص السابق لهذا الهدف…",
    "What changed since the previous scan": "ما الذي تغيّر منذ الفحص السابق", "Baseline {0}": "الفحص المرجعي {0}",
    "Fixed": "أُصلحت", "New": "جديدة", "Still open": "ما زالت مفتوحة", "None": "لا شيء",
    "Delete this scan, its findings and its evidence permanently?": "هل تريد حذف هذا الفحص وثغراته وأدلته نهائياً؟",
    "Scan deleted": "حُذف الفحص",
    "No earlier completed scan of this target to compare with": "لا يوجد فحص مكتمل سابق لهذا الهدف للمقارنة معه",
    "Stop the scan before deleting it": "أوقف الفحص قبل حذفه",
    "Example findings": "أمثلة على ثغرات", "Replay": "أعد التشغيل", "Highlight a mode": "أبرز وضعاً",
    "Database error disclosure via parameter: id": "كشف أخطاء قاعدة البيانات عبر المعامل: id",
    "CORS misconfiguration": "خطأ في إعداد CORS",
    "Use parameterized queries and never show database errors to users.": "استخدم الاستعلامات المُعاملة ولا تعرض أخطاء قاعدة البيانات للمستخدمين أبداً.",
    "Allow only explicitly trusted origins and never combine a reflected origin with credentials.": "اسمح فقط بالمصادر الموثوقة صراحةً، ولا تجمع أبداً بين عكس المصدر وبيانات الاعتماد.",
    "Watch a live scan": "شاهد عملية فحص حية", "Watch a real scan": "شاهد عملية فحص حقيقية",
    "Press the button and PENTRIX scans our demo shop right now, from this server. Nothing on this panel is recorded or simulated.":
      "اضغط الزر وسيفحص PENTRIX متجرنا التجريبي الآن، من هذا الخادم. لا شيء في هذه اللوحة مسجّل مسبقاً أو محاكى.",
    "Run a live scan": "شغّل فحصاً حياً", "Run it again": "شغّله مرة أخرى", "Open the full-screen view": "افتح العرض بملء الشاشة",
    "northwind demo shop": "متجر northwind التجريبي", "northwind demo shop — fixed version": "متجر northwind التجريبي — النسخة المُصلَحة",
    "Ready": "جاهز", "Starting": "جارٍ البدء", "Completed": "اكتمل", "The scan did not finish": "لم يكتمل الفحص",
    "The demo lab is offline right now": "مختبر العرض غير متاح الآن", "Could not start the live scan": "تعذّر بدء الفحص الحي",
    "Could not compare the two scans": "تعذّرت مقارنة الفحصين",
    "Critical and high": "حرجة وعالية", "Findings": "الثغرات", "Replaying…": "جارٍ إعادة التجربة…",
    "Findings will appear here as PENTRIX records them.": "ستظهر الثغرات هنا فور تسجيلها.",
    "Now scan the same shop after every fix": "الآن افحص المتجر نفسه بعد كل الإصلاحات",
    "The hardened twin has the same pages with each weakness fixed. PENTRIX compares the two scans.": "النسخة المُحصَّنة فيها الصفحات نفسها مع إصلاح كل ثغرة، ويقارن PENTRIX بين الفحصين.",
    "Download the PDF": "نزّل تقرير PDF", "Scan the fixed version": "افحص النسخة المُصلَحة",
    "fixed": "أُصلحت", "new": "جديدة", "still open": "ما زالت مفتوحة",
    "Still open: the demo lab is served over plain HTTP, which is true for both versions.": "ما زالت مفتوحة: مختبر العرض يعمل عبر HTTP دون تشفير، وهذا صحيح في النسختين.",
    "Target": "الهدف", "Audit": "التدقيق", "Scan": "الفحص", "Analysis": "التحليل", "Finding": "الثغرة", "Evidence": "الدليل",
    "Verification": "التحقق", "Memory": "الذاكرة", "Report": "التقرير", "Medium": "متوسطة", "Low": "منخفضة", "Info": "معلومة",
    "PENTRIX AI — Live stage": "PENTRIX AI — العرض الحي", "Full-screen live scan view for demos and presentations.": "عرض حي بملء الشاشة للعروض التقديمية.",
    "Live scan": "فحص حي", "Fixed version": "النسخة المُصلَحة",
    "A real scan of our demo shop, running now on this server.": "فحص حقيقي لمتجرنا التجريبي يجري الآن على هذا الخادم.",
    "Start the live scan": "ابدأ الفحص الحي", "start ·": "بدء ·", "full screen ·": "ملء الشاشة ·", "restart": "إعادة",
    "Next: scan the same shop after every fix": "التالي: افحص المتجر نفسه بعد كل الإصلاحات",
    "{0} findings, {1} confirmed by live replay": "{0} ثغرة، {1} منها مؤكَّدة بإعادة التجربة الحية",
    "Same shop, after the fixes": "المتجر نفسه بعد الإصلاحات",
    "Live stage": "العرض الحي", "Full-screen live demo": "عرض حي بملء الشاشة",
    "Risk": "الخطورة", "Showing results of": "عرض نتائج", "Open session": "افتح الجلسة", "Choose a scan": "اختر فحصاً",
    "No completed scans yet.": "لا توجد فحوص مكتملة بعد.", "Start a scan": "ابدأ فحصاً",
    "AI layer": "طبقة الذكاء الاصطناعي", "Checking…": "جارٍ التحقق…", "AI on": "مفعّل", "Offline mode": "وضع دون اتصال",
    "PENTRIX works fully offline. With an OpenAI-compatible key on the server, the planning agent, second-opinion review and written fixes turn on.":
      "يعمل PENTRIX دون اتصال بالكامل. ومع مفتاح متوافق مع OpenAI على الخادم تعمل ميزات وكيل التخطيط والرأي الثاني وكتابة الإصلاحات.",
    "An AI provider key is configured on this server. Turn on the Autonomous AI agent in New Scan to let it plan the scan.":
      "مفتاح مزوّد الذكاء الاصطناعي مضبوط على هذا الخادم. فعّل «وكيل الذكاء الاصطناعي الذاتي» في صفحة الفحص الجديد ليخطّط للفحص.",
    "No AI key is configured on this server, so scans use the rule-based engine and template summaries. Everything still works offline.":
      "لا يوجد مفتاح ذكاء اصطناعي على هذا الخادم، لذا تستخدم الفحوص المحرك القائم على القواعد والملخّصات الجاهزة. وكل شيء يعمل دون اتصال.",
    "Planning agent": "وكيل التخطيط", "Chooses the next checks within a fixed budget": "يختار الفحوص التالية ضمن ميزانية ثابتة",
    "Second opinion": "رأي ثانٍ", "Demotes likely false positives, with a reason": "يخفّض الإنذارات الكاذبة المحتملة مع ذكر السبب",
    "Written fixes": "إصلاحات مكتوبة", "Remediation and bilingual executive summary": "خطوات الإصلاح وملخّص تنفيذي بلغتين",
    "API and CLI": "واجهة API وسطر الأوامر",
    "Automate scans from scripts and CI. Send the owner token in the": "أتمت الفحوص من السكربتات وأنظمة CI. أرسل رمز المالك في الترويسة",
    "header.": ".",
    "Interface": "الواجهة", "Presenter mode": "وضع العرض", "Your data": "بياناتك",
    "Scans are stored on this instance. Open any scan and use": "تُحفظ الفحوص على هذه النسخة. افتح أي فحص واستخدم",
    "to remove it with its findings and evidence.": "لحذفه مع ثغراته وأدلته.",
    "Report a vulnerability": "أبلغ عن ثغرة", "GitHub Action": "إجراء GitHub",
    "Keyboard:": "لوحة المفاتيح:", "new scan ·": "فحص جديد ·", "search ·": "بحث ·", "close": "إغلاق",
  });
  for (const k in D) X.dict[k] = D[k];

  X.html.s_hero_proof = "في مختبر القياس، وجد فحص خفيف استغرق 14 ثانية <strong>16 من 16</strong> ثغرة مزروعة، و<strong>صفر إنذارات كاذبة</strong> في النسخة المُحصَّنة.";
  X.html.s_off1 = "<b>من دون مفتاح:</b> تعمل كل الفحوص المفعّلة بالترتيب الذي تقترحه ذاكرة الهدف.";
  X.html.s_off2 = "<b>من دون مفتاح:</b> إعادة التجربة الحية وحدها تقرّر مؤكَّدة أو غير مؤكَّدة.";
  X.html.s_off3 = "<b>من دون مفتاح:</b> مقتطفات إصلاح منتقاة وملخّصات جاهزة.";
  X.html.s_ci_cli = "سطر أوامر يعمل مع أي نظام CI: <span dir=\"ltr\">pentrix scan … --fail-on high</span>";
  X.html.s_ci_api = "واجهة REST API مع توثيق OpenAPI على <span dir=\"ltr\">/docs</span>";
})();
