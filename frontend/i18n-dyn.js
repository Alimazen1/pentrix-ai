/* PENTRIX AI — Arabic layer for DYNAMIC (server-generated) strings: finding titles,
   descriptions, remediation, scan logs, stage details, case-file notes, API errors.
   Additive: i18n.js merges `dict` into AR and uses `pats` as a fallback matcher.
   If this file fails to load, the UI simply keeps the English text. */
(function () {
  const D = {
    "Proof, not just alerts: findings carry their recorded evidence, and the ones marked Proof were reproduced live.":"دليل لا مجرد تنبيهات: كل ثغرة تحمل الأدلة المسجّلة لها، والمعلَّمة بـ«دليل مُثبَت» أُعيد إنتاجها مباشرةً.",
    "Findings marked Proof were reproduced by a live replay or carry a safe PoC. Open one to see its full case file.":"الثغرات المعلَّمة بـ«دليل مُثبَت» أُعيد إنتاجها بإعادة تشغيل مباشرة أو لديها إثبات مفهوم (PoC) آمن. افتح أيّاً منها لعرض ملف القضية كاملاً.",
    "Proof":"دليل مُثبَت",
    "Live replay reproduced it":"أعادت الإعادة المباشرة إنتاجها",
    "Safe PoC recorded":"إثبات مفهوم (PoC) آمن مسجَّل",
    "Proof: exploit & verification path":"الدليل: مسار الاستغلال والتحقق",
    "AI decision log":"سجل قرارات الذكاء الاصطناعي",
    "Developer-ready remediation":"معالجة جاهزة للمطوّرين",
    "Remediation lifecycle":"دورة حياة المعالجة",
    "Autonomous agent decisions that led here":"قرارات الوكيل الذاتي التي قادت إلى هذه الثغرة",
    "Scan log":"سجل الفحص",
    "Class":"الفئة",
    "Priority":"الأولوية",
    "CWE":"CWE",
    "CVSS":"CVSS",
    "Probe":"المسبار",
    "Gate":"البوابة",
    "Hash":"البصمة",
    "Ready fix":"إصلاح جاهز",
    "Standards":"المعايير",
    "Target":"الهدف",
    "Overview":"نظرة عامة",
    "Audits":"عمليات الفحص",
    "Analytics":"التحليلات",
    "Domains":"النطاقات",
    "Settings":"الإعدادات",
    "Workspace":"مساحة العمل",
    "Organization":"المؤسسة",
    "Owner workspace":"مساحة عمل المالك",
    "Guest workspace":"مساحة عمل الضيف",
    "Menu":"القائمة",
    "Sidebar":"الشريط الجانبي",
    "Main":"الرئيسية",
    "Mission control: the live state of your audits.":"مركز التحكم: الحالة الحيّة لعمليات الفحص لديك.",
    "Every scan on this workspace. Open one to see its results and report.":"كل عمليات الفحص في مساحة العمل هذه. افتح أي واحدة لعرض نتائجها وتقريرها.",
    "Active scans":"عمليات فحص نشطة",
    "Open findings":"ثغرات مفتوحة",
    "Critical & High":"حرجة وعالية",
    "Scans this month":"فحوصات هذا الشهر",
    "{0} queued":"{0} في الطابور",
    "{0} from scans this week":"{0} من فحوصات هذا الأسبوع",
    "{0} need triage":"{0} تحتاج إلى فرز",
    "{0} scans in total":"{0} فحص إجمالاً",
    "Recent audits":"أحدث عمليات الفحص",
    "View all":"عرض الكل",
    "Findings by severity":"الثغرات حسب الخطورة",
    "Started":"بدأ",
    "No audits yet":"لا توجد عمليات فحص بعد",
    "Run your first scan and live numbers will appear here.":"أجرِ أول فحص وستظهر الأرقام الحيّة هنا.",
    "just now":"الآن",
    "{0} min ago":"منذ {0} دقيقة",
    "{0} h ago":"منذ {0} ساعة",
    "{0} d ago":"منذ {0} يوم",
    "interrupted":"متوقف بشكل غير متوقع",
    "{0} informational not shown":"{0} معلوماتية غير معروضة",
    "Latest scan of each target ({0} targets)":"آخر فحص لكل هدف ({0} أهداف)",
    "No open findings in the latest scans.":"لا توجد ثغرات مفتوحة في آخر عمليات الفحص.",
    "Severity counts appear after your first scan.":"تظهر أعداد الخطورة بعد أول فحص.",

    "Passive built-in checks":"فحوصات مدمجة سلبية",
    "+ asset discovery, CVE matching & nuclei templates":"+ اكتشاف الأصول ومطابقة CVE وقوالب nuclei",
    "+ ACTIVE exploitation (SSTI, LFI, SQLi, RCE, SSRF, XXE, XSS, JWT…)":"+ استغلال فعّال (SSTI، LFI، SQLi، RCE، SSRF، XXE، XSS، JWT…)",
    "Read-only":"للقراءة فقط",
    "Owner / DNS-verified":"المالك / موثّق عبر DNS",
    "Active payloads":"حمولات هجومية نشطة",
    "About Deep & Aggressive modes":"حول الوضعين العميق والهجومي",    /* ----- stage start/detail messages ----- */
    "Validating authorization, ownership and scope":"التحقق من التفويض والملكية ونطاق الفحص",
    "Mapping the attack surface":"رسم خريطة سطح الهجوم",
    "Running prioritised checks":"تشغيل الفحوص حسب الأولوية",
    "Scoring findings with CVSS v3.1":"تقييم الثغرات بمعيار CVSS v3.1",
    "Recording findings":"تسجيل الثغرات",
    "Assembling case files and exploit paths":"تجميع ملفات الحالات ومسارات الاستغلال",
    "Replaying probes against the live target":"إعادة تنفيذ الفحوص على الهدف الحي",
    "Writing per-target memory":"كتابة ذاكرة الهدف",
    "Generating reports":"إنشاء التقارير",
    "fingerprinting technologies":"التعرّف على التقنيات المستخدمة",
    "AI second opinion + PoC":"رأي ثانٍ من الذكاء الاصطناعي + إثبات المفهوم",
    "AI remediation guidance":"إرشادات المعالجة بالذكاء الاصطناعي",
    "perimeter port/service scan (nmap)":"فحص المنافذ والخدمات الخارجية (nmap)",
    "Markdown + HTML ready":"تقرير Markdown وHTML جاهز",
    "Mode":"النمط",
    "Arabic + English narrative grounded in the findings.":"سرد عربي وإنجليزي مبني على نتائج الفحص.",
    "cover, KPIs, scope, per-finding CVSS/CWE/evidence/remediation, priority plan.":"غلاف، مؤشرات رئيسية، النطاق، CVSS/CWE والدليل والمعالجة لكل ثغرة، وخطة الأولويات.",
    "drops version-inference-only CVEs and bulk informational noise.":"يستبعد ثغرات CVE المبنية على استنتاج الإصدار فقط والضوضاء المعلوماتية الكثيرة.",
    "Autonomous AI agent":"وكيل الذكاء الاصطناعي المستقل",
    "Autonomous AI agent demo":"عرض الوكيل الذكي المستقل",
    "— the AI plans and drives the scan itself":"— يخطط الذكاء الاصطناعي للفحص ويقوده بنفسه",
    "Read-only actions inside the selected mode's safety limits; capped AI rounds and calls; every finding still goes through live-replay verification. Owner / DNS-verified only — falls back to the normal scan if the AI is unavailable.":"إجراءات قراءة فقط ضمن حدود الأمان للنمط المختار؛ عدد جولات واستدعاءات الذكاء الاصطناعي محدود؛ وكل ثغرة تمر بالتحقق بإعادة التنفيذ الحي. للمالك أو النطاقات الموثّقة عبر DNS فقط — ويعود إلى الفحص العادي إذا تعذّر الذكاء الاصطناعي.",
    "Autonomous AI agent — plan & reasoning":"الوكيل الذكي المستقل — الخطة والتفكير",
    "Agent running…":"الوكيل قيد العمل…",
    "Agent completed":"اكتمل عمل الوكيل",
    "Fell back to the normal scan ({0})":"تم الرجوع إلى الفحص العادي ({0})",
    "Planning rounds: {0}/{1}":"جولات التخطيط: {0}/{1}",
    "AI calls: {0}/{1}":"استدعاءات الذكاء الاصطناعي: {0}/{1}",
    "HTTP requests: {0}":"طلبات HTTP: {0}",
    "Findings from agent actions: {0}":"ثغرات من إجراءات الوكيل: {0}",
    "Run check: {0}":"تشغيل الفحص: {0}",
    "Probe {0} targeted path(s)":"فحص {0} مسار مستهدف",
    "Targeted {0} on {1} URL(s)":"فحص {0} مستهدف على {1} رابط",
    "Hypotheses":"الفرضيات",
    "Round {0}":"الجولة {0}",
    "No action":"لا إجراء",
    "Baseline coverage sweep (never below the normal scan): {0}":"مسح التغطية الأساسية (لا يقل أبدًا عن الفحص العادي): {0}",
    "autonomous AI agent planning the checks":"الوكيل الذكي المستقل يخطط للفحوص",
    "Autonomous AI agent requested (toggle on top of the base mode).":"تم طلب الوكيل الذكي المستقل (خيار فوق النمط الأساسي).",
    "[agent] Agent decided the planned work is complete.":"[الوكيل] قرر الوكيل أن العمل المخطط قد اكتمل.",
    "[agent] No further useful actions proposed; planning stopped.":"[الوكيل] لا توجد إجراءات مفيدة إضافية؛ توقف التخطيط.",
    "[agent] Request budget exhausted; planning stopped.":"[الوكيل] نفدت ميزانية الطلبات؛ توقف التخطيط.",
    "Presenter mode":"وضع العرض",
    "Presenter mode (P)":"وضع العرض (P)",
    "Exit presenter mode":"إنهاء وضع العرض",
    "light":"خفيف","deep":"عميق","aggressive":"هجومي",
    "Finding opened":"تم فتح الثغرة",
    "Open":"مفتوحة",
    "ID":"المعرّف",
    /* ----- finding titles ----- */
    "Backend technology disclosed (X-Powered-By)":"الكشف عن تقنية الواجهة الخلفية (X-Powered-By)",
    "CORS misconfiguration":"إعداد CORS غير آمن",
    "Exposed .env environment file":"ملف البيئة .env مكشوف",
    "Exposed API documentation":"توثيق API مكشوف",
    "Exposed Git repository (.git/HEAD)":"مستودع Git مكشوف (.git/HEAD)",
    "Exposed phpinfo page":"صفحة phpinfo مكشوفة",
    "Missing Content-Security-Policy":"غياب Content-Security-Policy",
    "Missing HSTS (Strict-Transport-Security)":"غياب HSTS (Strict-Transport-Security)",
    "Missing Permissions-Policy":"غياب Permissions-Policy",
    "Missing Referrer-Policy":"غياب Referrer-Policy",
    "Missing X-Content-Type-Options":"غياب X-Content-Type-Options",
    "Missing clickjacking protection (X-Frame-Options / frame-ancestors)":"غياب الحماية من clickjacking (X-Frame-Options / frame-ancestors)",
    "Served over HTTP without HTTPS enforcement":"يُقدَّم عبر HTTP دون فرض HTTPS",
    "Server software disclosed (Server header)":"الكشف عن برنامج الخادم (ترويسة Server)",
    "Expired SSL Certificate":"شهادة SSL منتهية الصلاحية",
    "GraphQL introspection enabled":"خاصية الاستكشاف (introspection) في GraphQL مفعّلة",
    "Generic Env File Disclosure":"تسريب ملف بيئة عام",
    "Git Configuration - Detect":"اكتشاف إعدادات Git",
    "Google API Key":"مفتاح Google API مكشوف",
    "Fuzzing Parameters - Cross-Site Scripting":"اختبار المعاملات - Cross-Site Scripting",
    "Laravel - Sensitive Information Disclosure":"Laravel - الكشف عن معلومات حساسة",
    "Codeigniter - .env File Discovery":"Codeigniter - اكتشاف ملف .env",
    /* ----- descriptions ----- */
    "A .env file was discovered containing sensitive information like database credentials and tokens. It should not be publicly accessible.":"تم اكتشاف ملف .env يحتوي على معلومات حساسة مثل بيانات اعتماد قاعدة البيانات والرموز. يجب ألّا يكون متاحًا للعامة.",
    "A SQL file that appears to contain database structure or data is publicly accessible.":"ملف SQL يبدو أنه يحتوي على بنية قاعدة البيانات أو بياناتها متاح للعامة.",
    "A cookie without the Secure flag can be transmitted over plain HTTP.":"يمكن إرسال ملف تعريف الارتباط غير المزوَّد بعلامة Secure عبر HTTP غير مشفّر.",
    "A value sent in a query parameter was reflected verbatim in the response. This is a strong indicator of reflected XSS when no context-aware output encoding is applied.":"انعكست قيمة مُرسلة في معامل الاستعلام حرفيًا في الاستجابة. وهذا مؤشر قوي على XSS المنعكس عند غياب ترميز المخرجات المناسب للسياق.",
    "An OpenAPI/Swagger document is publicly available and reveals the API attack surface.":"وثيقة OpenAPI/Swagger متاحة للعامة وتكشف سطح الهجوم الخاص بالـ API.",
    "An environment configuration file is publicly accessible and appears to contain secrets.":"ملف إعدادات البيئة متاح للعامة ويبدو أنه يحتوي على أسرار.",
    "Codeigniter .env file was discovered.":"تم اكتشاف ملف .env لإطار Codeigniter.",
    "Cross-site scripting was discovered via a search for reflected parameter values in the server response via GET-requests.":"تم اكتشاف Cross-Site Scripting عبر البحث عن قيم المعاملات المنعكسة في استجابة الخادم باستخدام طلبات GET.",
    "Git configuration was detected via the pattern /.git/config and log file on passed URLs.":"تم رصد إعدادات Git عبر النمط /.git/config وملف السجل على الروابط المفحوصة.",
    "Informational public file; it may point to hidden paths.":"ملف عام معلوماتي؛ قد يشير إلى مسارات مخفية.",
    "No CSP header is sent. CSP helps mitigate cross-site scripting and content injection.":"لا تُرسل ترويسة CSP. تساعد CSP في الحدّ من Cross-Site Scripting وحقن المحتوى.",
    "No policy restricts powerful browser features (camera, geolocation, ...).":"لا توجد سياسة تقيّد ميزات المتصفح القوية (الكاميرا، تحديد الموقع، ...).",
    "Path information may leak to third-party sites through the Referer header.":"قد تتسرّب معلومات المسار إلى مواقع خارجية عبر ترويسة Referer.",
    "Special characters in a query parameter caused a database error message to be returned. This indicates possible SQL injection and weak input handling.":"تسببت رموز خاصة في معامل الاستعلام بإرجاع رسالة خطأ من قاعدة البيانات. وهذا يدل على احتمال وجود SQL Injection وضعف في معالجة المدخلات.",
    "The .git directory is reachable over the web; source code can potentially be reconstructed.":"مجلد .git متاح عبر الويب؛ ويمكن إعادة بناء الشيفرة المصدرية منه.",
    "The Server header reveals the web server type/version and can help attackers target known vulnerabilities.":"تكشف ترويسة Server نوع خادم الويب وإصداره، وقد تساعد المهاجمين على استهداف ثغرات معروفة.",
    "The X-Powered-By header reveals the application framework or language.":"تكشف ترويسة X-Powered-By إطار العمل أو لغة البرمجة المستخدمة في التطبيق.",
    "The server reflects an untrusted Origin or allows '*', which can enable cross-origin data theft in a victim's browser.":"يعكس الخادم Origin غير موثوق أو يسمح بـ '*'، مما قد يتيح سرقة البيانات عبر النطاقات من متصفح الضحية.",
    "The site does not enforce HTTPS via HSTS, which enables SSL-stripping downgrade attacks.":"لا يفرض الموقع HTTPS عبر HSTS، مما يتيح هجمات خفض التشفير (SSL-stripping).",
    "The target is served over HTTP and does not upgrade visitors to HTTPS.":"يُقدَّم الهدف عبر HTTP ولا يحوّل الزوار إلى HTTPS.",
    "This path looks like a login page or administration panel.":"يبدو هذا المسار صفحة تسجيل دخول أو لوحة إدارة.",
    "Without 'nosniff' browsers may try to guess the content type (MIME sniffing).":"بدون 'nosniff' قد يحاول المتصفح تخمين نوع المحتوى (MIME sniffing).",
    "Without HttpOnly, scripts injected via XSS can read the cookie.":"بدون HttpOnly يمكن للسكربتات المحقونة عبر XSS قراءة ملف تعريف الارتباط.",
    "Without X-Frame-Options or CSP frame-ancestors the page can be framed for clickjacking attacks.":"بدون X-Frame-Options أو CSP frame-ancestors يمكن تضمين الصفحة داخل إطار لتنفيذ هجمات clickjacking.",
    "phpinfo discloses server configuration, filesystem paths and loaded extensions.":"تكشف phpinfo إعدادات الخادم ومسارات الملفات والإضافات المحمّلة.",
    /* ----- remediation ----- */
    "Add Referrer-Policy: strict-origin-when-cross-origin or no-referrer":"أضف Referrer-Policy: strict-origin-when-cross-origin أو no-referrer",
    "Add Strict-Transport-Security: max-age=31536000; includeSubDomains":"أضف Strict-Transport-Security: max-age=31536000; includeSubDomains",
    "Add X-Content-Type-Options: nosniff":"أضف X-Content-Type-Options: nosniff",
    "Add X-Frame-Options: DENY or SAMEORIGIN, or use CSP frame-ancestors.":"أضف X-Frame-Options: DENY أو SAMEORIGIN، أو استخدم CSP frame-ancestors.",
    "Prevent framing with X-Frame-Options or CSP frame-ancestors.":"امنع التضمين داخل الإطارات عبر X-Frame-Options أو CSP frame-ancestors.",
    "Add a Content-Security-Policy header that restricts script and resource origins.":"أضف ترويسة Content-Security-Policy تقيّد مصادر السكربتات والموارد.",
    "Add a Permissions-Policy header that disables unused browser features.":"أضف ترويسة Permissions-Policy لتعطيل ميزات المتصفح غير المستخدمة.",
    "Allow only explicitly trusted origins and never combine '*' with credentials.":"اسمح فقط بالأصول الموثوقة صراحةً ولا تجمع '*' مع بيانات الاعتماد.",
    "Never reflect arbitrary Origins with Access-Control-Allow-Credentials: true.":"لا تعكس أي Origin عشوائي مع Access-Control-Allow-Credentials: true.",
    "Apply context-aware output encoding (HTML/attribute/JS) and deploy a strict CSP.":"طبّق ترميز المخرجات المناسب للسياق (HTML/السمات/JS) وفعّل CSP صارمة.",
    "Confirm the port needs to be internet-facing; close it or restrict access if not, and keep the service patched.":"تأكد من أن المنفذ يجب أن يكون متاحًا للإنترنت؛ أغلقه أو قيّد الوصول إليه إن لم يكن كذلك، وحافظ على تحديث الخدمة.",
    "Disable external entities and DTDs in the XML parser (FEATURE_SECURE_PROCESSING / disallow-doctype-decl).":"عطّل الكيانات الخارجية وDTD في محلل XML (FEATURE_SECURE_PROCESSING / disallow-doctype-decl).",
    "Disable introspection in production, enforce query depth/complexity limits and auth on the GraphQL endpoint.":"عطّل الاستكشاف (introspection) في بيئة الإنتاج، وفرض حدودًا لعمق/تعقيد الاستعلامات والمصادقة على نقطة GraphQL.",
    "Disable introspection in production; enforce query depth/complexity limits and auth.":"عطّل الاستكشاف (introspection) في بيئة الإنتاج؛ وفرض حدود العمق/التعقيد والمصادقة.",
    "Disable the X-Powered-By header.":"عطّل ترويسة X-Powered-By.",
    "Enable HTTPS, redirect HTTP to HTTPS and send an HSTS header.":"فعّل HTTPS، وحوّل HTTP إلى HTTPS، وأرسل ترويسة HSTS.",
    "Inventory the host; decommission it or restrict access if it is not meant to be public, and include it in regular scans.":"أدرج المضيف في الجرد؛ وأوقفه أو قيّد الوصول إليه إن لم يكن مخصصًا للعامة، وضمّنه في الفحوص الدورية.",
    "Never render user input as a template. Pass data as context variables to a pre-compiled template, or use a sandboxed engine with autoescaping.":"لا تعرض مدخلات المستخدم كقالب أبدًا. مرّر البيانات كمتغيرات لقالب مُجمَّع مسبقًا، أو استخدم محرك قوالب معزولًا مع الترميز التلقائي.",
    "Purchase or generate a new SSL/TLS certificate to replace the existing one.":"اشترِ أو أنشئ شهادة SSL/TLS جديدة لتحل محل الحالية.",
    "Redirect only to an allow-list of internal paths/hosts; reject absolute and protocol-relative URLs.":"أعد التوجيه فقط إلى قائمة سماح من المسارات/المضيفين الداخليين؛ وارفض الروابط المطلقة والنسبية للبروتوكول.",
    "Remove or genericize the Server header in the web server configuration.":"أزل ترويسة Server أو اجعلها عامة في إعدادات خادم الويب.",
    "Remove sensitive files from the public web root or protect them with authentication and server rules.":"أزل الملفات الحساسة من الجذر العام للموقع أو احمها بالمصادقة وقواعد الخادم.",
    "Remove secrets from the web root; block dotfiles at the server.":"أزل الأسرار من الجذر العام للموقع؛ واحظر الملفات التي تبدأ بنقطة على مستوى الخادم.",
    "Remove the file/endpoint from the web root or restrict it (authentication / IP allow-list); rotate any secret it may have exposed.":"أزل الملف/نقطة الوصول من الجذر العام أو قيّدها (مصادقة / قائمة سماح للعناوين)؛ وغيّر أي سر ربما انكشف.",
    "Review the affected component, apply the vendor patch or hardening guidance referenced by the template, and re-scan to confirm the issue is closed.":"راجع المكوّن المتأثر، وطبّق تحديث المورّد أو إرشادات التحصين المذكورة في القالب، ثم أعد الفحص للتأكد من إغلاق المشكلة.",
    "Set the HttpOnly flag on session cookies.":"فعّل علامة HttpOnly على ملفات تعريف ارتباط الجلسة.",
    "Set the Secure flag on all sensitive cookies.":"فعّل علامة Secure على جميع ملفات تعريف الارتباط الحساسة.",
    "Upgrade Laravel to version 5.5.21 or higher to fix the information disclosure vulnerability.":"حدّث Laravel إلى الإصدار 5.5.21 أو أحدث لإصلاح ثغرة تسريب المعلومات.",
    "Use parameterized queries (prepared statements) and never expose database errors to users.":"استخدم الاستعلامات ذات المعاملات (prepared statements) ولا تعرض أخطاء قاعدة البيانات للمستخدمين.",
    "Validate/allow-list outbound URLs, block link-local/private ranges, require IMDSv2.":"تحقق من الروابط الصادرة واعتمد قائمة سماح، واحظر النطاقات المحلية/الخاصة، واشترط IMDSv2.",
    /* ----- categories ----- */
    "Active exploitation":"استغلال فعّال",
    "Asset discovery · Content":"اكتشاف الأصول · المحتوى",
    "Asset discovery · Subdomain":"اكتشاف الأصول · النطاقات الفرعية",
    "Exposure":"التعرّض",
    "Information Disclosure":"الكشف عن المعلومات",
    "Injection":"الحقن",
    "Known CVE · Version-based":"CVE معروفة · حسب الإصدار",
    "Nuclei · Exposure":"Nuclei · التعرّض",
    "Nuclei · Known CVE":"Nuclei · CVE معروفة",
    "Nuclei · Misconfiguration":"Nuclei · إعداد خاطئ",
    "Nuclei · TLS/SSL":"Nuclei · TLS/SSL",
    "Nuclei · Vulnerability":"Nuclei · ثغرة",
    "Perimeter · Port scan":"المحيط · فحص المنافذ",
    "Security Headers":"ترويسات الأمان",
    "Transport":"النقل",
    "exposure":"تعرّض","headers":"ترويسات","auth":"مصادقة","cors":"CORS","tls":"TLS","xss":"XSS","sqli":"SQLi",
    /* ----- case-file / exploit-path ----- */
    "Finding discovered":"تم اكتشاف الثغرة",
    "Probe request prepared":"تم تجهيز طلب الفحص",
    "Original response observed":"تمت ملاحظة الاستجابة الأصلية",
    "Assertion evaluated":"تم تقييم شرط التحقق",
    "Verification replay executed":"تمت إعادة التنفيذ للتحقق",
    "Gate verdict":"قرار بوابة التحقق",
    "Reproduction steps":"خطوات إعادة الإنتاج",
    "Non-destructive GET probe with assertion for later replay.":"فحص GET غير مدمّر مع شرط تحقق لإعادة التنفيذ لاحقًا.",
    "assertion re-evaluated against the live response":"أُعيد تقييم شرط التحقق على الاستجابة الحية",
    "Probe re-executed against the live target; the evidence was reproduced.":"أُعيد تنفيذ الفحص على الهدف الحي وتم إعادة إنتاج الدليل.",
    "Probe re-executed but the evidence did not reproduce.":"أُعيد تنفيذ الفحص لكن لم يُعاد إنتاج الدليل.",
    "First observation on this host.":"أول ملاحظة على هذا المضيف.",
    "No prior yield recorded for this check.":"لا توجد نتائج سابقة مسجّلة لهذا الفحص.",
    "CONFIRMED":"مؤكَّدة","UNVERIFIED":"غير متحقَّق منها",
    /* ----- API / server errors ----- */
    "Finding not found":"لم يتم العثور على الثغرة",
    "Parent scan not found":"لم يتم العثور على الفحص الأصلي",
    "Finding has no replayable probe":"لا تحتوي الثغرة على فحص قابل لإعادة التنفيذ",
    "Finding has no nuclei template id":"لا تحتوي الثغرة على معرّف قالب nuclei",
    "HTML report file not found":"ملف تقرير HTML غير موجود",
    "Markdown report file not found":"ملف تقرير Markdown غير موجود",
    "Ownership proof required for non-demo targets.":"إثبات الملكية مطلوب للأهداف غير التجريبية.",
    "Retesting discovered assets requires the owner instance or a DNS-verified domain.":"إعادة اختبار الأصول المكتشفة تتطلب نسخة المالك أو نطاقًا موثّقًا عبر DNS.",
    "Aggressive retests require the owner instance or a DNS-verified domain.":"إعادة الاختبار الهجومي تتطلب نسخة المالك أو نطاقًا موثّقًا عبر DNS.",
    "Nuclei retests require the owner instance or a DNS-verified domain.":"إعادة اختبار Nuclei تتطلب نسخة المالك أو نطاقًا موثّقًا عبر DNS.",
    "For safety, local/internal addresses cannot be scanned. Use an authorized public target.":"حفاظًا على الأمان، لا يمكن فحص العناوين المحلية/الداخلية. استخدم هدفًا عامًا مصرّحًا به.",
    "Refused: you must confirm you are authorized to test this target (authorized=true). PENTRIX AI is for authorized security testing only.":"مرفوض: يجب أن تؤكد أنك مخوَّل باختبار هذا الهدف (authorized=true). PENTRIX AI مخصص للاختبار الأمني المصرّح به فقط.",
    "Token file matched.":"تم العثور على ملف الرمز وتطابقه.",
    "Token file not found or did not contain the token.":"ملف الرمز غير موجود أو لا يحتوي على الرمز.",
    "No matching pentrix-verify TXT record.":"لا يوجد سجل TXT مطابق لـ pentrix-verify.",
    "Owner instance — DNS ownership verification bypassed.":"نسخة المالك — تم تجاوز التحقق من ملكية DNS.",
    "Demo target — ownership proof skipped.":"هدف تجريبي — تم تخطي إثبات الملكية.",
    "Demo target":"هدف تجريبي",
    "File method disabled on this instance (DNS TXT required).":"طريقة الملف معطّلة في هذه النسخة (مطلوب DNS TXT).",
    /* ----- scan log lines ----- */
    "Scan started: running safe, non-destructive checks...":"بدأ الفحص: تشغيل فحوص آمنة وغير مدمّرة...",
    "Scan completed successfully.":"اكتمل الفحص بنجاح.",
    "Probing for unencoded reflection of query parameters (XSS indicator)...":"فحص انعكاس معاملات الاستعلام دون ترميز (مؤشر XSS)...",
    "Probing for database error disclosure (SQL injection indicator)...":"فحص تسريب أخطاء قاعدة البيانات (مؤشر SQL Injection)...",
    "Probing common sensitive paths and files...":"فحص المسارات والملفات الحساسة الشائعة...",
    "LLM analysis complete":"اكتمل تحليل النموذج اللغوي",
    "Generating risk summary...":"جارٍ إنشاء ملخص المخاطر...",
    "Generating Markdown and HTML reports...":"جارٍ إنشاء تقارير Markdown وHTML...",
    "Checking transport security...":"فحص أمان النقل...",
    "Checking security headers...":"فحص ترويسات الأمان...",
    "Checking information disclosure headers...":"فحص ترويسات الكشف عن المعلومات...",
    "Checking cookie flags...":"فحص علامات ملفات تعريف الارتباط...",
    "Checking CORS policy...":"فحص سياسة CORS...",
    "Authorization confirmation present - scope locked to the target host.":"تم تأكيد التفويض - نطاق الفحص مقيّد بمضيف الهدف.",
    "Audit started: mapping the attack surface...":"بدأ التدقيق: رسم خريطة سطح الهجوم...",
    "Audit complete":"اكتمل التدقيق",
    "AI bilingual summary (EN + AR) generated.":"تم إنشاء الملخص ثنائي اللغة بالذكاء الاصطناعي (EN + AR).",
    "robots.txt found":"تم العثور على robots.txt",
    "Started by the instance owner — DNS ownership verification bypassed.":"بدأه مالك النسخة — تم تجاوز التحقق من ملكية DNS.",
    "Owner instance — DNS ownership verification bypassed (owner privilege).":"نسخة المالك — تم تجاوز التحقق من ملكية DNS (صلاحية المالك).",
    "Scan mode: light — passive built-in checks only.":"نمط الفحص: خفيف — فحوص مدمجة سلبية فقط.",
    "Scan mode: deep — nuclei template engine enabled (rate-limited, read-only templates).":"نمط الفحص: عميق — تم تفعيل محرك قوالب nuclei (بمعدل محدود وقوالب للقراءة فقط).",
    "Scan mode requested: light (passive)":"النمط المطلوب: خفيف (سلبي)",
    "Scan mode requested: deep (nuclei template engine, read-only)":"النمط المطلوب: عميق (محرك قوالب nuclei، للقراءة فقط)",
    "HTTPS unavailable or connection failed":"HTTPS غير متاح أو فشل الاتصال",
    "nuclei: hard time cap Ns reached - terminating; partial results kept.":"nuclei: بلغ الحد الأقصى للوقت - إنهاء مع الاحتفاظ بالنتائج الجزئية.",
    "Failed to fetch":"تعذّر الاتصال بالخادم"
  };
  const SEVAR = {critical:"حرجة", high:"عالية", medium:"متوسطة", low:"منخفضة", info:"معلوماتية"};
  const STATE_AR = {"Pending":"قيد الانتظار","Testing":"قيد الاختبار","Tested-Safe":"آمن بعد الاختبار","Tested-Vulnerable":"مُصاب بعد الاختبار"};
  const TF = {True:"نعم", False:"لا"};

  // Patterns: [RegExp, (match, L) => arabic string | null]. L(text) returns Arabic or null.
  const P = [];
  const add = (re, fn) => P.push([re, fn]);
  const simple = (re, tpl) => add(re, (m, L) => tpl.replace(/\$(\d)/g, (_, i) => m[+i] == null ? "" : m[+i]));

  /* titles */
  simple(/^Hidden path found: (.+)$/, "مسار مخفي مكتشف: $1");
  simple(/^Exposed path: (.+)$/, "مسار مكشوف: $1");
  simple(/^Exposed database backup: (.+)$/, "نسخة احتياطية لقاعدة البيانات مكشوفة: $1");
  simple(/^Protected path found: (.+)$/, "مسار محمي موجود: $1");
  simple(/^Possible admin\/login interface: (.+)$/, "واجهة إدارة/تسجيل دخول محتملة: $1");
  simple(/^Administrative \/ login interface exposed: (.+)$/, "واجهة إدارة / تسجيل دخول مكشوفة: $1");
  simple(/^API documentation \/ GraphQL console exposed: (.+)$/, "توثيق API / وحدة GraphQL مكشوفة: $1");
  simple(/^Configuration file exposed: (.+)$/, "ملف إعدادات مكشوف: $1");
  simple(/^Version-control metadata exposed: (.+)$/, "بيانات التحكم بالإصدارات مكشوفة: $1");
  simple(/^Web server configuration \(\.htaccess\) exposed: (.+)$/, "إعدادات خادم الويب (.htaccess) مكشوفة: $1");
  simple(/^Cookie without HttpOnly flag: (.+)$/, "ملف تعريف ارتباط بدون علامة HttpOnly: $1");
  simple(/^Cookie without Secure flag: (.+)$/, "ملف تعريف ارتباط بدون علامة Secure: $1");
  simple(/^Database error disclosure via parameter: (.+)$/, "تسريب أخطاء قاعدة البيانات عبر المعامل: $1");
  simple(/^Unencoded parameter reflection \(potential reflected XSS\): (.+)$/, "انعكاس معامل دون ترميز (XSS منعكس محتمل): $1");
  simple(/^Public file present: (.+)$/, "ملف عام موجود: $1");
  simple(/^Open port (\d+\/\w+): (.+)$/, "منفذ مفتوح $1: $2");
  simple(/^Open redirect via '(.+)'$/, "إعادة توجيه مفتوحة عبر '$1'");
  simple(/^Discovered subdomain: (.+)$/, "نطاق فرعي مكتشف: $1");
  simple(/^Laravel <(.+) - Information Disclosure$/, "Laravel <$1 - الكشف عن معلومات");
  simple(/^(CVE-[\d-]+) - (.+) \(potential, version-based\)$/, "$1 - $2 (محتملة، حسب الإصدار)");
  simple(/^Possible reflected XSS via parameter '(.+)'$/, "XSS منعكس محتمل عبر المعامل '$1'");
  simple(/^Database error reflected via parameter '(.+)'$/, "انعكاس خطأ قاعدة بيانات عبر المعامل '$1'");

  /* descriptions */
  add(/^(.+ exposed: \S+) returned HTTP (\d+) \((.+)\)\. Content like this commonly leaks source code, credentials, internal structure or administrative functionality\.$/,
    (m, L) => (L(m[1]) || m[1]) + " — استجاب بـ HTTP " + m[2] + " (" + m[3] + "). مثل هذا المحتوى يُسرّب عادةً الشيفرة المصدرية أو بيانات الاعتماد أو البنية الداخلية أو وظائف إدارية.");
  simple(/^The path (.+) exists on the target \(HTTP (\d+)\) but is not linked from the site\. Review whether it should be reachable\.$/, "المسار $1 موجود على الهدف (HTTP $2) لكنه غير مرتبط من الموقع. راجع ما إذا كان يجب أن يكون متاحًا.");
  simple(/^The path (.+) returns HTTP (\d+) and may expose sensitive information\.$/, "يُرجع المسار $1 الاستجابة HTTP $2 وقد يكشف معلومات حساسة.");
  simple(/^Live host (\S+) was found through passive subdomain enumeration of (\S+) and answers over HTTP\(S\)\. Every exposed host is additional attack surface: confirm it is intended to be public, patched, and covered by your security controls\.$/,
    "تم العثور على المضيف الحي $1 عبر التعداد السلبي للنطاقات الفرعية لـ $2 وهو يستجيب عبر HTTP(S). كل مضيف مكشوف يمثل سطح هجوم إضافيًا: تأكد من أنه مخصص للعامة ومحدَّث ومشمول بضوابطك الأمنية.");
  simple(/^Port (\d+\/\w+) on (\S+) is open, running (.+?)\. Reported for perimeter inventory: confirm the service is intended to be public, patched, and monitored\.$/,
    "المنفذ $1 على $2 مفتوح ويشغّل $3. أُدرج في جرد المحيط: تأكد من أن الخدمة مخصصة للعامة ومحدَّثة ومراقَبة.");
  simple(/^Port (\d+\/\w+) on (\S+) is open and exposes (.+?)\. Sensitive services like this should not be reachable from the public internet - they are a frequent entry point \(weak\/default credentials, known CVEs, data exposure\)\. Restrict access to a VPN \/ allow-list, or move it behind the application tier\.$/,
    "المنفذ $1 على $2 مفتوح ويكشف $3. لا ينبغي أن تكون هذه الخدمات الحساسة متاحة من الإنترنت العام - فهي نقطة دخول شائعة (بيانات اعتماد ضعيفة/افتراضية، ثغرات CVE معروفة، تسريب بيانات). قيّد الوصول عبر VPN / قائمة سماح، أو انقلها خلف طبقة التطبيق.");
  add(/^(.+?) was identified on the target and this version falls inside the NVD affected range \((.+?)\) of (CVE-[\d-]+)\.\s*(.*?)\s*Status: potential \(version-based\)\. Linux distributions often back-port security fixes without changing the version banner - confirm the exact package build before acting\.\s*(References:.*)?$/,
    (m) => "تم رصد " + m[1] + " على الهدف وهذه النسخة ضمن نطاق NVD المتأثر (" + m[2] + ") للثغرة " + m[3] + ". " + m[4] + " الحالة: محتملة (حسب الإصدار). كثيرًا ما تُرحِّل توزيعات لينكس الإصلاحات الأمنية دون تغيير رقم الإصدار - تأكد من بناء الحزمة الفعلي قبل اتخاذ إجراء." + (m[5] ? " " + m[5].replace(/^References:/, "المراجع:") : ""));

  /* remediation */
  simple(/^Upgrade (.+?) to a release outside the affected range \((.+?)\) or apply the vendor\/distribution patch for (CVE-[\d-]+); hide exact version banners \(e\.g\. server_tokens off \/ ServerTokens Prod\)\.$/,
    "حدّث $1 إلى إصدار خارج النطاق المتأثر ($2) أو طبّق تحديث المورّد/التوزيعة للثغرة $3؛ وأخفِ تفاصيل الإصدار (مثل server_tokens off / ServerTokens Prod).");
  simple(/^Firewall (\d+\/\w+) so it is not internet-facing; require authentication and patch the service; if it must be public, restrict by source IP and monitor it\.$/,
    "أغلق المنفذ $1 بجدار الحماية كي لا يكون متاحًا للإنترنت؛ واشترط المصادقة وحدّث الخدمة؛ وإن كان لا بد من إتاحته فقيّده بعناوين المصدر وراقبه.");

  /* case file / exploit path */
  add(/^This check paid off before on this host \((\d+) of (\d+) earlier scans, yield ([\d.]+)\)\.(?: This exact finding was already observed in (\d+) earlier scan\(s\)\.)?$/,
    (m) => "أثمر هذا الفحص سابقًا على هذا المضيف (" + m[1] + " من " + m[2] + " عمليات فحص سابقة، العائد " + m[3] + ")." + (m[4] ? " سبق رصد هذه الثغرة نفسها في " + m[4] + " عمليات فحص سابقة." : ""));
  simple(/^This exact finding was already observed in (\d+) earlier scan\(s\)\.$/, "سبق رصد هذه الثغرة نفسها في $1 عمليات فحص سابقة.");
  add(/^(CONFIRMED|UNVERIFIED) — (.+)$/, (m, L) => (D[m[1]] || m[1]) + " — " + (L(m[2]) || m[2]));
  add(/^(\d+)\. (T\+\S+) (Finding discovered|Probe request prepared|Original response observed|Assertion evaluated|Verification replay executed|Gate verdict|Reproduction steps)\s*(.*)$/,
    (m, L) => m[1] + ". " + m[2] + " " + D[m[3]] + (m[4] ? " " + (L(m[4]) || m[4]) : ""));
  simple(/^HTTP (\S+) · (\S+) bytes · body sha256=(.*)$/, "HTTP $1 · $2 بايت · body sha256=$3");
  simple(/^(CONFIRMED|UNVERIFIED) — evidence hash (.*)$/, "$1 — بصمة الدليل $2");

  /* stage details */
  simple(/^(\d+) case files$/, "$1 ملف حالة");
  simple(/^(\d+) confirmed \/ (\d+) unverified$/, "$1 مؤكَّدة / $2 غير متحقَّق منها");
  simple(/^(\d+) findings scored$/, "تم تقييم $1 ثغرة");
  simple(/^(\d+) raw findings - (\d+) requests$/, "$1 نتيجة خام - $2 طلب");
  simple(/^(\d+) recorded$/, "تم تسجيل $1");
  simple(/^(\d+) facts - (\d+) fertile checks$/, "$1 حقيقة - $2 فحوص مثمرة");
  simple(/^(\d+)\/(\d+) replayed$/, "أُعيد تنفيذ $1/$2");
  simple(/^(\d+) built-in findings · (.+)$/, "$1 نتيجة مدمجة · $2");
  simple(/^Re-running (\d+) matched nuclei template\(s\)$/, "إعادة تشغيل $1 من قوالب nuclei المطابقة");
  simple(/^nuclei on (\d+) discovered asset\(s\)$/, "nuclei على $1 من الأصول المكتشفة");
  add(/^Scope: (.+) · demo=(\w+) · memory: (\d+) facts$/, (m) => "النطاق: " + m[1] + " · تجريبي: " + (TF[m[2]] || m[2]) + " · الذاكرة: " + m[3] + " حقيقة");
  simple(/^deep crawl \(katana\)$/, "زحف عميق (katana)");

  /* counters / chips */
  add(/^(critical|high|medium|low|info): (\d+)$/, (m) => SEVAR[m[1]] + ": " + m[2]);
  add(/^(Pending|Testing|Tested-Safe|Tested-Vulnerable): (\d+)$/, (m) => STATE_AR[m[1]] + ": " + m[2]);

  /* Phase 3: autonomous agent log lines */
  simple(/^\[agent\] Autonomous AI agent engaged — caps: (\d+) planning rounds, (\d+) AI calls, (\d+)s, request budget (\d+)\. Read-only actions only; every finding still goes through live-replay verification\.$/, "[الوكيل] تم تشغيل الوكيل الذكي المستقل — الحدود: $1 جولات تخطيط، $2 استدعاءات ذكاء اصطناعي، $3 ثانية، ميزانية الطلبات $4. إجراءات قراءة فقط؛ وكل ثغرة تمر بالتحقق بإعادة التنفيذ الحي.");
  simple(/^\[agent\] Plan (\d+)\/(\d+): (.*)$/s, "[الوكيل] الخطة $1/$2: $3");
  simple(/^\[agent\] Hypotheses: (.*)$/s, "[الوكيل] الفرضيات: $1");
  simple(/^\[agent\] Action: run check (\S+)$/, "[الوكيل] إجراء: تشغيل الفحص $1");
  simple(/^\[agent\] Action: probe (\d+) targeted path\(s\): (.*)$/, "[الوكيل] إجراء: فحص $1 مسار مستهدف: $2");
  simple(/^\[agent\] Action: targeted (\S+) probes on (\d+) URL\(s\): (.*)$/, "[الوكيل] إجراء: فحوص $1 مستهدفة على $2 رابط: $3");
  simple(/^\[agent\] Iteration (\d+) result: (\d+) new finding\(s\), (\d+)\/(\d+) requests used\.$/, "[الوكيل] نتيجة الجولة $1: $2 ثغرة جديدة، $3/$4 طلب مستخدم.");
  simple(/^\[agent\] Iteration cap reached \((\d+)\); planning stopped\.$/, "[الوكيل] تم بلوغ حد الجولات ($1)؛ توقف التخطيط.");
  simple(/^\[agent\] AI-call cap reached \((\d+)\); planning stopped\.$/, "[الوكيل] تم بلوغ حد استدعاءات الذكاء الاصطناعي ($1)؛ توقف التخطيط.");
  simple(/^\[agent\] Time cap reached \((\d+)s\); planning stopped\.$/, "[الوكيل] تم بلوغ الحد الزمني ($1 ثانية)؛ توقف التخطيط.");
  simple(/^\[agent\] AI planner unavailable \((.+)\); falling back to the normal orchestrated scan for the remaining checks\.$/, "[الوكيل] مخطط الذكاء الاصطناعي غير متاح ($1)؛ الرجوع إلى الفحص العادي للفحوص المتبقية.");
  simple(/^\[agent\] AI planner stopped \((.+)\) after (\d+) round\(s\); remaining checks run as normal\.$/, "[الوكيل] توقف مخطط الذكاء الاصطناعي ($1) بعد $2 جولة؛ تُنفّذ الفحوص المتبقية بشكل عادي.");
  simple(/^\[agent\] AI planner hiccup \((.+)\); retrying once\.\.\.$/, "[الوكيل] تعثّر مؤقت في مخطط الذكاء الاصطناعي ($1)؛ إعادة المحاولة مرة واحدة...");
  simple(/^\[agent\] Coverage sweep \(baseline guarantee\): (.*)$/, "[الوكيل] مسح التغطية (ضمان الحد الأدنى): $1");
  simple(/^\[agent\] Done: (\d+) planning round\(s\), (\d+) AI call\(s\), (\d+) raw finding\(s\), (\d+) requests\.$/, "[الوكيل] انتهى: $1 جولة تخطيط، $2 استدعاء ذكاء اصطناعي، $3 نتيجة خام، $4 طلب.");
  simple(/^Autonomous AI agent: ON \(base mode (\w+)\) — the agent plans the scan stage itself, inside the (\w+) mode's safety limits\.$/, "الوكيل الذكي المستقل: مفعّل (النمط الأساسي $1) — يخطط الوكيل لمرحلة الفحص بنفسه ضمن حدود الأمان للنمط $2.");
  simple(/^Autonomous AI agent refused: (.*)$/, "تم رفض الوكيل الذكي المستقل: يعمل فقط في نسخة المالك أو على نطاق موثّق عبر DNS (أو معطّل بالإعدادات). الاستمرار بالفحص العادي.");
  simple(/^AI PoC: (\d+)\/(\d+) batch\(es\) unavailable \((.+)\); other PoCs kept\.$/, "إثبات المفهوم بالذكاء الاصطناعي: $1/$2 دفعة غير متاحة ($3)؛ تم الاحتفاظ بباقي الإثباتات.");
  /* log lines */
  simple(/^Check order \(per-target memory\): (.+)$/, "ترتيب الفحوص (حسب ذاكرة الهدف): $1");
  simple(/^Enabled checks \(depth layers\): (.+)$/, "الفحوص المفعّلة (طبقات العمق): $1");
  simple(/^Memory read: host '(.+)' seen in (\d+) earlier scan\(s\); (\d+) learned facts; fertile: (.*); barren: (.*)\.$/, "قراءة الذاكرة: المضيف '$1' ظهر في $2 من عمليات الفحص السابقة؛ $3 حقيقة متعلَّمة؛ الفحوص المثمرة: $4؛ الفحوص غير المثمرة: $5.");
  add(/^none$/, () => "لا شيء");
  simple(/^Memory read: no prior knowledge of host '(.+)' - first assessment\.$/, "قراءة الذاكرة: لا توجد معرفة سابقة بالمضيف '$1' - هذا أول تقييم.");
  add(/^— (.+)$/, (m, L) => { const r = L(m[1]); return r ? "— " + r : null; });
  add(/^\[(info|warn|error|success|debug)\] (.+)$/s, (m, L) => { const r = L(m[2]); return r ? "[" + m[1] + "] " + r : null; });
  simple(/^Verification complete: (\d+) confirmed, (\d+) unverified \(demoted, not dropped\) - (\d+) replay requests\.$/, "اكتمل التحقق: $1 مؤكَّدة، $2 غير متحقَّق منها (خُفِّضت أولويتها ولم تُحذف) - $3 طلب إعادة تنفيذ.");
  simple(/^Using LLM \((.+)\) to reason about the findings\.\.\.$/, "استخدام النموذج اللغوي ($1) لتحليل الثغرات...");
  simple(/^Triage complete: (\d+) findings scored with CVSS v(\S+)$/, "اكتمل الفرز: تم تقييم $1 ثغرة بمعيار CVSS v$2");
  simple(/^Scan complete - (\d+) raw findings, HTTP requests=(\d+)$/, "اكتمل الفحص - $1 نتيجة خام، عدد طلبات HTTP = $2");
  simple(/^(\d+) findings recorded\.$/, "تم تسجيل $1 ثغرة.");
  simple(/^Memory write: (\S+) strengthened \(yield (\S+) -> (\S+), hits=(\d+)\)$/, "كتابة في الذاكرة: تم تعزيز $1 (العائد $2 ← $3، الإصابات=$4)");
  simple(/^Memory write: (\d+) facts stored \((\d+) new\) for '(.+)'\.$/, "كتابة في الذاكرة: تم حفظ $1 حقيقة ($2 جديدة) للمضيف '$3'.");
  simple(/^Generating bilingual executive summary with the model \((.+)\)\.\.\.$/, "جارٍ إنشاء الملخص التنفيذي ثنائي اللغة بالنموذج ($1)...");
  add(/^Discovered: (.+)$/, (m, L) => "اكتُشف: " + (L(m[1]) || m[1]));
  simple(/^Depth layers enabled: (.+)$/, "طبقات العمق المفعّلة: $1");
  simple(/^Coverage ledger updated: (\d+) assets · (.+)$/, "تم تحديث سجل التغطية: $1 أصل · $2");
  simple(/^AI verification: second opinion on (\d+) confirmed finding group\(s\) \((\d+) findings\)\.\.\.$/, "التحقق بالذكاء الاصطناعي: رأي ثانٍ في $1 مجموعة ثغرات مؤكَّدة ($2 ثغرة)...");
  simple(/^AI verification done: (\d+) true positive, (\d+) likely false positive, (\d+) PoC\(s\) \((\d+) tokens, (\d+) call\(s\)\)\.$/, "اكتمل التحقق بالذكاء الاصطناعي: $1 إيجابية صحيحة، $2 إيجابية كاذبة محتملة، $3 إثبات مفهوم ($4 رمز، $5 استدعاء).");
  simple(/^AI remediation: fix guidance for (\d+) confirmed finding group\(s\)\.\.\.$/, "المعالجة بالذكاء الاصطناعي: إرشادات إصلاح لـ $1 مجموعة ثغرات مؤكَّدة...");
  simple(/^AI remediation done: (\d+)\/(\d+) group\(s\) \((\d+) tokens, (\d+) call\)\.$/, "اكتملت المعالجة بالذكاء الاصطناعي: $1/$2 مجموعة ($3 رمز، $4 استدعاء).");
  simple(/^AI PoC: generating demonstration-only PoCs for (\d+) true-positive group\(s\)\.\.\.$/, "إثبات المفهوم بالذكاء الاصطناعي: إنشاء إثباتات توضيحية فقط لـ $1 مجموعة إيجابية صحيحة...");
  simple(/^Target reachable: HTTP (\d+) - (.+)$/, "الهدف متاح: HTTP $1 - $2");
  simple(/^PENTRIX AI session started for target: (.+)$/, "بدأت جلسة PENTRIX AI للهدف: $1");
  simple(/^Scan session created\. Target=(.+?)\. Notes=(.*)$/, "تم إنشاء جلسة الفحص. الهدف=$1. ملاحظات=$2");
  simple(/^Report saved: (.+)$/, "تم حفظ التقرير: $1");
  simple(/^Technologies: (.+)$/, "التقنيات: $1");
  simple(/^Discovery: httpx probing (\d+) in-scope name\(s\) at (\d+) req\/s$/, "الاكتشاف: فحص httpx لـ $1 اسم ضمن النطاق بمعدل $2 طلب/ثانية");
  simple(/^Verification gate: re-executing the (\d+) matched nuclei template\(s\) against the live target\.$/, "بوابة التحقق: إعادة تنفيذ $1 من قوالب nuclei المطابقة على الهدف الحي.");
  add(/^Verification gate: CONFIRMED - (.+) \(CVSS ([\d.]+)\)$/, (m, L) => "بوابة التحقق: مؤكَّدة - " + (L(m[1]) || m[1]) + " (CVSS " + m[2] + ")");
  add(/^Verification gate: UNVERIFIED - (.+) \(CVSS ([\d.]+)\)$/, (m, L) => "بوابة التحقق: غير متحقَّق منها - " + (L(m[1]) || m[1]) + " (CVSS " + m[2] + ")");
  add(/^Memory: (.+?) - (This check paid off before.*)$/, (m, L) => "الذاكرة: " + (L(m[1]) || m[1]) + " - " + (L(m[2]) || m[2]));
  simple(/^Memory: probing (\d+) previously productive path\(s\) first: (.+)$/, "الذاكرة: فحص $1 من المسارات المثمرة سابقًا أولًا: $2");
  simple(/^Port scan: nmap (.*)$/, "فحص المنافذ: nmap $1");
  simple(/^Port scan: (\d+) open port\(s\) across (\d+) host\(s\)$/, "فحص المنافذ: $1 منفذ مفتوح عبر $2 مضيف");
  simple(/^Perimeter scan: (\d+) open port\(s\) -> (\d+) finding\(s\)\.$/, "فحص المحيط: $1 منفذ مفتوح ← $2 ثغرة.");
  simple(/^Scan failed: (.+)$/, "فشل الفحص: $1");
  simple(/^Report not ready yet \(status: (.+)\)$/, "التقرير غير جاهز بعد (الحالة: $1)");
  simple(/^Scan is not running \(status=(.+)\)$/, "الفحص غير قيد التشغيل (الحالة=$1)");
  simple(/^Retest failed: (.+)$/, "فشلت إعادة الاختبار: $1");
  simple(/^DNS lookup failed: (.+)$/, "فشل استعلام DNS: $1");
  simple(/^TXT record matched: (.+)$/, "تطابق سجل TXT: $1");
  simple(/^(Light|Deep|Aggressive) mode is only available on the owner instance or on a domain you have verified via DNS TXT\. Demo targets run in light \(passive\) mode\.$/, "النمط $1 متاح فقط في نسخة المالك أو على نطاق موثّق عبر DNS TXT. الأهداف التجريبية تعمل بالنمط الخفيف (السلبي).");

  window.PX_I18N_EXTRA = { dict: D, pats: P };
})();
