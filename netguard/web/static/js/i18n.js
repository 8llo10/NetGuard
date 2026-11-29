/* NetGuard bilingual UI, entirely local. English technical identifiers/values stay unchanged.
 * Local preference is browser-only, not a server or device setting.
 * Converts known interface copy, not arbitrary user names or network observations. */
(() => {
  "use strict";
  const STORAGE_KEY = "netguard-interface-language";
  const AR = Object.freeze({
    /* Shell and authentication — product / tool names remain English. */
    "Overview": "Dashboard",
    "Dashboard": "Dashboard",
    "Devices": "Devices",
    "Alerts": "Alerts",
    "Networks": "Networks",
    "Trusted": "Trusted",
    "Unknown": "Unknown",
    "Scan now": "Scan now",
    "WORKSPACE": "مساحة العمل",
    "SYSTEM": "النظام",
    "NETWORK MONITOR": "NETWORK MONITOR",
    "Local installation": "نسخة محلية",
    "Administrator": "المسؤول",
    "Sign out": "تسجيل الخروج",
    "Open navigation": "فتح قائمة التنقل",
    "Skip to content": "تجاوز إلى المحتوى",
    "Interface language": "لغة الواجهة",
    "NetGuard overview": "الصفحة الرئيسية لـ NetGuard",
    "Select or edit network": "اختيار الشبكة أو تعديلها",
    "Open Network settings. Active network: none": "فتح Networks. لا توجد شبكة نشطة",
    "Choose network": "اختيار شبكة",
    "Connecting": "جارٍ الاتصال",
    "No network": "لا توجد شبكة",
    "Scanning...": "جارٍ Scan...",
    "Scan error": "خطأ في Scan",
    "Waiting for router": "بانتظار Router",
    "Waiting for successful scan": "بانتظار Scan ناجح",
    "Manual mode": "وضع يدوي",
    "Manual scanning": "Scan يدوي",
    "Scan now": "Scan now",
    "Network scan in progress": "يجري Scan للشبكة",
    "Run scan": "تشغيل Scan",
    "Run a new full ARP scan": "تشغيل Scan جديد للشبكة باستخدام ARP",
    "Dismiss notification": "إغلاق الإشعار",
    "Network settings": "إعدادات الشبكة",
    "Sign in": "تسجيل الدخول",
    "Username": "اسم المستخدم",
    "Password": "كلمة المرور",
    "ADMIN ACCESS": "دخول المسؤول",
    "Welcome back": "مرحبًا بعودتك",
    "Sign in to your local workspace.": "سجّل الدخول إلى مساحة العمل المحلية.",
    "Local installation · private device data": "نسخة محلية · بيانات الأجهزة خاصة",
    "LOCAL NETWORK VISIBILITY": "رؤية أوضح للشبكة المحلية",
    "Know your network.": "اعرف شبكتك.",
    "Review the unknown.": "راجع الأجهزة غير المعروفة.",
    "A clear view of devices, observations and trust decisions.": "عرض منظم للأجهزة ونتائج Scan وقرارات Trusted.",
    "Device discovery": "اكتشاف الأجهزة",
    "Trust review": "مراجعة Trusted",
    "Create an admin account first:": "أنشئ حساب مسؤول أولًا:",
    "Incorrect username or password.": "اسم المستخدم أو كلمة المرور غير صحيحة.",
    "Too many attempts. Try again in five minutes.": "محاولات كثيرة. حاول مجددًا بعد خمس دقائق.",
    "Page not found": "الصفحة غير موجودة",
    "Invalid request": "طلب غير صالح",
    "The requested page does not exist.": "الصفحة المطلوبة غير موجودة.",
    "Back to overview": "العودة إلى Dashboard",
    "Back to sign in": "العودة إلى تسجيل الدخول",

    /* Dashboard. */
    "NETWORK OPERATIONS": "عمليات الشبكة",
    "No active network": "لا توجد شبكة نشطة",
    "Local monitoring workspace": "لوحة المراقبة المحلية",
    "Network summary": "ملخص الشبكة",
    "Seen in latest scan": "ظهرت في آخر Scan",
    "Observed MACs, not confirmed online": "عناوين MAC مستجيبة، وليست Online مؤكدة",
    "Saved devices": "الأجهزة المحفوظة",
    "All known MAC identities": "جميع عناوين MAC المعروفة",
    "Verified and stored approvals": "أجهزة راجعها المسؤول واعتمدها",
    "Needs review": "بانتظار المراجعة",
    "Unapproved MAC identities": "عناوين MAC لم تُعتمد",
    "Discovery status": "حالة الاكتشاف",
    "Select a network to begin": "اختر شبكة للبدء",
    "Choose a network": "اختر شبكة",
    "Continuous discovery active": "Scan الدوري يعمل",
    "Monitoring scheduled · no fresh scan evidence": "المراقبة مفعّلة · لا توجد نتيجة Scan حديثة",
    "Scanning local network...": "جارٍ Scan للشبكة المحلية...",
    "Last scan:": "آخر Scan:",
    "Not yet": "ليس بعد",
    "ARP discovery": "ARP discovery",
    "Latest devices": "أحدث الأجهزة",
    "Check network readiness": "التحقق من جاهزية الشبكة",
    "Recent real devices": "أحدث الأجهزة الفعلية",
    "Recent devices": "الأجهزة الأخيرة",
    "Latest observed identities": "آخر عناوين MAC التي تم رصدها",
    "View all devices": "عرض جميع الأجهزة",
    "Recent real alerts": "أحدث Alerts الفعلية",
    "Recent alerts": "آخر Alerts",
    "Discoveries and trust changes": "الاكتشافات وتغييرات Trusted",
    "All alerts": "جميع Alerts",
    "Saved scan audit": "سجل Scan المحفوظ",
    "Latest scans": "آخر عمليات Scan",
    "Real saved scan history": "نتائج Scan الفعلية المحفوظة",
    "Full history": "السجل الكامل",
    "Active network details": "تفاصيل الشبكة النشطة",
    "Network details": "تفاصيل الشبكة",
    "Choose an authorized profile": "اختر ملف شبكة مصرحًا بفحصها",
    "Edit network": "تعديل الشبكة",
    "Gateway": "Gateway",
    "Network CIDR": "Network CIDR",
    "Discovery source": "Discovery source",
    "Not configured": "لم يتم الإعداد",
    "Router-confirmed now": "تأكيد من Router الآن",
    "AP clients": "أجهزة متصلة بـ AP",
    "Open real network lab": "فتح Real network lab",
    "ARP reports devices that responded to a scan; it cannot prove current Wi-Fi association or disconnection.": "يعرض ARP الأجهزة التي استجابت إلى Scan فقط؛ ولا يثبت اتصال Wi-Fi الحالي أو الانفصال.",
    "About Live Wi-Fi": "حول Live Wi-Fi",

    /* Device inventory and verification. */
    "DEVICE INTELLIGENCE ·": "معلومات الأجهزة ·",
    "NO ACTIVE NETWORK": "لا توجد شبكة نشطة",
    "Last scan results and saved inventory.": "نتائج آخر Scan والأجهزة المحفوظة.",
    "New or unapproved MAC addresses pending an administrator's review.": "عناوين MAC جديدة أو غير معتمدة تنتظر مراجعة المسؤول.",
    "Devices approved by an administrator. Approval is not cryptographic identity proof.": "أجهزة اعتمدها المسؤول. اعتماد MAC لا يضمن الهوية بصورة قطعية.",
    "Find a device instantly by IP, MAC, owner or vendor.": "ابحث عن جهاز باستخدام IP أو MAC أو المالك أو الشركة المصنعة.",
    "Inventory counts": "أعداد الأجهزة",
    "Saved identities": "عناوين محفوظة",
    "Need review": "تحتاج مراجعة",
    "One record per MAC · approvals persist after rescans": "سجل واحد لكل MAC · تبقى الموافقة محفوظة بعد إعادة Scan",
    "Device filters": "تصنيف الأجهزة",
    "Recently detected": "تم رصدها مؤخرًا",
    "Recently detected clients": "أجهزة تم رصدها مؤخرًا",
    "Real evidence within 90 seconds": "استجابات فعلية خلال آخر 90 ثانية",
    "Detected recently": "تم رصده مؤخرًا",
    "Not detected recently": "لم يُرصد مؤخرًا",
    "Recently detected clients and saved device history.": "الأجهزة التي استجابت مؤخرًا وسجل الأجهزة المحفوظ.",
    "No clients detected recently": "لا توجد أجهزة مستجيبة مؤخرًا",
    "Devices stay in All saved even after recent evidence expires. Check the Hotspot connection or run Scan now.": "تبقى الأجهزة القديمة في All saved حتى بعد انتهاء فترة الرصد الحديث. تأكد من Hotspot أو شغّل Scan now.",
    "Check the Hotspot or open All saved for earlier observations.": "تحقق من Hotspot أو افتح All saved للسجلات السابقة.",
    "This computer and the Gateway are excluded. ARP does not prove an active Wi-Fi connection.": "هذا اللابتوب وGateway مستبعدان من عدد الأجهزة. ARP ما يثبت اتصال Wi-Fi الفعلي.",
    "A real scan recently detected this MAC; an active Wi-Fi connection has not been verified": "استجاب هذا MAC لفحص حقيقي مؤخرًا، لكن الاتصال الحالي بـ Wi-Fi مو مؤكد.",
    "No recent response; this does not prove disconnection. Check saved history or a supported router association source.": "ما فيه استجابة حديثة، لكن هذا ما يثبت الانفصال. راجع السجل أو بيانات Router إذا كانت مدعومة.",
    "Recently detected shows actual responses from the last 90 seconds instead of removing a device after one missed scan. All saved keeps older records. This computer and its network Gateway are excluded from client counts. ARP alone cannot confirm a Wi-Fi connection or disconnection.": "Recently detected تعرض الأجهزة المستجيبة خلال آخر 90 ثانية حتى لو ما ردّت على Scan واحد. All saved يحتفظ بالسجلات السابقة. اللابتوب المستضيف وGateway ما ينحسبون كأجهزة. ARP وحده ما يؤكد الاتصال أو الانفصال.",
    "Only a fresh direct OpenWrt association is labelled Connected. One missed ARP response does not remove a recently detected device, and a missed response never proves it disconnected.": "حالة Connected تكون مؤكدة فقط ببيانات OpenWrt المباشرة. عدم الرد في Scan واحد ما يشيل جهاز تم رصده مؤخرًا وما يثبت انفصاله.",
    "Latest scan": "آخر Scan",
    "All saved": "كل الأجهزة المحفوظة",
    "AP connected": "متصلة بـ AP",
    "Sort": "الترتيب",
    "Sort devices": "ترتيب الأجهزة",
    "Recently seen": "الأحدث ظهورًا",
    "IP address": "عنوان IP",
    "Device name": "اسم الجهاز",
    "Search by MAC, IP or name": "ابحث باستخدام MAC أو IP أو اسم الجهاز",
    "Search devices by MAC, IP, name, owner or vendor": "البحث عن جهاز باستخدام MAC أو IP أو الاسم أو المالك أو الشركة المصنعة",
    "Clear device search": "مسح البحث",
    "Clear search": "مسح البحث",
    "About the device list": "حول قائمة الأجهزة",
    "All saved contains both Trusted and Unknown—never two copies of the same MAC. ARP records scan responses; it does not prove online/offline status. Review a device's Wi-Fi MAC before trusting it.": "تضم All saved حالتي Trusted وUnknown دون تكرار MAC. نتائج ARP لا تثبت حالة Online أو Offline. تأكد من MAC في إعدادات Wi-Fi للجهاز قبل اعتماده.",
    "Live rows are paused while Details or Review is open. Close the panel to load the newest scan and trust updates; unsaved form input will not be discarded.": "توقّف التحديث المرئي مؤقتًا أثناء فتح تفاصيل الجهاز أو المراجعة لحماية المدخلات غير المحفوظة. أغلق النافذة لتحديث القائمة.",
    "Device identity": "هوية الجهاز",
    "Last known IP": "آخر IP معروف",
    "Connection evidence": "دليل الاتصال",
    "Last observation": "آخر رصد",
    "Trust": "حالة الثقة",
    "Actions": "الإجراءات",
    "Action": "الإجراء",
    "Device": "الجهاز",
    "Device details": "تفاصيل الجهاز",
    "Verify device": "التحقق من الجهاز",
    "Vendor": "الشركة المصنعة",
    "Name source": "مصدر الاسم",
    "First seen": "أول ظهور",
    "Last seen": "آخر ظهور",
    "Confirmed connected": "اتصال مؤكد",
    "Connected · Hotspot reported": "متصل · مؤكد من نقطة الاتصال",
    "Recent direct Windows Hotspot client report": "بيانات حديثة مباشرة من نقطة اتصال Windows",
    "Windows observations": "أجهزة مرصودة من Windows",
    "Connection status is confirmed only by a supported access point or local hotspot. A missed response does not prove disconnection.": "تؤكد حالة الاتصال من نقطة وصول مدعومة أو نقطة الاتصال المحلية. عدم الاستجابة لا يثبت الانفصال.",
    "Last evidence": "آخر دليل",
    "Presence confidence": "موثوقية دليل الاتصال",
    "MAC category": "تصنيف MAC",
    "Possible private MAC": "قد يكون MAC خاصًا",
    "Re-verification required": "يحتاج إعادة التحقق",
    "Locally administered MAC may be private, virtual or managed. It is not proof of randomization.": "قد يكون MAC محليًا أو خاصًا أو افتراضيًا. لا يثبت وحده العشوائية.",
    "Possibly private / locally administered": "قد يكون MAC خاصًا أو محليًا",
    "Vendor assigned or other": "معرّف من الشركة المصنعة أو نوع آخر",
    "Approved after check": "تاريخ الاعتماد بعد التحقق",
    "Reviewer": "من راجع الجهاز",
    "Owner": "المالك",
    "Friendly name": "اسم الجهاز",
    "e.g. My iPhone": "مثل My iPhone",
    "Optional owner": "اسم المالك (اختياري)",
    "Save device details": "حفظ تفاصيل الجهاز",
    "IP not reported": "لم يُرصد IP",
    "Seen in latest ARP scan": "ظهر في آخر ARP Scan",
    "Not seen in latest ARP scan": "لم يظهر في آخر ARP Scan",
    "No devices yet": "لا توجد أجهزة بعد",
    "Scan your authorized network to get started.": "ابدأ Scan للشبكة المصرح لك باختبارها.",
    "No devices in this view": "لا توجد أجهزة في هذا القسم",
    "Try All saved or run a new scan.": "جرّب All saved أو شغّل Scan جديدًا.",
    "No matching devices. Try a full MAC address, an IP, or a name.": "لا توجد نتائج مطابقة. جرّب MAC كاملًا أو IP أو اسم جهاز.",
    "Only a fresh direct OpenWrt association is labelled Connected. If an ARP scan misses a device, its connection remains unknown.": "تعني Connected اتصالًا مؤكدًا من OpenWrt حديثًا فقط. عدم ظهور جهاز في ARP Scan لا يثبت الانفصال.",
    "Scan history": "Scan history",
    "Verify before trusting": "تحقق قبل اعتماد الجهاز",
    "Check this physical device on the current Wi-Fi. Changing MAC mode may assign a new MAC: reconnect, then confirm the exact address matches NetGuard.": "افتح إعدادات Wi-Fi على الجهاز نفسه. قد يتغير MAC عند تغيير وضع الخصوصية؛ أعد الاتصال ثم طابق العنوان مع NetGuard.",
    "Possible private or virtual MAC. This cannot be determined definitively from its bits.": "قد يكون MAC خاصًا أو افتراضيًا؛ لا يمكن الجزم من البتات وحدها.",
    "Need help checking the MAC address?": "تحتاج مساعدة للتحقق من MAC؟",
    "Help the device owner verify their Wi-Fi MAC": "ساعد صاحب الجهاز على التحقق من Wi-Fi MAC",
    "Share iPhone steps": "مشاركة خطوات iPhone",
    "Share Android steps": "مشاركة خطوات Android",
    "Copy full guide": "نسخ الدليل كاملًا",
    "Share uses your device's share sheet when available; otherwise it copies steps for manual sending. No silent push or remote phone setting changes.": "المشاركة تستخدم نافذة المشاركة إن توفرت، أو تنسخ التعليمات لإرسالها يدويًا. لا توجد رسائل تلقائية إلى الجوال أو تعديل لإعداداته عن بُعد.",
    "MAC in device Wi-Fi settings matches": "عنوان MAC في إعدادات Wi-Fi للجهاز يطابق",
    "Device reconnected to this Wi-Fi after checking its address mode.": "أعاد الجهاز الاتصال بـ Wi-Fi بعد التأكد من وضع عنوان MAC.",
    "Private / Random MAC setting": "إعداد Private / Random MAC",
    "Select what you verified": "اختر الإعداد الذي تحققت منه",
    "Off (hardware MAC)": "Off (عنوان MAC الأصلي)",
    "Fixed (stable per-network private MAC)": "Fixed (عنوان MAC خاص وثابت للشبكة)",
    "Name": "الاسم",
    "Verified device name": "اسم الجهاز بعد التحقق",
    "(optional)": "(اختياري)",
    "Mark as trusted": "إضافة إلى Trusted",
    "Revoke trust": "إلغاء Trusted",
    "Move this device back to Unknown?": "هل تريد نقل الجهاز مجددًا إلى Unknown؟",
    "Close device panel": "إغلاق نافذة الجهاز",
    "No device selected": "لم يتم اختيار جهاز",
    "Save changes": "حفظ التغييرات",

    /* Security alerts — clear event type & historical context. */
    "SECURITY REVIEW · AUDITABLE EVIDENCE": "مراجعة الأمان · سجل قابل للتدقيق",
    "New identifiers and trust changes, backed by stored evidence.": "عناوين جديدة وتغييرات Trusted موثقة في السجل.",
    "New unknown MACs require administrator verification before approval.": "أي MAC جديد في Unknown يحتاج مراجعة المسؤول قبل الاعتماد.",
    "Review unknown devices": "مراجعة أجهزة Unknown",
    "Browser notifications (optional)": "إشعارات المتصفح (اختيارية)",
    "Optional notifications for this computer": "إشعارات اختيارية لهذا الجهاز",
    "Notifications on this computer only": "الإشعارات على هذا الكمبيوتر فقط",
    "With permission and an open NetGuard tab, notify this browser of newly discovered unknown MAC identities. This does not notify the unknown phone or prove router association.": "بموافقتك وبوجود تبويب NetGuard مفتوح، يستقبل هذا المتصفح إشعارات عن MAC جديد في Unknown. لا يُرسل شيء إلى الجوال المكتشف ولا يثبت اتصاله بالـRouter.",
    "Notifications are off until you opt in.": "الإشعارات معطّلة إلى أن تفعّلها.",
    "Enable notifications": "تفعيل الإشعارات",
    "Enable on this computer": "التفعيل على هذا الكمبيوتر",
    "Turn off browser alerts": "إيقاف إشعارات المتصفح",
    "Blocked in browser settings": "محظور من إعدادات المتصفح",
    "Not supported": "غير مدعوم",
    "Notification permission unavailable.": "تعذّر الوصول إلى صلاحية إشعارات المتصفح.",
    "Enabled for this browser tab. Alerts require an open NetGuard page.": "مفعّلة لهذا التبويب. يلزم إبقاء صفحة NetGuard مفتوحة.",
    "This browser has blocked notifications. Change permission in browser settings.": "حظر المتصفح الإشعارات. غيّر الصلاحية من إعداداته.",
    "Off. You decide whether to enable this optional feature.": "متوقفة. يمكنك تفعيلها اختياريًا.",
    "This browser does not support desktop notifications here.": "المتصفح لا يدعم إشعارات سطح المكتب هنا.",
    "Network activity": "نشاط الشبكة",
    "Saved first-seen events and trust changes. No inferred Wi-Fi join/leave timestamps.": "سجل أول ظهور وتغييرات Trusted؛ بدون افتراض أوقات اتصال أو فصل Wi-Fi.",
    "All events": "كل الأحداث",
    "New devices": "أجهزة جديدة",
    "Trust revoked": "إلغاء Trusted",
    "New unknown device": "جهاز جديد في Unknown",
    "Unrecognized device": "جهاز غير معروف",
    "First seen · now Trusted": "أول ظهور · الآن Trusted",
    "FIRST SEEN": "أول ظهور",
    "NOW TRUSTED": "الآن Trusted",
    "ADMIN ACTION": "إجراء المسؤول",
    "Review": "مراجعة",
    "View trusted": "عرض Trusted",
    "No alerts yet": "لا توجد Alerts بعد",
    "Previously unseen MACs will be recorded here after genuine scans.": "سيظهر هنا سجل MAC جديد بعد Scan فعلي.",
    "New device alerts will appear here.": "ستظهر هنا Alerts الأجهزة الجديدة.",
    "No events match this filter.": "لا توجد أحداث تطابق هذا الفلتر.",
    "Need to verify a new device? Open Unknown → Review to share owner instructions manually.": "للتحقق من جهاز جديد، افتح Unknown ثم Review لمشاركة التعليمات يدويًا.",
    "Historical alerts remain after approval.": "يظل الحدث محفوظًا حتى بعد اعتماد الجهاز.",
    "First seen": "أول ظهور",

    /* History and CSV. */
    "AUDIT TRAIL": "سجل التدقيق",
    "Past scans recorded on this computer.": "عمليات Scan السابقة المحفوظة على هذا الكمبيوتر.",
    "Export real scans (CSV)": "تصدير نتائج Scan (CSV)",
    "Scan": "Scan",
    "Time": "الوقت",
    "Network": "الشبكة",
    "ARP responses": "استجابات ARP",
    "Observed": "المرصود",
    "No scans yet": "لا توجد عمليات Scan بعد",
    "Your completed scans will appear here.": "ستظهر هنا نتائج Scan المكتملة.",
    "Run your first authorized scan to begin the audit trail.": "شغّل أول Scan مصرح به لإنشاء السجل.",

    /* Networks — preserve form and technical settings identifiers. */
    "CONFIGURATION": "الإعداد",
    "Choose which authorized local network NetGuard should scan.": "اختر الشبكة المحلية التي تملك تصريحًا لإجراء Scan عليها.",
    "Continuous scanning status": "حالة Scan الدوري",
    "Continuous network monitoring": "مراقبة الشبكة المستمرة",
    "Monitoring configured": "المراقبة مهيأة",
    "Monitoring active": "المراقبة تعمل",
    "Monitoring scheduled": "المراقبة مجدولة",
    "Last successful scan:": "آخر Scan ناجح:",
    "None yet": "لا يوجد بعد",
    "ARP detects scan responses, not exact Wi-Fi join or leave events.": "يرصد ARP استجابات Scan وليس أوقات دخول أو خروج Wi-Fi الدقيقة.",
    "Real network readiness": "جاهزية الشبكة الحقيقية",
    "Network readiness": "جاهزية الشبكة",
    "Check again": "إعادة التحقق",
    "Re-check adapter": "إعادة فحص Adapter",
    "No packets are sent.": "لا يتم إرسال حزم أثناء هذا الفحص.",
    "Saved networks": "الشبكات المحفوظة",
    "Select or manage an existing connection": "اختر اتصالًا محفوظًا أو عدّل إعداداته.",
    "Active": "نشطة",
    "Use network": "استخدام الشبكة",
    "Connection details": "تفاصيل الاتصال",
    "Router / Gateway IP": "Router / Gateway IP",
    "Host IPv4": "Host IPv4",
    "Subnet Mask": "Subnet Mask",
    "Network adapter": "Network Adapter",
    "Adapter": "Adapter",
    "Approval policy": "سياسة الاعتماد",
    "Private MAC must be Off": "يجب أن يكون Private MAC بوضع Off",
    "Off or Fixed allowed": "مسموح Off أو Fixed",
    "Automatic / not connected": "تلقائي / غير متصل",
    "Adapter not connected": "Adapter غير متصل",
    "Edit connection": "تعديل الاتصال",
    "Wi-Fi name (SSID)": "اسم Wi-Fi (SSID)",
    "(optional label)": "(اختياري)",
    "Exact Wi-Fi network name": "اسم شبكة Wi-Fi الفعلي",
    "Subnet mask (from CIDR)": "Subnet Mask (من CIDR)",
    "Device approval policy": "سياسة اعتماد الأجهزة",
    "Require Private / Random MAC Off": "اشتراط Off لـ Private / Random MAC",
    "Allow Off or Fixed (stable private MAC)": "السماح بـ Off أو Fixed (عنوان MAC خاص وثابت)",
    "Admin confirms settings on the actual device. The app cannot remotely change or verify a phone's privacy mode.": "يتحقق المسؤول من الإعداد على الجهاز الفعلي. التطبيق لا يمكنه تعديل وضع الخصوصية أو التحقق منه عن بُعد.",
    "Automatic": "تلقائي",
    "Advanced options": "خيارات متقدمة",
    "Router brand": "ماركة Router",
    "Model": "الطراز",
    "Local ARP": "Local ARP",
    "ARP + imported JSON snapshot": "ARP + لقطة JSON مستوردة",
    "OpenWrt hostapd live Wi-Fi (SSH key)": "OpenWrt hostapd live Wi-Fi (SSH key)",
    "Snapshot file": "ملف Snapshot",
    "OpenWrt SSH username": "اسم مستخدم OpenWrt SSH",
    "SSH port": "SSH port",
    "OpenWrt only. Requires authorized SSH public key and verified host key. Private keys and passwords are never stored in NetGuard.": "لـOpenWrt فقط، مع SSH مصرح به وHost key متحقق منه. لا يخزن NetGuard كلمات المرور أو Private keys.",
    "Add another network": "إضافة شبكة أخرى",
    "Connect your network": "إعداد شبكتك",
    "Use a network you own or are authorized to monitor": "استخدم شبكة تملكها أو لديك تصريح بمراقبتها.",
    "Detected network adapters": "Network Adapters المكتشفة",
    "Choose an adapter to fill its IP and network range. Windows supplies the gateway if available; otherwise read it from": "اختر Adapter لتعبئة IP وCIDR. يوفر Windows عنوان Gateway إن توفّر، أو اقرأه من",
    "No active private IPv4 adapter detected. Connect to your Wi-Fi/Ethernet network first.": "لم يُكتشف Adapter فعال يحمل IPv4 خاصًا. اتصل بشبكة Wi-Fi أو Ethernet أولًا.",
    "Network name": "اسم الشبكة",
    "e.g. Home Wi-Fi": "مثل Home Wi-Fi",
    "Actual Wi-Fi name, if applicable": "اسم Wi-Fi الفعلي (إن وجد)",
    "Gateway IP": "Gateway IP",
    "Detected gateway or enter from ipconfig": "Gateway المكتشف أو أدخله من ipconfig",
    "e.g. 192.168.1.0/24": "مثل 192.168.1.0/24",
    "Computer IPv4 (detected)": "IPv4 للكمبيوتر (مكتشف)",
    "Choose an active adapter": "اختر Adapter نشطًا",
    "Subnet Mask (derived)": "Subnet Mask (مستنتج)",
    "From CIDR": "من CIDR",
    "Strict: Private / Random MAC must be Off": "مشددة: يجب ضبط Private / Random MAC على Off",
    "Off or Fixed private MAC (per-network stability)": "مسموح Off أو Fixed لـPrivate MAC حسب الشبكة",
    "Requires manual checks on each device; no remote settings changes or automated OS verification.": "يجب التحقق يدويًا من كل جهاز. لا يغير التطبيق إعدادات الجهاز عن بُعد.",
    "Local ARP (recommended)": "Local ARP (موصى به)",
    "Live OpenWrt hostapd (SSH)": "Live OpenWrt hostapd (SSH)",
    "Snapshot path": "مسار Snapshot",
    "Live hostapd mode requires OpenWrt with SSH and ubus hostapd support. Generic ISP routers may need another connector.": "يتطلب وضع Live hostapd راوتر OpenWrt يدعم SSH وubus hostapd. الراوترات الأخرى تحتاج Connector خاصًا.",
    "I own or am authorized to scan this local network.": "أمتلك هذه الشبكة المحلية أو لدي تصريح رسمي لإجراء Scan عليها.",
    "Save network": "حفظ الشبكة",
    "Advanced: data management": "متقدم: إدارة البيانات",
    "Data management": "إدارة البيانات",
    "These actions permanently remove stored local network evidence. Neither action can be undone.": "هذه الإجراءات تحذف بيانات الشبكة نهائيًا ولا يمكن التراجع عنها.",
    "Clear the selected network's records": "مسح سجلات الشبكة المحددة",
    "Delete all networks and stored evidence": "حذف جميع الشبكات والبيانات المحفوظة",
    "Administrator password": "كلمة مرور المسؤول",
    "Clear selected network records": "مسح سجلات الشبكة المحددة",
    "Delete all network data": "حذف جميع بيانات الشبكة",
    "Type": "اكتب",
    "to confirm": "للتأكيد",
    "Deletes this network's discovered devices, trusted decisions, alerts, scan history and operator lab records.": "يحذف أجهزة الشبكة وقرارات Trusted وAlerts وسجل Scan وسجل Real network lab.",
    "Network settings remain.": "تبقى إعدادات الشبكة.",
    "The continuous monitor can immediately rediscover devices on the next scan.": "قد تكتشف المراقبة الأجهزة مرة أخرى في Scan التالي.",

    /* Real network lab and Live Wi-Fi. */
    "PHYSICAL ACCEPTANCE": "الاختبار العملي",
    "Operator test record ·": "سجل اختبار المشغّل ·",
    "No network selected": "لم تُحدد شبكة",
    "No simulated evidence.": "لا توجد بيانات تجريبية.",
    "Test-session launchpad": "بداية جلسة الاختبار",
    "BEFORE THE FIRST PHYSICAL SCAN": "قبل أول Scan فعلي",
    "Network testing launchpad": "إعداد الاختبار",
    "Check the active adapter, then use two consenting phones. These checks do not run a scan or mark a result as PASS.": "تحقق من Adapter النشط، ثم استخدم جوالين بموافقة أصحابهما. هذه الفحوص لا تشغل Scan ولا تسجل PASS.",
    "Local adapter readiness": "جاهزية Adapter المحلي",
    "Readiness checks settings only; they do not verify Npcap, Wi-Fi associations or real ARP responses.": "الجاهزية تتحقق من الإعدادات فقط، ولا تثبت عمل Npcap أو اتصال Wi-Fi أو استجابات ARP.",
    "No selected network profile": "لا توجد شبكة محددة",
    "Open Networks, add an authorized real network, and select its actual Wi-Fi adapter before scanning.": "افتح Networks وأضف شبكة مصرحًا بها، ثم اختر Wi-Fi Adapter الفعلي قبل Scan.",
    "Physical test shortcuts": "اختصارات الاختبار العملي",
    "Verify Wi-Fi & CIDR": "تحقق من Wi-Fi وCIDR",
    "Actual gateway and adapter": "Gateway وAdapter الفعليان",
    "Scan & identify a phone": "Scan والتعرف على جوال",
    "Match IP and Wi-Fi MAC": "مطابقة IP وWi-Fi MAC",
    "Review unapproved": "مراجعة أجهزة Unknown",
    "Verify on the physical device": "التحقق من الجهاز الفعلي",
    "Confirm saved trust": "التأكد من حفظ Trusted",
    "Rescan; check no duplicate": "أعد Scan وتحقق من عدم التكرار",
    "Verify first-seen alert": "التحقق من أول Alert",
    "Historical event stays recorded": "يبقى الحدث محفوظًا",
    "Export scan history": "تصدير Scan history",
    "Actual evidence only": "البيانات الفعلية فقط",
    "Connect an authorized network first": "أضف شبكة مصرحًا بها أولًا",
    "No physical test can be recorded until a real local network profile exists.": "لا يمكن تسجيل اختبار فعلي قبل إضافة شبكة محلية حقيقية.",
    "Open Networks": "فتح Networks",
    "Actual local database evidence": "أدلة قاعدة البيانات المحلية",
    "Saved scans": "عمليات Scan المحفوظة",
    "Observed MAC identifiers": "عناوين MAC المرصودة",
    "First-seen MAC alerts": "Alerts أول ظهور MAC",
    "Saved MAC verifications": "عمليات التحقق من MAC",
    "Physical acceptance checklist": "قائمة الاختبار العملي",
    "Enter a real observation note for each pass. Some tests require linking a completed scan.": "سجّل ملاحظة فعلية لكل اختبار. بعض الاختبارات تتطلب ربط نتيجة Scan مكتملة.",
    "Export record CSV": "تصدير سجل CSV",
    "Update result": "تحديث النتيجة",
    "Record result": "تسجيل النتيجة",
    "Operator status": "حالة الاختبار",
    "Not run": "لم يُختبر",
    "Pass (physically observed)": "PASS (مُلاحظ فعليًا)",
    "Fail": "FAIL",
    "Blocked": "BLOCKED",
    "Saved scan": "Scan المحفوظ",
    "(required for PASS)": "(مطلوب لإثبات PASS)",
    "None": "لا شيء",
    "Actual evidence notes": "ملاحظات الأدلة الفعلية",
    "Describe what you observed, or why it failed. Do not include passwords or private identifiers.": "صف ما لاحظته أو سبب الفشل، دون كلمات مرور أو بيانات شخصية.",
    "A PASS is operator-attested; keep supporting screenshots privately and redact personal identifiers before sharing.": "يشهد المسؤول على PASS؛ احفظ صور الإثبات خصوصيًا واحجب البيانات الشخصية قبل مشاركتها.",
    "Save result": "حفظ النتيجة",
    "Recorded by": "سجّلها",
    "Operator note:": "ملاحظة المشغّل:",
    "View real scan history": "عرض Scan history الفعلي",
    "ROUTER-SOURCED EVIDENCE": "أدلة مأخوذة من Router",
    "Associated stations and AP join/leave messages · authorized OpenWrt only": "الأجهزة المرتبطة وأحداث الدخول والخروج من AP · لـOpenWrt المصرح به فقط",
    "Configure router": "إعداد Router",
    "Direct Wi-Fi association monitoring is not enabled.": "مراقبة اتصال Wi-Fi المباشر غير مفعّلة.",
    "Router connection error. Last known station records are historical; they must NOT be interpreted as connected right now. Check SSH host key, key authentication, gateway and hostapd.": "فشل الاتصال بـRouter. سجلات الأجهزة السابقة تاريخية ولا تثبت اتصالها الآن. تحقق من SSH Host key وGateway وhostapd.",
    "Waiting for the first successful OpenWrt hostapd snapshot. Entries below, if present, are saved historical evidence rather than a confirmed current connection.": "بانتظار أول Snapshot ناجح من OpenWrt hostapd. السجلات المعروضة تاريخية وليست اتصالًا حاليًا مؤكدًا.",
    "Associated Wi-Fi clients": "أجهزة Wi-Fi المرتبطة",
    "Read directly from hostapd on this OpenWrt router; wired or other mesh AP clients may not appear": "قراءة مباشرة من hostapd على OpenWrt؛ قد لا تظهر الأجهزة السلكية أو المتصلة بنقاط Mesh أخرى.",
    "Wi-Fi join / leave events": "أحداث دخول وخروج Wi-Fi",
    "Event source is shown explicitly; snapshot transitions have uncertain timing": "يُعرض مصدر الحدث بوضوح؛ توقيت الانتقال بين Snapshot ليس دقيقًا.",
    "Wi-Fi connected": "اتصال Wi-Fi",
    "Wi-Fi disconnected": "انقطاع Wi-Fi",
    "Router hostapd event": "حدث من Router hostapd",
    "Change inferred between successful AP snapshots": "تغيير مستنتج بين Snapshot ناجحة من AP",
    "No associated stations in the most recent saved AP state.": "لا توجد أجهزة مرتبطة في آخر حالة AP محفوظة.",
    "No Wi-Fi join or leave event has been observed by this installation yet.": "لم يرصد النظام بعد حدث دخول أو خروج من Wi-Fi.",
    "If the last router read is stale, this is LAST KNOWN data, not a live connection guarantee. MAC privacy and spoofing still apply.": "إذا كانت قراءة Router قديمة، فهذه بيانات LAST KNOWN وليست تأكيد اتصال مباشر. تبقى قيود MAC والخصوصية قائمة.",

    /* Server notices shown after POST. */
    "Device added to Trusted.": "أُضيف الجهاز إلى Trusted.",
    "Device moved to Unknown.": "نُقل الجهاز إلى Unknown.",
    "Device label updated.": "تم تحديث اسم الجهاز.",
    "Device not found.": "الجهاز غير موجود.",
    "Configure a network before approving devices.": "أضف شبكة قبل اعتماد الأجهزة.",
    "Add an authorized network before recording a lab test.": "أضف شبكة مصرحًا بها قبل تسجيل الاختبار.",
    "Operator result recorded for this network.": "حُفظت نتيجة الاختبار لهذه الشبكة.",
    "Network profile created. NetGuard can now scan this network.": "تم إنشاء ملف الشبكة، ويمكن لـNetGuard إجراء Scan الآن.",
    "Active network changed. Device inventories stay separate.": "تم تغيير الشبكة النشطة. تبقى قوائم الأجهزة منفصلة.",
    "Profile updated.": "تم تحديث ملف الشبكة.",
    "Administrator password is incorrect. Nothing was erased.": "كلمة مرور المسؤول غير صحيحة. لم تُحذف أي بيانات.",
    "Configure a router/network in Settings first.": "أضف شبكة من Networks أولًا.",
    "Live scan started.": "بدأ Scan الآن.",
    "A scan is already running.": "يوجد Scan جارٍ بالفعل.",
    "Scan started. Results will update automatically.": "بدأ Scan. ستتحدث النتائج تلقائيًا.",
    "A scan is already running.": "يوجد Scan جارٍ بالفعل.",
    "Status unavailable": "تعذّر الحصول على الحالة",
    "Scan request failed.": "فشل طلب Scan.",
    "Scan unavailable.": "تعذّر تشغيل Scan.",
    "Disconnected from local server": "انقطع الاتصال بالسيرفر المحلي",
    "Instructions copied": "تم نسخ التعليمات",
    "Copy unavailable in this browser": "النسخ غير متاح في هذا المتصفح",
    "No new alerts": "لا توجد Alerts جديدة",
    "NetGuard · new unknown MAC observed": "NetGuard · رُصد MAC جديد في Unknown",
    "New Unknown MAC requires review.": "MAC جديد في Unknown يحتاج مراجعة.",
    "Device trust change recorded.": "تم تسجيل تغيير حالة Trusted.",
    "Review Unknown": "مراجعة Unknown",
    "View Alerts": "عرض Alerts",
    "Dismiss alert": "إغلاق التنبيه",
    "Are you sure?": "هل أنت متأكد؟",
    "Copied · send to device owner": "تم النسخ · أرسله لصاحب الجهاز",
    "Unable to share · use Copy full guide": "تعذرت المشاركة · استخدم Copy full guide",
    "Could not check local adapter status.": "تعذر فحص حالة Adapter المحلي.",
    "Network check unavailable.": "فحص الشبكة غير متاح.",
    "New network alert detected.": "تم رصد Alert جديد بالشبكة.",
    "Unknown device": "جهاز Unknown",
    "Run scan": "تشغيل Scan",
    "Last 24 hours": "آخر 24 ساعة",
    "Add an authorized network profile first.": "أضف شبكة مصرحًا بفحصها أولًا.",
    "Network addresses": "عناوين الشبكة",
    "Configured network or gateway is not a valid IPv4 address.": "عنوان Network أو Gateway المحدد ليس IPv4 صالحًا.",
    "Correct the IPv4 network and gateway.": "صحّح عناوين IPv4 وGateway.",
    "Scan range": "نطاق Scan",
    "For this MVP select one approved private IPv4 network up to 256 addresses.": "اختر شبكة IPv4 خاصة مصرحًا بها، بحد أقصى 256 عنوانًا.",
    "Gateway configuration": "إعداد Gateway",
    "Active network adapter": "Network Adapter النشط",
    "Windows default gateway": "Windows Default Gateway",
    "Several connected adapters match; select exactly one.": "يوجد أكثر من Adapter مطابق؛ اختر واحدًا فقط.",
    "Npcap / real ARP responses": "Npcap / استجابات ARP الفعلية",
    "Not checked by preflight. Run Scan now on the authorized network; Npcap, permissions, isolation and device responses must be verified in practice.": "لا يتحقق فحص الجاهزية من Npcap أو استجابات ARP. شغّل Scan now على الشبكة المصرح بها واختبر الصلاحيات والعزل والنتائج فعليًا.",
    "Local settings match this computer. A real scan is still required.": "إعدادات الشبكة تطابق هذا الكمبيوتر، لكن يلزم إجراء Scan فعلي.",
    "Fix the reported local network settings before scanning.": "أصلح مشاكل إعدادات الشبكة المعروضة قبل Scan.",
    "Copied · send to device owner": "تم النسخ · أرسله لصاحب الجهاز",
    "ARP scan": "ARP Scan",
    "· Local monitoring workspace": "· لوحة المراقبة المحلية",
    "recent events": "أحداث حديثة",
    "recent scans": "عمليات Scan حديثة",
    "networks": "شبكات",
    "devices": "أجهزة",
    "Read-only checks for": "فحص جاهزية للقراءة فقط للشبكة",
    ". No packets are sent.": ". لا يتم إرسال أي حزم.",
    "Removes": "يحذف",
    "all saved network profiles": "جميع ملفات الشبكات المحفوظة",
    "and clears devices, trusted records, alerts, history and lab results from all local network databases. Monitoring cannot scan again until a new network is configured.": "ويمسح الأجهزة وقرارات Trusted وAlerts وسجل Scan ونتائج Real network lab من جميع قواعد البيانات المحلية. تتوقف المراقبة حتى إضافة شبكة جديدة.",
    "Your administrator login and password are kept.": "يبقى حساب المسؤول وكلمة مروره محفوظين.",
    "Any separately imported JSON source files are not erased.": "لا تُحذف ملفات JSON المستوردة بشكل منفصل.",
    "The numbers below come from local SQLite scans. PASS/FAIL statuses are statements made by a signed-in operator after testing actual consenting devices. They are not automatically verified by NetGuard. Missing ARP replies do not prove disconnection.": "الأرقام التالية مأخوذة من نتائج Scan الفعلية في SQLite. حالات PASS وFAIL أدخلها مسؤول بعد اختبار أجهزة وافق أصحابها. لا يتحقق NetGuard منها تلقائيًا، وعدم استجابة ARP لا يثبت الانفصال.",
    "In ARP mode, a missing response does not prove that a phone disconnected. A trusted MAC stays trusted even when it is not observed in a later scan. If private MAC mode changes, the phone can appear as a new MAC and must be reverified.": "في وضع ARP لا يعني غياب الاستجابة انفصال الجوال. يظل MAC المعتمد Trusted حتى لو لم يظهر في Scan لاحق. تغيير Private MAC قد يجعله يظهر كعنوان جديد ويحتاج إلى إعادة التحقق.",
    "All tests marked PASS by the operator; supervisor approval and independent evidence review are still separate.": "سجّل المشغّل جميع الاختبارات PASS، لكن موافقة المشرف ومراجعة الأدلة المستقلة ما زالت مطلوبة.",
    "No final acceptance is claimed until real tests and independent evidence are reviewed.": "لا يعتبر التسليم معتمدًا قبل مراجعة الاختبارات والأدلة الفعلية بشكل مستقل.",
    "Direct Wi-Fi association monitoring is not enabled. Go to": "مراقبة اتصال Wi-Fi المباشر غير مفعّلة. انتقل إلى",
    "Networks → Edit connection → Discovery source": "Networks → Edit connection → Discovery source",
    "and choose": "واختر",
    "if you own an OpenWrt router with SSH access. For other router brands, an appropriate connector is required. ARP alone cannot provide router association events.": "إذا كان لديك Router يعمل بـOpenWrt ولديك صلاحية SSH. تحتاج الراوترات الأخرى إلى Connector متوافق. لا يستطيع ARP وحده تسجيل أحداث اتصال AP.",
    "First seen:": "أول ظهور:",
    "Live event log stream:": "تدفق أحداث Router المباشر:",
    "SSH listener running": "مستمع SSH يعمل",
    "not connected": "غير متصل",
    "An open SSH stream alone does not prove that events have been received.": "بقاء SSH مفتوحًا لا يثبت استقبال أي أحداث.",
    "associated stations reported by the AP": "جهازًا مرتبطًا ورد في AP Snapshot",
    "UTC (NetGuard received/observed)": "UTC (استلمها / رصدها NetGuard)",

    /* Real scan journey: never translate tool names or user data. */
    "Live scan evidence": "بيانات Scan المباشرة",
    "Real live scan console": "لوحة Scan الحقيقية",
    "Live Scan": "Live Scan",
    "LIVE SCAN": "LIVE SCAN",
    "Network discovery": "اكتشاف أجهزة الشبكة",
    "Set up network": "تهيئة الشبكة",
    "Check connection": "تحقق من الاتصال",
    "Scanning now": "يجري Scan الآن",
    "Last scan saved": "تم حفظ آخر Scan",
    "Ready to scan": "جاهز لإجراء Scan",
    "Choose an authorized network to begin a real scan.": "اختر شبكة مصرحًا بها لبدء Scan حقيقي.",
    "The last scan failed. Check Network readiness before scanning again.": "فشل آخر Scan. تحقق من Network readiness قبل المحاولة مجددًا.",
    "NetGuard is checking the actual network. Results appear after the scan finishes.": "يفحص NetGuard الشبكة الفعلية. تظهر النتائج بعد اكتمال Scan.",
    "Showing the last saved scan. The display is still between scans.": "تظهر نتائج آخر Scan محفوظ. لا يوجد Scan جارٍ حاليًا.",
    "No scan results yet. Start the first scan on this network.": "لا توجد نتائج بعد. ابدأ أول Scan لهذه الشبكة.",
    "Checking Adapter": "التحقق من Adapter",
    "Reading Router": "قراءة Router",
    "ARP Scan running": "يجري ARP Scan",
    "Saving evidence": "حفظ الأدلة",
    "Scan needs attention": "Scan يحتاج معالجة",
    "Ready for first Scan": "جاهز لأول Scan",
    "Manual Scan mode": "وضع Scan يدوي",
    "NetGuard is examining actual network evidence. Counts update after the scan is saved.": "يفحص NetGuard بيانات الشبكة الفعلية. تتحدث الأعداد بعد حفظ Scan.",
    "Checking the authorized Router source before ARP discovery.": "التحقق من بيانات Router المصرح به قبل ARP Scan.",
    "Verifying that the configured Wi-Fi/Ethernet Adapter matches Network CIDR.": "التحقق من تطابق Wi-Fi/Ethernet Adapter مع Network CIDR.",
    "Waiting for actual ARP responses from the configured local network.": "بانتظار استجابات ARP الفعلية من الشبكة المحلية المحددة.",
    "Storing the completed Scan in SQLite before the results are shown.": "حفظ Scan المكتمل في SQLite قبل عرض النتائج.",
    "Showing the latest recorded Scan. Waiting for the next real Scan.": "عرض آخر Scan مسجل، بانتظار Scan فعلي جديد.",
    "The last Scan failed. Open Network readiness to see what's blocking it.": "فشل آخر Scan. افتح Network readiness لمعرفة المشكلة.",
    "No scan results yet. Use Scan now to test your authorized network.": "لا توجد نتائج بعد. استخدم Scan now لفحص شبكتك المصرح بها.",
    "No Scan is currently running. Saved results remain available.": "لا يوجد Scan جارٍ. النتائج السابقة ما زالت محفوظة.",
    "Actual scan process stages": "المراحل الفعلية لعملية Scan",
    "Adapter": "Adapter",
    "Validate network": "التحقق من إعداد الشبكة",
    "ARP Scan": "ARP Scan",
    "Discover replies": "اكتشاف الاستجابات",
    "Save": "حفظ",
    "Record observations": "حفظ نتائج الرصد",
    "Responses within 90 seconds": "استجابات خلال آخر 90 ثانية",
    "Network monitoring": "مراقبة الشبكة",
    "Detect devices": "اكتشاف الأجهزة",
    "Client counts exclude network infrastructure. Detection does not confirm an active connection.": "لا تشمل أعداد الأجهزة مكونات البنية التحتية للشبكة. الرصد لا يؤكد الاتصال الحالي.",
    "DEVICE SECURITY": "أمن الأجهزة",
    "Unknown · Needs review": "غير معروف · يحتاج مراجعة",
    "Trusted devices": "الأجهزة الموثوقة",
    "Recently detected shows devices observed within 90 seconds. All saved retains every discovered client. Network infrastructure is excluded from client counts.": "يعرض الرصد الأخير الأجهزة المكتشفة خلال 90 ثانية. تحتفظ القائمة الكاملة بجميع الأجهزة المرصودة، باستثناء مكونات البنية التحتية.",
    "Connection status is confirmed only by a supported network access point. A missed response does not prove disconnection.": "تؤكد حالة الاتصال من نقطة وصول مدعومة فقط. عدم الاستجابة لا يثبت الانفصال.",
    "Select an authorized private IPv4 network with up to 256 addresses.": "اختر شبكة IPv4 خاصة مصرحًا بها بحد أقصى 256 عنوانًا.",
    "Discovery is verified by automatic monitoring, not by configuration checks. Capture permissions, network isolation and device responses may affect coverage.": "يتحقق الرصد التلقائي من اكتشاف الأجهزة، وليس فحص الإعدادات. قد تؤثر الصلاحيات وعزل الشبكة واستجابات الأجهزة على التغطية.",
    "Recording the latest network observations.": "يجري حفظ آخر نتائج رصد الشبكة.",
    "Waiting for the first automatic scan of the selected network.": "بانتظار أول فحص تلقائي للشبكة المحددة.",
    "Automatic monitoring continues between discovery cycles.": "تستمر المراقبة التلقائية بين دورات الاكتشاف.",
    "Monitoring paused": "المراقبة متوقفة",
    "Previously discovered devices remain available.": "تبقى الأجهزة المكتشفة سابقًا متاحة.",
    "Router integration (OpenWrt)": "تكامل الراوتر (OpenWrt)",
    "Local discovery + imported device list": "الاكتشاف المحلي وقائمة أجهزة مستوردة",
    "Select an authorized device list": "حدد قائمة أجهزة مصرح بها",
    "Detected gateway or enter manually": "البوابة المكتشفة أو أدخلها يدويًا",
    "Router integration requires a supported router and authorized access.": "يتطلب تكامل الراوتر جهازًا مدعومًا وصلاحية وصول.",
    "SQLite evidence": "النتائج في SQLite",
    "Results": "النتائج",
    "View observations": "عرض المرصود",
    "Observed MACs": "عناوين MAC المرصودة",
    "in latest saved Scan": "في آخر Scan محفوظ",
    "View devices": "عرض Devices",
    "Add network": "إضافة شبكة",
    "NETWORK AT A GLANCE": "ملخص حالة الشبكة",
    "SAVED DEVICE REVIEWS": "الأجهزة المحفوظة وحالات المراجعة",
    "Saved Unknown · Need review": "Unknown المحفوظة · تحتاج مراجعة",
    "Saved Trusted": "Trusted المحفوظة",
    "Unknown · Need review": "Unknown · تحتاج مراجعة",
    "Review devices": "مراجعة الأجهزة",
    "ARP responds to Scan; it cannot prove current Wi-Fi association.": "يُظهر ARP الاستجابات لعملية Scan، ولا يثبت اتصال Wi-Fi الحالي.",
    "Observed MAC identities from actual scans": "عناوين MAC المرصودة من عمليات Scan فعلية",
    "New Unknown MACs and trust changes": "عناوين Unknown الجديدة وتغييرات Trusted",
    "7-day scan activity": "نشاط Scan خلال 7 أيام",
    "Real counts from the most recent 60 saved scans": "أعداد فعلية من آخر 60 عملية Scan محفوظة",
    "Saved locally, no simulated events": "محفوظ محليًا دون أحداث تجريبية",
    "Open Real network lab": "فتح Real network lab",
    "Actual scan activity over the last seven days": "نشاط Scan الفعلي خلال 7 أيام",
    "Recent saved scan audit": "آخر سجل Scan محفوظ",

    /* User-first Networks and physical lab workflows. */
    "Set up and scan": "إعداد الشبكة وإجراء Scan",
    "3 SIMPLE STEPS": "3 خطوات سهلة",
    "Choose your network, check the connection, then run Scan. Advanced options stay out of the way.": "اختر الشبكة، وتحقق من الاتصال، ثم شغّل Scan. الخيارات المتقدمة عند الحاجة فقط.",
    "Network setup steps": "خطوات إعداد الشبكة",
    "Choose network": "اختر الشبكة",
    "Check readiness": "التحقق من الجاهزية",
    "Open Live Scan": "فتح Live Scan",
    "View connection checks": "عرض فحوص الاتصال",
    "Monitoring details": "تفاصيل المراقبة",
    "Automatic scanning while NetGuard runs": "Scan تلقائي أثناء تشغيل NetGuard",
    "Optional SSID & approval policy": "اختياري: SSID وسياسة الاعتماد",
    "One active network at a time. Choose it below and check if this computer can scan it.": "شبكة نشطة واحدة كل مرة. اخترها وتحقق هل يستطيع الكمبيوتر فحصها.",
    "Test a real device in 3 steps": "اختبر جهازًا فعليًا في 3 خطوات",
    "No sample data. You record the result after testing on your own Wi-Fi.": "لا توجد بيانات وهمية. سجّل النتيجة بعد الاختبار على شبكة Wi-Fi المصرح بها.",
    "Three steps for the actual network test": "ثلاث خطوات لاختبار الشبكة الحقيقي",
    "Connect an authorized network first.": "اتصل بشبكة مصرح بها أولًا.",
    "Open Devices": "فتح Devices",
    "Run Scan now. Compare actual IP and Wi-Fi MAC on two consenting devices.": "شغّل Scan now وطابق IP وWi-Fi MAC على جهازين بموافقة أصحابهما.",
    "Review the MAC in Unknown, then confirm Trusted remains after another scan.": "راجع MAC داخل Unknown، ثم تأكد من استمرار Trusted بعد Scan آخر.",
    "Open Trusted": "فتح Trusted",
    "Network readiness details": "تفاصيل Network readiness",
    "Readiness checks settings only; they do not verify Npcap or actual ARP responses.": "تفحص الجاهزية الإعدادات فقط؛ ولا تتحقق من Npcap أو استجابات ARP الفعلية.",
    "How to interpret results": "كيف تفهم النتائج؟",
    "ARP missing a phone does not prove disconnection. A Trusted MAC stays approved between scans. A changed Private MAC may appear as a new device.": "غياب الجوال عن ARP لا يثبت انفصاله. يبقى MAC في Trusted بين عمليات Scan. وقد يظهر Private MAC المتغير كجهاز جديد.",
    "Lab PASS is entered by the operator from physical evidence; NetGuard never automatically awards a PASS.": "يدخل المسؤول PASS بعد مشاهدة دليل فعلي؛ ولا يمنح NetGuard حالة PASS تلقائيًا.",
    "First-seen alerts": "تنبيهات الظهور الأول",
    "MAC verifications": "عمليات التحقق من MAC",
    "Choose an acceptance test": "اختر اختبار قبول",
    "Next test": "الاختبار التالي",
    "Next test →": "الاختبار التالي",
    "Previous test": "الاختبار السابق",
    "Last test": "الاختبار الأخير",
    "Select a network. Verify its connection before Scan.": "اختر الشبكة وتحقق من اتصالها قبل Scan.",
    "Read-only validation": "التحقق من إعدادات الشبكة دون إرسال حزم",
    "New network details": "بيانات الشبكة الجديدة",
    "Select the active Adapter to fill IP, Gateway and CIDR.": "اختر Adapter النشط لتعبئة IP وGateway وCIDR تلقائيًا.",
    "No active private IPv4 Adapter detected. Connect to Wi-Fi or Ethernet first.": "لم يتم العثور على Adapter فعال. اتصل بشبكة Wi-Fi أو Ethernet أولًا.",
    "Record physical evidence. A PASS must be verified on the actual devices.": "سجّل دليل الاختبار الحقيقي؛ يجب التحقق من PASS على الأجهزة الفعلية.",
    "No simulated evidence. Choose an authorized network before recording a physical test.": "لا توجد بيانات وهمية. اختر شبكة مصرحًا بها قبل تسجيل الاختبار.",
    "Final acceptance requires real tests and independent evidence review.": "يعتمد القبول النهائي على اختبارات حقيقية ومراجعة مستقلة للأدلة.",
    "All operator checks passed; independent review is still required.": "اجتازت الاختبارات التي سجلها المسؤول، ولا تزال مراجعة الأدلة المستقلة مطلوبة.",
    "Results stay unchanged until another Scan finishes.": "تظل النتائج كما هي حتى اكتمال Scan آخر."
  });

  const preserveSelectors = [
    "script", "style", "svg", "code", "pre", "kbd", "textarea", "[contenteditable]",
    "[data-i18n-ignore]", ".mono",
    ".ng-table-device-text strong", ".ng-device-list-main strong",
    ".ng-device-list-main small", ".ng-network-info strong",
    ".ng-preview-event-copy > span", ".ng-event-info > span",
    ".ng-event-info > small", ".ng-wifi-row__body strong",
    ".ng-lab-rec", ".user-info strong", ".ng-device-dialog__identity",
    "[data-ui-language]", ".ng-lang-switch",
    ".ng-ops-activity-row .mono", ".ng-device-data strong",
    ".ng-compact-facts dd", ".ng-lab-number"
  ].join(",");

  const rawText = new WeakMap();
  const rawAttributes = new WeakMap();
  let locale = "en";
  let observer = null;
  let queued = false;

  function lookupEnglish(value) {
    if (Object.prototype.hasOwnProperty.call(AR, value)) return AR[value];
    let m;
    if ((m = /^Test (\d+) of (\d+)$/.exec(value))) return "الاختبار " + m[1] + " من " + m[2];
    if ((m = /^(\d+) new Unknown MACs require review\.$/.exec(value))) return m[1] + " عناوين MAC جديدة في Unknown تحتاج مراجعة.";
    if ((m = /^Router snapshot received successfully · (.+) UTC · (\d+) associated stations reported by the AP$/.exec(value)))
      return "تم استلام Snapshot من Router بنجاح · " + m[1] + " UTC · " + m[2] + " جهازًا مرتبطًا حسب AP";
    if ((m = /^Live event log stream: (.+)\. An open SSH stream alone does not prove that events have been received\.$/.exec(value)))
      return "تدفق أحداث Router: " + lookupEnglish(m[1]) + ". بقاء SSH مفتوحًا لا يثبت استقبال أي أحداث.";
    if ((m = /^(\d+)(s|m|h|d) ago$/.exec(value))) {
      const units = { s: "ثانية", m: "دقيقة", h: "ساعة", d: "يوم" };
      return "قبل " + m[1] + " " + units[m[2]];
    }
    if ((m = /^(\d+) recent events$/.exec(value))) return m[1] + " أحداث حديثة";
    if ((m = /^(\d+) matching devices?$/.exec(value))) return m[1] + " أجهزة مطابقة";
    if ((m = /^(\d+) devices$/.exec(value))) return m[1] + " أجهزة";
    if ((m = /^(\d+) networks$/.exec(value))) return m[1] + " شبكات";
    if ((m = /^(\d+) recent scans$/.exec(value))) return m[1] + " عمليات Scan حديثة";
    if ((m = /^(\d+) observed · (\d+) ARP$/.exec(value))) return m[1] + " مرصودة · " + m[2] + " ARP";
    if ((m = /^Automatic scan every (\d+) seconds while NetGuard runs\. Closing the app or sleeping the computer stops scanning\.$/.exec(value)))
      return "يُجري NetGuard عملية Scan كل " + m[1] + " ثوانٍ أثناء تشغيله. إغلاق البرنامج أو سكون الكمبيوتر يوقف Scan.";
    if ((m = /^Off\. You decide whether to enable this optional feature\.$/.exec(value))) return "متوقفة. التفعيل اختياري.";
    if ((m = /^(\d+) new MAC identifiers need administrator verification\.$/.exec(value)))
      return m[1] + " عناوين MAC جديدة تحتاج إلى مراجعة المسؤول.";
    if ((m = /^One new MAC identifier needs administrator verification\.$/.exec(value)))
      return "عنوان MAC جديد يحتاج إلى مراجعة المسؤول.";
    if ((m = /^(\d+) operator passes$/.exec(value))) return m[1] + " اختبارات PASS سجّلها المشغّل";
    if ((m = /^No network selected$/.exec(value))) return "لم تُحدد شبكة";
    return value;
  }
  function localizedText(raw) {
    if (locale !== "ar") return raw;
    const trimmed = raw.trim();
    if (!trimmed) return raw;
    const translation = lookupEnglish(trimmed);
    if (translation === trimmed) return raw;
    const lead = raw.match(/^\s*/u)[0];
    const trail = raw.match(/\s*$/u)[0];
    return lead + translation + trail;
  }

  function canTranslate(node) {
    const parent = node.nodeType === Node.TEXT_NODE ? node.parentElement : node;
    return Boolean(parent && !parent.closest(preserveSelectors));
  }
  function textNode(node) {
    if (!canTranslate(node)) return;
    const seen = rawText.get(node);
    let original = seen ? seen.original : node.nodeValue;
    if (seen && node.nodeValue !== seen.displayed) original = node.nodeValue;
    const displayed = localizedText(original);
    rawText.set(node, { original, displayed });
    if (node.nodeValue !== displayed) node.nodeValue = displayed;
  }
  function attributes(element) {
    if (!canTranslate(element)) return;
    const saved = rawAttributes.get(element) || {};
    for (const name of ["aria-label", "title", "placeholder"]) {
      if (!element.hasAttribute(name)) continue;
      const current = element.getAttribute(name);
      const previous = saved[name];
      const original = previous && current === previous.displayed ? previous.original : current;
      const displayed = localizedText(original);
      saved[name] = { original, displayed };
      if (current !== displayed) element.setAttribute(name, displayed);
    }
    rawAttributes.set(element, saved);
  }
  function updateTree() {
    const root = document.body;
    if (!root) return;
    // DOM-only translation preserves server IDs, URLs, input values, MAC/IP and user data.
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    let node = walker.currentNode;
    while (node) {
      if (node.nodeType === Node.TEXT_NODE) textNode(node);
      else if (node.nodeType === Node.ELEMENT_NODE) attributes(node);
      node = walker.nextNode();
    }
  }
  function updateLanguageButtons() {
    document.querySelectorAll("[data-ui-language]").forEach((button) => {
      const active = button.dataset.uiLanguage === locale;
      button.setAttribute("aria-pressed", String(active));
      button.classList.toggle("is-active", active);
    });
  }
  function setLanguage(next, save = true) {
    locale = next === "ar" ? "ar" : "en";
    document.documentElement.lang = locale;
    document.documentElement.dir = locale === "ar" ? "rtl" : "ltr";
    document.body?.classList.toggle("ng-rtl", locale === "ar");
    updateLanguageButtons();
    updateTree();
    if (save) {
      try { window.localStorage.setItem(STORAGE_KEY, locale); } catch (_err) { /* storage blocked */ }
    }
  }
  function scheduleUpdate() {
    if (queued) return;
    queued = true;
    window.requestAnimationFrame(() => {
      queued = false;
      updateTree();
    });
  }
  function init() {
    document.querySelectorAll("[data-ui-language]").forEach((button) => {
      button.addEventListener("click", () => setLanguage(button.dataset.uiLanguage));
    });
    let preferred = "en";
    try { preferred = window.localStorage.getItem(STORAGE_KEY) || "en"; } catch (_err) { /* local defaults */ }
    setLanguage(preferred, false);
    observer = new MutationObserver(scheduleUpdate);
    observer.observe(document.body, {
      subtree: true, childList: true, characterData: true, attributes: true,
      attributeFilter: ["aria-label", "title", "placeholder"]
    });
  }
  // Dynamic fragment refreshes from Flask are translated when they enter the DOM.
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
  window.NetGuardI18n = Object.freeze({
    get language() { return locale; },
    translate: (key) => locale === "ar" ? lookupEnglish(key) : key,
    refresh: scheduleUpdate,
  });
})();