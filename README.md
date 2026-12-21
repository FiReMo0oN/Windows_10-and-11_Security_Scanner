## 🌍 English Documentation

A comprehensive, safe (**read-only by default**) security and compromise audit scanner for **Windows 10 & 11**, built purely with Python's standard library (zero external dependencies required).

> **Important Note:**
> This script is a preliminary triage tool for detecting Indicators of Compromise (IoCs) and suspicious behaviors. It does not replace dedicated antivirus solutions such as **Microsoft Defender Offline Scan**.

### ✨ Key Audit Capabilities

* **Microsoft Defender Status:** Checks Real-Time Protection, Tamper Protection, Behavior Monitoring, exclusions, and threat detection history.
* **Firewall & System Hardening:** Audits Windows Firewall profiles, UAC, RDP, Proxy/PAC configurations, and Defender policy overrides.
* **Hosts File Integrity:** Detects unauthorized redirections of security or update domains.
* **Running Processes & Command Lines:** Detects system process masquerading, Office/PDF child shell spawns, suspicious LOLBin usage, and encoded PowerShell commands.
* **Network & Listening Ports:** Identifies outbound connections to public IPs from risky binaries/ports and exposed sensitive listening ports.
* **Persistence Mechanisms:** Inspects Registry Run keys, Winlogon, IFEO debuggers, AppInit_DLLs, Startup folders, Scheduled Tasks, Services, and WMI Event Subscriptions.
* **Local Accounts & Event Logs:** Reviews local Administrators, hidden `$` accounts, failed logons, cleared logs, and PowerShell Script Block logs (`4104`).
* **Suspicious Files & Browser Extensions:** Flags double extensions, Right-to-Left Override (RLO) filename spoofing, risky `.lnk` shortcuts, and over-privileged browser extensions.
* **Interactive Offline Reports:** Generates a self-contained **HTML** report (with severity filters and manual VirusTotal SHA-256 lookup links) plus a structured **JSON** report.

### 🚀 Usage on Windows 10 & 11

1. Open **PowerShell** or **Windows Terminal** as **Administrator** (`Run as administrator`) for full visibility into **Defender** exclusions, Security Event Logs, **WMI**, and Scheduled Tasks.
2. Run the scan and open the interactive **HTML** report:

```powershell
python "Windows10&11_Security_Scanner.py" --open-report
```
*(Or specify the full path to the script, e.g., `python "C:\Path\To\Windows10&11_Security_Scanner.py" --open-report`)*

3. **Additional Useful Options:**

* **Run a Microsoft Defender Quick or Full scan after generating the report:**

```powershell
python "Windows10&11_Security_Scanner.py" --defender-scan quick --open-report
```
*(Replace `quick` with `full` for a full system scan).*

* **Scan an additional directory:** `--scan-dir "D:\Downloads"`
* **Generate the report in English:** `--lang en`
* **Extend Event Log lookback period (1–90 days):** `--days 30`
* **Specify custom report output directory:** `--output-dir "C:\Reports"` *(default: `security_reports` folder next to the script).*

> ⚠️ **Remediation Guidance:**
> If any **CRITICAL** or **HIGH** finding appears in the report, verify it carefully first and **do not delete core Windows system files**. Run **Microsoft Defender Offline Scan** via:
> **Settings > Privacy & security > Windows Security > Virus & threat protection > Scan options**.

---

# 🛡️ فاحص أمان واختراق ويندوز 10 & 11 | Windows 10 & 11 Security & Compromise Scanner

<div dir="rtl">

سكربت فحص أمني شامل وآمن (**للقراءة فقط بشكل افتراضي**) لأجهزة **Windows 10 & 11**، مصمم بلغة Python باستخدام المكتبة القياسية فقط (بدون الحاجة لتثبيت أي حزم خارجية).

> **ملاحظة مهمة:**
> هذا السكربت أداة مساعدة للفحص المبدئي واكتشاف مؤشرات الاختراق والسلوكيات المشبوهة، لكنه لا يُغني عن برامج مكافحة الفيروسات المتخصصة مثل **Microsoft Defender Offline Scan**.

---

## ✨ أبرز ما يفحصه السكربت

* **حالة Microsoft Defender:** التحقق من الحماية الفورية، حماية العبث (Tamper Protection)، الاستثناءات المخفية، وسجل التهديدات.
* **إعدادات الأمان وجدار الحماية:** فحص جدار الحماية، التحكم بحساب المستخدم (UAC)، سطح المكتب البعيد (RDP)، إعدادات الوكيل (Proxy/PAC)، وسياسات النظام.
* **سلامة ملف `hosts`:** اكتشاف أي إعادة توجيه مشبوهة لمواقع التحديثات أو الحماية.
* **العمليات النشطة وأسطر الأوامر:** كشف انتحال عمليات النظام، استغلال أدوات النظام (LOLBins)، وأوامر PowerShell المشفّرة أو المشبوهة.
* **اتصالات الشبكة والمنافذ:** رصد الاتصالات الخارجية المشبوهة والمنافذ الحساسة المفتوحة للاستماع.
* **نقاط الثبات (Persistence):** فحص مفاتيح التشغيل التلقائي في الريجستري (`Run` / `Winlogon` / `IFEO`)، مجلدات بدء التشغيل، المهام المجدولة، الخدمات، واشتراكات `WMI`.
* **الحسابات المحلية وسجلات الأحداث:** مراجعة مجموعة المسؤولين ومحاولات الدخول الفاشلة ومسح السجلات.
* **الملفات وإضافات المتصفح:** كشف الملفات ذات الامتدادات المزدوجة أو المموّهة (RLO)، ومراجعة إضافات المتصفحات ذات الصلاحيات الواسعة.
* **تقارير تفاعلية:** إنشاء تقرير **HTML** تفاعلي (يدعم التصفية وروابط التحقق عبر VirusTotal عبر بصمة SHA-256) وتقرير **JSON** تلقائياً.

---

## 🚀 طريقة الاستخدام على جهازك

1. افتح **PowerShell** أو **Terminal** بصلاحيات مسؤول (**Run as administrator**) للحصول على فحص كامل يشمل **Defender** واستثناءاته وسجل الأمان و **WMI** والمهام المجدولة.
2. نفّذ الفحص وافتح تقرير **HTML** التفاعلي:

```powershell
python "Windows10&11_Security_Scanner.py" --open-report
```
*(إذا لم تكن داخل مجلد السكربت، اكتب المسار الكامل للملف مثل: `python "C:\Path\To\Windows10&11_Security_Scanner.py" --open-report`)*

3. **خيارات مفيدة إضافية:**

* **تشغيل فحص Microsoft Defender السريع أو الكامل بعد التقرير:**

```powershell
python "Windows10&11_Security_Scanner.py" --defender-scan quick --open-report
```
*(استبدل `quick` بـ `full` للفحص الكامل).*

* **فحص مجلد إضافي معيّن:** `--scan-dir "D:\Downloads"`
* **التقرير باللغة الإنجليزية:** `--lang en`
* **الرجوع أكثر في سجلات الأحداث:** `--days 30`
* **تحديد مكان حفظ التقارير:** `--output-dir "C:\Reports"` *(الافتراضي: مجلد `security_reports` بجانب السكربت).*

> ⚠️ **تنبيه مهم عند مراجعة النتائج:**
> إذا ظهر في التقرير أي عنصر **CRITICAL** أو **HIGH**، يُنصح بالتحقق منه أولاً وعدم حذف أي ملف نظام، ثم تشغيل **Microsoft Defender Offline Scan** من:
> **الإعدادات > الخصوصية والأمان > أمان ويندوز > الحماية من الفيروسات والمخاطر > خيارات الفحص**.

</div>

---

## 📋 Requirements | المتطلبات

* **OS:** Windows 11 (or Windows 10)
* **Python:** Python 3.8+ (Standard Library only — no `pip install` needed)



