# 🛡️ Windows 10 & 11 Security & Compromise Scanner

![Python](https://shields.io/badge/Python-3.8%2B-blue?logo=python&logoColor=white)
![Platform](https://shields.io/badge/Platform-Windows%2010%20%7C%2011-0078D6?logo=windows&logoColor=white)
![License](https://shields.io/badge/License-MIT-green)
![Dependencies](https://shields.io/badge/Dependencies-None%20(StdLib)-brightgreen)

A comprehensive, safe (**read-only by default**) security and compromise audit scanner for **Windows 10 & 11**, built purely with Python's standard library (zero external dependencies required).

> **Important Note:**
> This script is a preliminary triage tool for detecting Indicators of Compromise (IoCs) and suspicious behaviors. It does not replace dedicated antivirus solutions such as **Microsoft Defender Offline Scan**.

---

## ✨ Key Audit Capabilities

* **Microsoft Defender Status:** Checks Real-Time Protection, Tamper Protection, Behavior Monitoring, exclusions, and threat detection history.
* **Firewall & System Hardening:** Audits Windows Firewall profiles, UAC, RDP, Proxy/PAC configurations, and Defender policy overrides.
* **Hosts File Integrity:** Detects unauthorized redirections of security or update domains.
* **Running Processes & Command Lines:** Detects system process masquerading, Office/PDF child shell spawns, suspicious LOLBin usage, and encoded PowerShell commands.
* **Network & Listening Ports:** Identifies outbound connections to public IPs from risky binaries/ports and exposed sensitive listening ports.
* **Persistence Mechanisms:** Inspects Registry Run keys, Winlogon, IFEO debuggers, AppInit_DLLs, Startup folders, Scheduled Tasks, Services, and WMI Event Subscriptions.
* **Local Accounts & Event Logs:** Reviews local Administrators, hidden `$` accounts, failed logons, cleared logs, and PowerShell Script Block logs (`4104`).
* **Suspicious Files & Browser Extensions:** Flags double extensions, Right-to-Left Override (RLO) filename spoofing, risky `.lnk` shortcuts, and over-privileged browser extensions.
* **Interactive Offline Reports:** Generates a self-contained **HTML** report (with severity filters and manual VirusTotal SHA-256 lookup links) plus a structured **JSON** report.

---

## 📥 Download & Usage on Windows 10 & 11

### 1. Clone or Download
```powershell
git clone https://github.com/FiReMo0oN/Windows_10-and-11_Security_Scanner.git
cd Windows_10-and-11_Security_Scanner
```
*(Or click **Code > Download ZIP** and extract it).*

### 2. Run the Scanner
1. Open **PowerShell** or **Windows Terminal** as **Administrator** (`Run as administrator`) for full visibility into **Defender** exclusions, Security Event Logs, **WMI**, and Scheduled Tasks.
2. Run the scan and open the interactive **HTML** report:

```powershell
python Windows_10_11_Security_Scanner.py --open-report --lang en
```
*(Or specify the full path to the script, e.g., `python "C:\Path\To\Windows_10_11_Security_Scanner.py" --open-report --lang en`)*

3. **Additional Useful Options:**

* **Run a Microsoft Defender Quick or Full scan after generating the report:**
```powershell
python Windows_10_11_Security_Scanner.py --defender-scan quick --open-report --lang en
```
*(Replace `quick` with `full` for a full system scan).*

* **Scan an additional directory:** `--scan-dir "D:\Downloads"`
* **Generate the report in English:** `--lang en` *(without is Arabic `ar`)*
* **Extend Event Log lookback period (1–90 days):** `--days 30`
* **Specify custom report output directory:** `--output-dir "C:\Reports"` *(default: `security_reports` folder next to the script).*

> ⚠️ **Remediation Guidance:**
> If any **CRITICAL** or **HIGH** finding appears in the report, verify it carefully first and **do not delete core Windows system files**. Run **Microsoft Defender Offline Scan** via:
> **Settings > Privacy & security > Windows Security > Virus & threat protection > Scan options**.

---

## 📋 Requirements

* **OS:** Windows 10 / Windows 11
* **Python:** Python 3.8+ (Standard Library only — no `pip install` needed)
