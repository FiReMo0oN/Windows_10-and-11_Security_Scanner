#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Windows 11 Security & Compromise Scanner (فاحص أمان واختراق ويندوز 11)
======================================================================
سكربت فحص أمني شامل وآمن (للقراءة فقط بشكل افتراضي) لأجهزة Windows 11،
مصمم بلغة Python باستخدام المكتبة القياسية فقط (بدون الحاجة لتثبيت أي حزم خارجية).

ملاحظة مهمة:
هذا السكربت أداة مساعدة للفحص المبدئي واكتشاف مؤشرات الاختراق والسلوكيات المشبوهة،
لكنه لا يُغني عن برامج مكافحة الفيروسات المتخصصة مثل Microsoft Defender Offline Scan.
"""

from __future__ import annotations

import argparse
import base64
import csv
import ctypes
import datetime as dt
import hashlib
import html
import io
import ipaddress
import json
import os
import platform
import re
import subprocess
import sys
import time
import webbrowser
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

try:
    import winreg  # type: ignore
except ImportError:  # pragma: no cover - non-Windows fallback for static inspection
    winreg = None  # type: ignore


SCRIPT_VERSION = "1.0.0"
MAX_CMDLINE_SCAN_LEN = 16384
MAX_HASH_FILE_BYTES = 150 * 1024 * 1024  # 150 MB
MAX_HASH_FILES = 60
MAX_SIG_CHECK_PATHS = 70
PS_SIG_BATCH_SIZE = 20
PS_LNK_BATCH_SIZE = 25
PS_JSON_SENTINEL = "<<<WIN11SCAN_JSON>>>"

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
}

SEVERITY_LABELS_AR: Dict[str, str] = {
    "CRITICAL": "حرج",
    "HIGH": "مرتفع",
    "MEDIUM": "متوسط",
    "LOW": "منخفض",
    "INFO": "معلومات",
}

SEVERITY_COLORS_ANSI: Dict[str, str] = {
    "CRITICAL": "\033[1;31m",
    "HIGH": "\033[0;31m",
    "MEDIUM": "\033[0;33m",
    "LOW": "\033[0;36m",
    "INFO": "\033[0;37m",
}
ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
ANSI_GREEN = "\033[0;32m"
ANSI_YELLOW = "\033[0;33m"
ANSI_RED = "\033[0;31m"
ANSI_CYAN = "\033[0;36m"

# ---------------------------------------------------------------------------
# Security Heuristics & Knowledge Base
# ---------------------------------------------------------------------------

LOLBIN_NAMES: Set[str] = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msiexec.exe",
    "wmic.exe",
    "installutil.exe",
    "msbuild.exe",
    "regasm.exe",
    "regsvcs.exe",
    "cmstp.exe",
    "forfiles.exe",
    "pcalua.exe",
}

OFFICE_PARENT_NAMES: Set[str] = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "msaccess.exe",
    "mspub.exe",
    "visio.exe",
    "acrord32.exe",
    "acrobat.exe",
}

SCRIPT_OR_SHELL_CHILDREN: Set[str] = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
}

# Critical system processes and their legitimate base directories (relative to %SystemRoot%).
SYSTEM_PROCESS_EXPECTED_DIRS: Dict[str, Tuple[str, ...]] = {
    "smss.exe": ("system32",),
    "csrss.exe": ("system32",),
    "wininit.exe": ("system32",),
    "winlogon.exe": ("system32",),
    "services.exe": ("system32",),
    "lsass.exe": ("system32",),
    "svchost.exe": ("system32", "syswow64"),
    "explorer.exe": ("", "syswow64"),
    "taskhostw.exe": ("system32",),
    "dwm.exe": ("system32",),
    "sihost.exe": ("system32",),
    "spoolsv.exe": ("system32",),
    "ctfmon.exe": ("system32", "syswow64"),
    "dllhost.exe": ("system32", "syswow64"),
    "runtimebroker.exe": ("system32",),
    "fontdrvhost.exe": ("system32",),
    "searchindexer.exe": ("system32",),
    "consent.exe": ("system32",),
}

# Ports often abused by RATs/C2 frameworks (heuristic only; legitimate apps may use some).
SUSPICIOUS_PORTS: Dict[int, str] = {
    1337: "منفذ شائع لأدوات التحكم/الاختراق التجريبية (1337)",
    4444: "منفذ افتراضي شائع لأطر الاختراق مثل Metasploit (4444)",
    5555: "منفذ شائع لبعض البرمجيات الخبيثة أو ADB (5555)",
    6666: "منفذ شائع لشبكات IRC/Botnet (6666)",
    6667: "منفذ شائع لشبكات IRC/Botnet (6667)",
    12345: "منفذ قديم شائع لبرامج التجسس/RAT (12345)",
    27374: "منفذ قديم شائع لبرامج التجسس/RAT (27374)",
    31337: "منفذ شائع لأبواب خلفية (31337)",
}

SENSITIVE_LISTENING_PORTS: Dict[int, Tuple[str, str]] = {
    22: ("SSH", "خدمة تحكم عن بُعد عبر SSH"),
    23: ("Telnet", "بروتوكول غير مشفر للتحكم عن بُعد (خطير)"),
    3389: ("RDP", "سطح المكتب البعيد لنظام ويندوز (RDP)"),
    4444: ("C2?", "منفذ استماع غير معتاد قد يرتبط بأدوات اختراق"),
    5900: ("VNC", "برنامج تحكم عن بُعد VNC"),
    5985: ("WinRM HTTP", "إدارة ويندوز عن بُعد (HTTP)"),
    5986: ("WinRM HTTPS", "إدارة ويندوز عن بُعد (HTTPS)"),
    1337: ("Unusual", "منفذ استماع غير معتاد"),
    31337: ("Unusual", "منفذ استماع غير معتاد"),
}

SUSPICIOUS_CMDLINE_PATTERNS: List[Tuple[re.Pattern[str], str, str, str]] = [
    (
        re.compile(
            r"(?i)(?:vssadmin(?:\.exe)?\s+delete\s+shadows|"
            r"wmic(?:\.exe)?\s+shadowcopy\s+delete|"
            r"wbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)|"
            r"bcdedit(?:\.exe)?\s+/set\s+\{default\}\s+(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures))"
        ),
        "CRITICAL",
        "أمر مرتبط بسلوك برامج الفدية (حذف نسخ الاستعادة)",
        "Command matches ransomware recovery-deletion behavior",
    ),
    (
        re.compile(
            r"(?i)(?:set-mppreference\s+[^\r\n]*-disablerealtimemonitoring\s+(?:\$true|1)|"
            r"add-mppreference\s+[^\r\n]*-exclusion(?:path|process|extension)|"
            r"netsh(?:\.exe)?\s+advfirewall\s+set\s+\S+\s+state\s+off)"
        ),
        "HIGH",
        "أمر لتعطيل الحماية أو إضافة استثناءات إلى Windows Defender",
        "Command attempts to weaken Defender/Firewall protections",
    ),
    (
        re.compile(
            r"(?i)(?:^|\s)-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"
        ),
        "HIGH",
        "تنفيذ أمر PowerShell مُشفّر بترميز Base64",
        "Encoded PowerShell command detected",
    ),
    (
        re.compile(
            r"(?i)(?:frombase64string\s*\(|"
            r"net\.webclient|"
            r"\.downloadstring\s*\(|"
            r"\.downloadfile\s*\(|"
            r"\.downloaddata\s*\(|"
            r"invoke-expression\b|"
            r"\biex\s*[\(\$\"])"
        ),
        "HIGH",
        "نمط تحميل أو تنفيذ شيفرة ديناميكية في PowerShell",
        "Dynamic download/execution pattern in PowerShell",
    ),
    (
        re.compile(
            r"(?i)(?:certutil(?:\.exe)?\s+[^\r\n]*(?:-urlcache|-split\s+.*https?://|-decode\b))"
        ),
        "HIGH",
        "استخدام certutil بطريقة شائعة لتحميل أو فك ترميز ملفات مشبوهة",
        "Suspicious certutil download/decode usage",
    ),
    (
        re.compile(r"(?i)bitsadmin(?:\.exe)?\s+/transfer\s+[^\r\n]*https?://"),
        "HIGH",
        "استخدام bitsadmin لتحميل ملف من الإنترنت",
        "Suspicious bitsadmin download transfer",
    ),
    (
        re.compile(
            r"(?i)regsvr32(?:\.exe)?\s+[^\r\n]*(?:/i:https?://|scrobj\.dll)"
        ),
        "HIGH",
        "استخدام regsvr32 لتنفيذ سكربت بعيد (تقنية Squiblydoo)",
        "Suspicious regsvr32 remote scriptlet execution",
    ),
    (
        re.compile(
            r"(?i)mshta(?:\.exe)?\s+[^\r\n]*(?:https?://|javascript:|vbscript:)"
        ),
        "HIGH",
        "استخدام mshta لتنفيذ شيفرة عن بُعد أو سكربت مضمّن",
        "Suspicious mshta remote/script execution",
    ),
    (
        re.compile(
            r"(?i)rundll32(?:\.exe)?\s+[^\r\n]*(?:javascript:|vbscript:|\\temp\\|\\users\\public\\|\\\$recycle\.bin\\)"
        ),
        "HIGH",
        "تشغيل rundll32 من مسار مؤقت أو عبر سكربت مضمّن",
        "Suspicious rundll32 execution from temp/public or inline script",
    ),
    (
        re.compile(
            r"(?i)(?:system\.net\.sockets\.tcpclient|/dev/tcp/|\b(?:nc|ncat|netcat)(?:\.exe)?\s+[^\r\n]*\s-e\s+)"
        ),
        "CRITICAL",
        "نمط اتصال عكسي (Reverse Shell) في سطر الأوامر",
        "Reverse shell pattern detected in command line",
    ),
    (
        re.compile(
            r"(?i)(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+[^\r\n]*(?:-w(?:indowstyle)?\s+hidden)"
        ),
        "MEDIUM",
        "تشغيل نافذة PowerShell مخفية",
        "Hidden PowerShell window flag detected",
    ),
    (
        re.compile(
            r"(?i)(?:wscript|cscript)(?:\.exe)?\s+[^\r\n]*(?:\\temp\\|\\users\\public\\|\\downloads\\|\\\$recycle\.bin\\)"
        ),
        "HIGH",
        "تشغيل سكربت عبر wscript/cscript من مجلد مؤقت أو تنزيلات",
        "Script host executing from temp/public/downloads",
    ),
    (
        re.compile(
            r"(?i)cmd(?:\.exe)?\s+/[ck]\s+[^\r\n]*(?:\\temp\\|\\users\\public\\|\\\$recycle\.bin\\)"
        ),
        "HIGH",
        "تشغيل أوامر cmd.exe من مسار مؤقت أو عام",
        "cmd.exe executing target from temp/public/recycle directory",
    ),
    (
        re.compile(r"(?i)(?:amsiinitfailed|amsiutils|mimikatz|sekurlsa|reflectivepeinjection)"),
        "CRITICAL",
        "كلمات مفتاحية مرتبطة بتجاوز الحماية أو سرقة بيانات الاعتماد",
        "Security-bypass or credential-theft keyword detected",
    ),
]

DECOY_EXTENSIONS: Set[str] = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".rtf", ".csv", ".jpg", ".jpeg", ".png", ".gif",
    ".bmp", ".mp3", ".mp4", ".avi", ".mkv", ".zip", ".rar", ".7z",
}

EXECUTABLE_EXTENSIONS: Set[str] = {
    ".exe", ".scr", ".pif", ".bat", ".cmd", ".com",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".hta", ".ps1", ".psm1", ".msi", ".cpl", ".reg", ".lnk",
}

HIGH_RISK_DROP_EXTENSIONS: Set[str] = {
    ".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta", ".scr", ".pif",
}

SUSPICIOUS_SCRIPT_DROP_EXTENSIONS: Set[str] = {
    ".ps1", ".bat", ".cmd", ".js",
}

BIDI_SPOOF_CHARS: Set[str] = {
    "\u202e",  # Right-to-Left Override (RLO) - classic extension spoofing
    "\u202d",  # Left-to-Right Override
    "\u2066", "\u2067", "\u2068", "\u2069",  # Directional isolates
}

ACCESSIBILITY_HIJACK_TARGETS: Set[str] = {
    "sethc.exe",
    "utilman.exe",
    "osk.exe",
    "magnify.exe",
    "narrator.exe",
    "displayswitch.exe",
    "atbroker.exe",
}

STANDARD_LSA_PACKAGES: Set[str] = {
    "", "msv1_0", "rassfm", "scecli", "kerberos", "schannel",
    "wdigest", "tspkg", "pku2u", "cloudap", "negoexts", "sfapm",
    "livessp", "credssp", "microsoft_authentication_package_v1_0",
}

SECURITY_DOMAINS: Tuple[str, ...] = (
    "microsoft.com",
    "windowsupdate.com",
    "update.microsoft.com",
    "defender.microsoft.com",
    "virustotal.com",
    "malwarebytes.com",
    "kaspersky.com",
    "bitdefender.com",
    "eset.com",
    "avast.com",
    "avg.com",
    "norton.com",
    "mcafee.com",
    "sophos.com",
    "google.com",
    "github.com",
)

SAFE_HOSTS_NAMES: Set[str] = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "broadcasthost",
    "host.docker.internal",
    "gateway.docker.internal",
    "kubernetes.docker.internal",
}

POWERSHELL_SCRIPTLOG_KEYWORDS: Tuple[Tuple[str, str, str], ...] = (
    ("amsiinitfailed", "محاولة تعطيل AMSI", "AMSI bypass attempt"),
    ("amsiutils", "إشارة إلى AMSIUtils", "AMSIUtils reference"),
    ("mimikatz", "إشارة إلى أداة سرقة كلمات المرور Mimikatz", "Mimikatz reference"),
    ("sekurlsa", "إشارة إلى أمر sekurlsa", "sekurlsa reference"),
    ("reflectivepeinjection", "محاولة حقن برمجية في الذاكرة", "Reflective PE injection"),
    ("disablerealtimemonitoring", "محاولة تعطيل الحماية الفورية", "Disable real-time monitoring"),
    ("add-mppreference -exclusion", "إضافة استثناء إلى Defender", "Defender exclusion modification"),
    ("downloadstring(", "تحميل شيفرة عبر الإنترنت", "DownloadString call"),
    ("frombase64string(", "فك ترميز Base64 داخل PowerShell", "FromBase64String call"),
    ("virtualalloc", "تخصيص ذاكرة منخفض المستوى (قد يُستخدم للحقن)", "VirtualAlloc call"),
    ("invoke-expression", "تنفيذ شيفرة ديناميكية (IEX)", "Invoke-Expression call"),
)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    category: str
    severity: str
    title_ar: str
    title_en: str
    detail_ar: str
    detail_en: str
    evidence: str
    recommendation_ar: str
    recommendation_en: str
    sha256: Optional[str] = None
    virustotal_url: Optional[str] = None


@dataclass
class CheckResult:
    check_id: str
    name_ar: str
    name_en: str
    status: str  # ok | warning | alert | skipped | error
    summary_ar: str
    summary_en: str
    items_checked: int = 0
    duration_sec: float = 0.0


# ---------------------------------------------------------------------------
# Pure Helper Functions (easy to unit-test independently)
# ---------------------------------------------------------------------------

def as_list(value: Any) -> List[Any]:
    """Normalize PowerShell ConvertTo-Json output (None / dict / list) into a list."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def parse_ps_date(value: Any) -> Optional[dt.datetime]:
    """Parse ISO-8601 strings or PowerShell /Date(ms)/ timestamps into UTC datetime."""
    if not value:
        return None
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    match = re.fullmatch(r"/Date\((-?\d+)(?:[+-]\d{4})?\)/", text)
    if match:
        try:
            millis = int(match.group(1))
            return dt.datetime.fromtimestamp(millis / 1000.0, tz=dt.timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None
    iso = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = dt.datetime.fromisoformat(iso)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        # Handle fractional seconds longer than 6 digits (e.g. .NET 7-digit ticks)
        trimmed = re.sub(r"(\.\d{6})\d+", r"\1", iso)
        try:
            parsed = dt.datetime.fromisoformat(trimmed)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            return None


def get_system_root() -> str:
    return os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"


def normalize_win_path(raw_path: str) -> str:
    """Expand Windows env vars/prefixes and return a normalized lowercase path."""
    if not raw_path:
        return ""
    p = raw_path.strip().strip('"').strip("'")
    if not p:
        return ""
    # Strip extended/NT prefixes
    for prefix in ("\\??\\", "\\\\?\\"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    sysroot = get_system_root()
    if p.lower().startswith("\\systemroot\\"):
        p = sysroot + p[len("\\systemroot"):]
    elif p.lower().startswith("system32\\") or p.lower().startswith("syswow64\\"):
        p = os.path.join(sysroot, p)
    p = os.path.expandvars(p)
    p = p.replace("/", "\\")
    return os.path.normcase(os.path.normpath(p))


def dir_matches_prefix(path_norm: str, dir_prefix_norm: str) -> bool:
    """Return True if path_norm equals dir_prefix_norm or is inside it."""
    if not path_norm or not dir_prefix_norm:
        return False
    base = dir_prefix_norm.rstrip("\\") + "\\"
    return path_norm == dir_prefix_norm.rstrip("\\") or path_norm.startswith(base)


def is_direct_child_of(path_norm: str, dir_prefix_norm: str) -> bool:
    """Return True if path_norm is directly inside dir_prefix_norm (not in a subdirectory)."""
    if not path_norm or not dir_prefix_norm:
        return False
    parent = os.path.normcase(os.path.normpath(os.path.dirname(path_norm))).rstrip("\\")
    target = dir_prefix_norm.rstrip("\\")
    return parent == target


def extract_executable_path(command_line: str) -> str:
    """
    Extract the executable file path from a Windows command line or registry value.
    Handles quoted paths, unquoted paths with spaces, env vars, and trailing icon indices.
    """
    if not command_line:
        return ""
    s = command_line.strip()
    if not s:
        return ""
    # Quoted executable at start
    if s.startswith('"'):
        end = s.find('"', 1)
        if end > 1:
            candidate = s[1:end]
            return normalize_win_path(candidate)
        return normalize_win_path(s[1:])

    # Unquoted: look for executable/script extension boundary
    ext_re = re.compile(
        r"(?i)^(.+?\.(?:exe|dll|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|scr|pif|com|msi|msc|cpl))(?:\s|,|$)"
    )
    m = ext_re.match(s)
    if m:
        return normalize_win_path(m.group(1))

    # Fallback to first whitespace-delimited token
    first = s.split(None, 1)[0]
    if "," in first and os.path.sep in first:
        first = first.split(",", 1)[0]
    return normalize_win_path(first)


def get_high_risk_dirs() -> List[Tuple[str, str, str, str]]:
    """Return list of (normalized_dir, label_ar, label_en, tier) high-risk locations."""
    dirs: List[Tuple[str, str, str, str]] = []
    sysdrive = os.environ.get("SystemDrive", "C:")
    sysroot = get_system_root()
    candidates = [
        (os.environ.get("TEMP", ""), "مجلد Temp المؤقت", "Temp folder", "temp"),
        (os.environ.get("TMP", ""), "مجلد TMP المؤقت", "TMP folder", "temp"),
        (os.path.join(sysroot, "Temp"), "مجلد Windows\\Temp", "Windows\\Temp folder", "temp"),
        (os.path.join(sysdrive + "\\", "Users", "Public"), "مجلد Users\\Public", "Users\\Public folder", "public"),
        (os.path.join(sysdrive + "\\", "$Recycle.Bin"), "سلة المحذوفات", "Recycle Bin", "recycle"),
        (os.path.join(sysdrive + "\\", "PerfLogs"), "مجلد PerfLogs", "PerfLogs folder", "public"),
    ]
    userprofile = os.environ.get("USERPROFILE", "")
    if userprofile:
        candidates.append((os.path.join(userprofile, "AppData", "Local", "Temp"), "مجلد Local\\Temp", "Local\\Temp folder", "temp"))
    seen: Set[str] = set()
    for raw, label_ar, label_en, tier in candidates:
        if raw:
            norm = normalize_win_path(raw)
            if norm and norm not in seen:
                seen.add(norm)
                dirs.append((norm, label_ar, label_en, tier))
    return dirs


def classify_high_risk_exec_dir(path_norm: str) -> Optional[Tuple[str, str, str]]:
    """
    Classify whether path_norm resides in a high-risk execution location.
    Returns (tier, label_ar, label_en) where tier in {'recycle', 'public', 'temp', 'downloads', 'programdata'}, or None.
    """
    if not path_norm:
        return None
    for d, label_ar, label_en, tier in get_high_risk_dirs():
        if dir_matches_prefix(path_norm, d):
            return (tier, label_ar, label_en)
    lower = path_norm.lower()
    if "\\appdata\\local\\temp\\" in lower:
        return ("temp", "مجلد Temp لمستخدم", "User Temp folder")
    if "\\users\\public\\" in lower:
        return ("public", "مجلد Users\\Public", "Users\\Public folder")
    if "\\$recycle.bin\\" in lower or "\\recycler\\" in lower:
        return ("recycle", "سلة المحذوفات", "Recycle Bin")
    userprofile = normalize_win_path(os.environ.get("USERPROFILE", ""))
    if userprofile:
        downloads = normalize_win_path(os.path.join(userprofile, "Downloads"))
        if is_direct_child_of(path_norm, downloads):
            return ("downloads", "مجلد التنزيلات (Downloads)", "Downloads folder")
    program_data = normalize_win_path(os.environ.get("ProgramData", r"C:\ProgramData"))
    if program_data and is_direct_child_of(path_norm, program_data):
        return ("programdata", "جذر مجلد ProgramData", "ProgramData root")
    return None


def is_in_high_risk_exec_dir(path_norm: str, lang: str = "ar") -> Optional[str]:
    """Return localized reason label if path_norm resides in a high-risk execution location."""
    info = classify_high_risk_exec_dir(path_norm)
    if not info:
        return None
    return info[1] if lang == "ar" else info[2]


def is_system_process_masquerade(proc_name: str, exe_path: str) -> bool:
    """Return True if a critical Windows process name runs from an unexpected directory."""
    if not proc_name or not exe_path:
        return False
    name_l = proc_name.lower()
    allowed_subdirs = SYSTEM_PROCESS_EXPECTED_DIRS.get(name_l)
    if allowed_subdirs is None:
        return False
    norm_exe = normalize_win_path(exe_path)
    exe_dir = os.path.normcase(os.path.normpath(os.path.dirname(norm_exe))).rstrip("\\")
    sysroot = normalize_win_path(get_system_root()).rstrip("\\")
    for sub in allowed_subdirs:
        expected = sysroot if sub == "" else os.path.normcase(os.path.normpath(os.path.join(sysroot, sub))).rstrip("\\")
        if exe_dir == expected:
            return False
    # Allow WinSxS copies only for rare legitimate servicing scenarios
    winsxs = os.path.normcase(os.path.normpath(os.path.join(sysroot, "winsxs"))).rstrip("\\")
    if dir_matches_prefix(exe_dir, winsxs):
        return False
    return True


def detect_bidi_spoofing(filename: str) -> bool:
    """Detect Unicode bidirectional override/isolate spoofing characters in filenames."""
    return any(ch in BIDI_SPOOF_CHARS for ch in filename)


def detect_double_extension(filename: str) -> Optional[Tuple[str, str]]:
    """
    Detect deceptive double extensions such as invoice.pdf.exe or photo.jpg.vbs.
    Returns (decoy_ext, exec_ext) or None.
    """
    if not filename:
        return None
    name = filename.strip().rstrip(". ")
    parts = name.split(".")
    if len(parts) < 3:
        return None
    final_ext = "." + parts[-1].lower()
    prev_ext = "." + parts[-2].lower()
    if final_ext in EXECUTABLE_EXTENSIONS and prev_ext in DECOY_EXTENSIONS:
        # Avoid false positives on harmless installer names like foo.v1.2.exe or foo.txt.bak
        return (prev_ext, final_ext)
    return None


def match_suspicious_cmdline(cmdline: str) -> List[Tuple[str, str, str]]:
    """Return list of (severity, reason_ar, reason_en) matches for a command line."""
    if not cmdline:
        return []
    sample = cmdline[:MAX_CMDLINE_SCAN_LEN]
    hits: List[Tuple[str, str, str]] = []
    seen_ar: Set[str] = set()
    for pattern, sev, reason_ar, reason_en in SUSPICIOUS_CMDLINE_PATTERNS:
        if pattern.search(sample) and reason_ar not in seen_ar:
            seen_ar.add(reason_ar)
            hits.append((sev, reason_ar, reason_en))
    return hits


def is_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is a publicly routable global unicast IP."""
    if not ip_str:
        return False
    cleaned = ip_str.strip().split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_global and not ip.is_multicast and not ip.is_unspecified)


def parse_hosts_content(text: str) -> Tuple[List[Tuple[str, str]], List[Tuple[str, str]]]:
    """
    Parse hosts file content.
    Returns (suspicious_security_redirects, other_active_entries).
    """
    security_hits: List[Tuple[str, str]] = []
    other_entries: List[Tuple[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        ip_tok = parts[0].strip()
        try:
            ip_obj = ipaddress.ip_address(ip_tok.split("%", 1)[0])
        except ValueError:
            continue
        for host in parts[1:]:
            h = host.strip().lower().rstrip(".")
            if not h:
                continue
            if h in SAFE_HOSTS_NAMES:
                continue
            is_sec = any(h == dom or h.endswith("." + dom) for dom in SECURITY_DOMAINS)
            if is_sec:
                security_hits.append((str(ip_obj), h))
            else:
                other_entries.append((str(ip_obj), h))
    return security_hits, other_entries


def decode_hosts_bytes(raw: bytes) -> str:
    """Safely decode Windows hosts file bytes regardless of UTF-8/UTF-16/ANSI encoding."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if b"\x00" in raw[:200]:
        return raw.decode("utf-16-le", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def has_unquoted_space_service_path(path_name: str) -> bool:
    """Check if a Windows service binary path is unquoted and has spaces outside C:\\Windows."""
    if not path_name:
        return False
    s = path_name.strip()
    if s.startswith('"'):
        return False
    exe_match = re.match(r"(?i)^([a-z]:\\[^\"']+?\.exe)(?:\s|$)", s)
    if not exe_match:
        return False
    exe_path = exe_match.group(1)
    if " " not in exe_path:
        return False
    norm = normalize_win_path(exe_path)
    sysroot = normalize_win_path(get_system_root())
    if dir_matches_prefix(norm, sysroot):
        return False
    return True


def is_tcp_state_established(state: Any) -> bool:
    """Handle both enum integer (5) and string ('Established') from PowerShell."""
    return state == 5 or str(state or "").strip().lower() in ("established", "5")


def is_tcp_state_listen(state: Any) -> bool:
    """Handle both enum integer (2) and string ('Listen') from PowerShell."""
    return state == 2 or str(state or "").strip().lower() in ("listen", "2")


def is_non_loopback_bind(addr: str) -> bool:
    """Return True if an IP address represents a non-loopback, non-link-local interface."""
    if not addr:
        return False
    cleaned = addr.strip().split("%", 1)[0]
    if cleaned in ("0.0.0.0", "::"):
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not ip.is_loopback and not ip.is_link_local and not ip.is_multicast


def find_ps_scriptlog_hits(text: str) -> List[Tuple[str, str]]:
    """Return list of (reason_ar, reason_en) matching POWERSHELL_SCRIPTLOG_KEYWORDS."""
    if not text:
        return []
    low = text.lower()
    hits: List[Tuple[str, str]] = []
    for kw, ar, en in POWERSHELL_SCRIPTLOG_KEYWORDS:
        if kw in low:
            hits.append((ar, en))
    return hits


def _split_host_port(endpoint: str) -> Tuple[str, Optional[int]]:
    """Split IPv4/IPv6 netstat endpoint such as '127.0.0.1:443' or '[::1]:443'."""
    s = endpoint.strip()
    if not s or s == "*:*":
        return "", None
    if s.startswith("["):
        end = s.find("]")
        if end != -1 and end + 2 <= len(s) and s[end + 1] == ":":
            addr = s[1:end]
            port_s = s[end + 2:]
            return addr, (int(port_s) if port_s.isdigit() else None)
    if ":" in s:
        addr, port_s = s.rsplit(":", 1)
        return addr, (int(port_s) if port_s.isdigit() else None)
    return s, None


def parse_netstat_output(text: str) -> List[Dict[str, Any]]:
    """Parse `netstat -ano` TCP lines into the same dict shape as Get-NetTCPConnection."""
    conns: List[Dict[str, Any]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line.upper().startswith("TCP"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        # TCP <local> <remote> <state> <pid>
        laddr, lport = _split_host_port(parts[1])
        raddr, rport = _split_host_port(parts[2])
        state = parts[3]
        pid_s = parts[4]
        pid = int(pid_s) if pid_s.isdigit() else None
        if lport is None or pid is None:
            continue
        conns.append(
            {
                "State": state,
                "LocalAddress": laddr,
                "LocalPort": lport,
                "RemoteAddress": raddr,
                "RemotePort": rport if rport is not None else 0,
                "OwningProcess": pid,
            }
        )
    return conns


def parse_schtasks_csv(text: str) -> List[Dict[str, Any]]:
    """Parse `schtasks /Query /FO CSV /V` output into normalized task dicts."""
    tasks: List[Dict[str, Any]] = []
    if not text or not text.strip():
        return tasks
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    for row in reader:
        if not row:
            continue
        full_name = str(row.get("TaskName") or "").strip()
        if not full_name or full_name.lower() == "taskname":
            continue
        cmd = str(row.get("Task To Run") or "").strip()
        if not cmd or cmd.lower() in ("n/a", "com handler"):
            continue
        state = str(row.get("Status") or "").strip()
        author = str(row.get("Author") or "").strip()
        if "\\" in full_name:
            tpath, tname = full_name.rsplit("\\", 1)
            tpath = tpath + "\\"
        else:
            tpath, tname = "\\", full_name
        tasks.append(
            {
                "TaskPath": tpath,
                "TaskName": tname,
                "State": state,
                "Author": author,
                "Actions": [{"Execute": cmd, "Arguments": ""}],
            }
        )
    return tasks


def parse_tasklist_csv(text: str) -> List[Dict[str, Any]]:
    """Parse `tasklist /FO CSV /NH` output as a minimal fallback process list."""
    procs: List[Dict[str, Any]] = []
    if not text or not text.strip():
        return procs
    reader = csv.reader(io.StringIO(text.lstrip("\ufeff")))
    for row in reader:
        if len(row) < 2:
            continue
        name = row[0].strip()
        pid_s = row[1].strip()
        if not name or not pid_s.isdigit():
            continue
        procs.append(
            {
                "ProcessId": int(pid_s),
                "ParentProcessId": None,
                "Name": name,
                "ExecutablePath": "",
                "CommandLine": "",
                "CreationDate": None,
            }
        )
    return procs


def is_standard_lsa_package(entry: str) -> bool:
    """Return True if an LSA package value is empty/placeholder quotes or a stock Windows package."""
    cleaned = str(entry or "").strip().strip('"').strip("'").strip().lower()
    return cleaned in STANDARD_LSA_PACKAGES


def run_native_cmd(args: Sequence[str], timeout: int = 25) -> Tuple[bool, str, str]:
    """Run a built-in Windows CLI command safely (no shell=True) and decode stdout."""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    try:
        proc = subprocess.run(
            list(args),
            capture_output=True,
            timeout=timeout,
            check=False,
            creationflags=creationflags,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return False, "", str(exc)
    out = proc.stdout.decode("utf-8", errors="replace")
    if "\ufffd" in out:
        out = proc.stdout.decode("cp1256", errors="replace")
    err = proc.stderr.decode("utf-8", errors="replace").strip()
    if proc.returncode != 0 and not out.strip():
        return False, "", truncate_text(err or f"exit code {proc.returncode}", 240)
    return True, out, err


def safe_sha256(file_path: str, max_bytes: int = MAX_HASH_FILE_BYTES) -> Optional[str]:
    """Compute SHA-256 hash of a file safely without exceeding max_bytes."""
    try:
        st = os.stat(file_path)
        if not os.path.isfile(file_path) or st.st_size > max_bytes:
            return None
        digest = hashlib.sha256()
        with open(file_path, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def compute_risk_score(findings: Sequence[Finding]) -> Tuple[int, str, str]:
    """
    Calculate a bounded 0-100 risk score and verdict from findings.
    Returns (score, verdict_ar, verdict_en).
    """
    counts: Dict[str, int] = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    raw = (
        min(counts["CRITICAL"] * 45, 90)
        + min(counts["HIGH"] * 22, 66)
        + min(counts["MEDIUM"] * 10, 35)
        + min(counts["LOW"] * 3, 12)
    )
    score = min(100, raw)
    if counts["CRITICAL"] > 0:
        score = max(score, 85)
        return score, "خطر حرج — توجد مؤشرات قوية على اختراق أو تعطيل حماية", "CRITICAL — Strong compromise/tampering indicators"
    if counts["HIGH"] > 0:
        score = max(score, 60)
        return score, "مرتفع — توجد مؤشرات مشبوهة تحتاج تحققاً فورياً", "HIGH — Suspicious indicators require immediate review"
    if counts["MEDIUM"] > 0:
        score = max(score, 28)
        return score, "متوسط — توجد ملاحظات يُنصح بمراجعتها يدوياً", "MEDIUM — Review flagged items manually"
    if counts["LOW"] > 0:
        score = max(score, 8)
        return score, "منخفض — ملاحظات أمنية بسيطة للتحسين والمراجعة", "LOW — Minor observations"
    return 0, "سليم ظاهرياً — لم تُرصد مؤشرات اختراق واضحة", "CLEAN — No obvious compromise indicators detected"


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def enable_windows_vt_and_utf8() -> None:
    """Best-effort enable ANSI colors and UTF-8 output on Windows consoles."""
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if os.name != "nt":
        return
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleOutputCP(65001)
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass


def launched_from_explorer() -> bool:
    """Detect if the script was double-clicked from Explorer (sole process in console)."""
    if os.name != "nt":
        return False
    try:
        arr = (ctypes.c_uint32 * 4)()
        count = ctypes.windll.kernel32.GetConsoleProcessList(arr, 4)
        return count == 1
    except Exception:
        return False


def truncate_text(text: str, limit: int = 600) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + " ..."


# ---------------------------------------------------------------------------
# PowerShell Runner (UTF-16LE EncodedCommand for safe Unicode handling)
# ---------------------------------------------------------------------------

def get_powershell_exe() -> Optional[str]:
    sysroot = get_system_root()
    candidate = os.path.join(sysroot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if os.path.isfile(candidate):
        return candidate
    return "powershell.exe" if os.name == "nt" else None


def encode_ps_payload_json(obj: Any) -> str:
    """Encode arbitrary Python data into a Base64 UTF-8 JSON literal for safe PS ingestion."""
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def run_powershell_json(ps_body: str, timeout: int = 40) -> Tuple[bool, Any, str]:
    """
    Execute a read-only PowerShell snippet returning JSON.
    Uses -EncodedCommand (UTF-16LE) so quotes, newlines, and Arabic paths never break.
    Returns (success, parsed_json_or_none, error_message).
    """
    ps_exe = get_powershell_exe()
    if not ps_exe:
        return False, None, "PowerShell is unavailable on this platform."

    preamble = (
        "# Win11SecScannerReadOnlyAudit\n"
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        "$ProgressPreference = 'SilentlyContinue'\n"
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n"
        "$OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n"
        f"$_jsonOut = & {{\n{ps_body}\n}} | Out-String\n"
        f"Write-Output '{PS_JSON_SENTINEL}'\n"
        "Write-Output $_jsonOut\n"
    )
    encoded = base64.b64encode(preamble.encode("utf-16-le")).decode("ascii")
    if len(encoded) > 29000:
        return False, None, f"PowerShell command too large ({len(encoded)} chars)"
    cmd = [ps_exe, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]

    creationflags = 0
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            check=False,
            creationflags=creationflags,
        )
    except subprocess.TimeoutExpired:
        return False, None, f"PowerShell command timed out after {timeout}s"
    except OSError as exc:
        return False, None, str(exc)

    stdout = proc.stdout.decode("utf-8", errors="replace").lstrip("\ufeff")
    stderr = proc.stderr.decode("utf-8", errors="replace").strip()

    if PS_JSON_SENTINEL in stdout:
        stdout = stdout.split(PS_JSON_SENTINEL, 1)[1]
    stdout = stdout.strip()

    if not stdout:
        if proc.returncode != 0 and stderr:
            return False, None, truncate_text(stderr, 300)
        return True, None, ""

    try:
        return True, json.loads(stdout), ""
    except json.JSONDecodeError:
        tried = 0
        for idx, ch in enumerate(stdout):
            if ch in "[{":
                tried += 1
                try:
                    return True, json.loads(stdout[idx:]), ""
                except json.JSONDecodeError:
                    if tried >= 8:
                        break
        return False, None, f"Invalid JSON output: {truncate_text(stdout, 240)}"


# ---------------------------------------------------------------------------
# Scanner Implementation
# ---------------------------------------------------------------------------

class Win11SecurityScanner:
    def __init__(
        self,
        lang: str = "ar",
        days: int = 7,
        max_files_per_dir: int = 5000,
        extra_scan_dirs: Optional[List[str]] = None,
        enable_hash: bool = True,
        enable_sig_check: bool = True,
        skip_events: bool = False,
        skip_files: bool = False,
        skip_browsers: bool = False,
        use_color: bool = True,
    ) -> None:
        self.lang = "en" if lang == "en" else "ar"
        self.days = max(1, min(int(days), 90))
        self.max_files_per_dir = max(100, min(int(max_files_per_dir), 50000))
        self.extra_scan_dirs = extra_scan_dirs or []
        self.enable_hash = enable_hash
        self.enable_sig_check = enable_sig_check
        self.skip_events = skip_events
        self.skip_files = skip_files
        self.skip_browsers = skip_browsers
        self.use_color = use_color

        self.started_at = dt.datetime.now().astimezone()
        self.admin = is_admin()
        self.os_info: Dict[str, Any] = {}
        self.findings: List[Finding] = []
        self.checks: List[CheckResult] = []
        self._finding_keys: Set[Tuple[str, str, str]] = set()
        self._hash_count = 0
        self._hash_cache: Dict[str, Optional[str]] = {}
        self._sig_cache: Dict[str, Dict[str, Any]] = {}
        self._process_map: Dict[int, Dict[str, Any]] = {}
        self._browser_inventory: List[Dict[str, Any]] = []
        self._self_pid = os.getpid()
        self._script_norm = normalize_win_path(os.path.abspath(__file__))

    def _msg(self, ar: str, en: str) -> str:
        return ar if self.lang == "ar" else en

    def _color(self, text: str, color_code: str) -> str:
        if not self.use_color:
            return text
        return f"{color_code}{text}{ANSI_RESET}"

    def _print(self, text: str) -> None:
        try:
            print(text, flush=True)
        except UnicodeEncodeError:
            print(text.encode("ascii", errors="replace").decode("ascii"), flush=True)

    def add_finding(
        self,
        category: str,
        severity: str,
        title_ar: str,
        title_en: str,
        detail_ar: str,
        detail_en: str,
        evidence: str,
        recommendation_ar: str,
        recommendation_en: str,
        hash_path: Optional[str] = None,
    ) -> None:
        ev = truncate_text(str(evidence or "").strip(), 900)
        dedup_key = (category, title_en, ev[:250].lower())
        if dedup_key in self._finding_keys:
            return
        self._finding_keys.add(dedup_key)

        sha256_val: Optional[str] = None
        vt_url: Optional[str] = None
        if self.enable_hash and hash_path:
            norm = normalize_win_path(hash_path)
            if norm in self._hash_cache:
                sha256_val = self._hash_cache[norm]
            elif self._hash_count < MAX_HASH_FILES and os.path.isfile(norm):
                sha256_val = safe_sha256(norm)
                self._hash_cache[norm] = sha256_val
                if sha256_val:
                    self._hash_count += 1
            if sha256_val:
                vt_url = f"https://www.virustotal.com/gui/file/{sha256_val}"

        self.findings.append(
            Finding(
                category=category,
                severity=severity,
                title_ar=title_ar,
                title_en=title_en,
                detail_ar=detail_ar,
                detail_en=detail_en,
                evidence=ev,
                recommendation_ar=recommendation_ar,
                recommendation_en=recommendation_en,
                sha256=sha256_val,
                virustotal_url=vt_url,
            )
        )

    def _run_check(
        self,
        check_id: str,
        name_ar: str,
        name_en: str,
        func: Callable[[], Tuple[str, str, str, int]],
    ) -> None:
        start = time.monotonic()
        label = self._msg(name_ar, name_en)
        self._print(self._color(f"[*] {label} ...", ANSI_CYAN))
        try:
            status, summary_ar, summary_en, count = func()
        except Exception as exc:
            status = "error"
            summary_ar = f"تعذر إكمال هذا الفحص بسبب خطأ: {exc}"
            summary_en = f"Check failed with error: {exc}"
            count = 0
        elapsed = round(time.monotonic() - start, 2)
        self.checks.append(
            CheckResult(
                check_id=check_id,
                name_ar=name_ar,
                name_en=name_en,
                status=status,
                summary_ar=summary_ar,
                summary_en=summary_en,
                items_checked=count,
                duration_sec=elapsed,
            )
        )
        icon_map = {
            "ok": self._color("[OK]", ANSI_GREEN),
            "warning": self._color("[WARN]", ANSI_YELLOW),
            "alert": self._color("[ALERT]", ANSI_RED),
            "skipped": self._color("[SKIP]", ANSI_YELLOW),
            "error": self._color("[ERR]", ANSI_RED),
        }
        icon = icon_map.get(status, "[..]")
        self._print(f"    {icon} {self._msg(summary_ar, summary_en)} ({elapsed}s)")

    # -----------------------------------------------------------------------
    # Batch Helpers (Signatures & Shortcuts)
    # -----------------------------------------------------------------------

    def check_signatures_batch(self, paths: Iterable[str]) -> Dict[str, Dict[str, Any]]:
        """Batch-check Authenticode signatures in safe chunks (avoids CreateProcess length limits)."""
        if not self.enable_sig_check:
            return {}
        todo: List[str] = []
        seen_todo: Set[str] = set()
        for p in paths:
            if not p:
                continue
            norm = normalize_win_path(p)
            if not norm or norm in self._sig_cache or norm in seen_todo:
                continue
            if os.path.isfile(norm):
                seen_todo.add(norm)
                todo.append(norm)
                if len(todo) >= MAX_SIG_CHECK_PATHS:
                    break
        if not todo:
            return self._sig_cache

        for offset in range(0, len(todo), PS_SIG_BATCH_SIZE):
            chunk = todo[offset:offset + PS_SIG_BATCH_SIZE]
            b64 = encode_ps_payload_json(chunk)
            ps_script = f"""
$json = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{b64}'))
$paths = @($json | ConvertFrom-Json)
$results = @()
foreach ($p in $paths) {{
    try {{
        $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
        $subj = ''
        if ($sig.SignerCertificate) {{ $subj = [string]$sig.SignerCertificate.Subject }}
        $results += [pscustomobject]@{{
            Path = [string]$p
            Status = [string]$sig.Status
            StatusMessage = [string]$sig.StatusMessage
            Signer = $subj
        }}
    }} catch {{
        $results += [pscustomobject]@{{
            Path = [string]$p
            Status = 'Error'
            StatusMessage = [string]$_.Exception.Message
            Signer = ''
        }}
    }}
}}
@($results) | ConvertTo-Json -Depth 3 -Compress
"""
            ok, data, _ = run_powershell_json(ps_script, timeout=60)
            if ok:
                for item in as_list(data):
                    if isinstance(item, dict) and item.get("Path"):
                        key = normalize_win_path(str(item["Path"]))
                        self._sig_cache[key] = item
        return self._sig_cache

    def _sig_status_text(self, path_norm: str) -> Tuple[str, str]:
        """Return (status, signer) from signature cache."""
        info = self._sig_cache.get(path_norm)
        if not info:
            return "Unknown", ""
        return str(info.get("Status", "Unknown")), str(info.get("Signer", ""))

    def resolve_shortcuts_batch(self, lnk_paths: Sequence[str]) -> Dict[str, Dict[str, str]]:
        """Read Windows .lnk shortcut targets safely in chunks without executing them."""
        if not lnk_paths:
            return {}
        subset = [p for p in lnk_paths[:100] if os.path.isfile(p)]
        if not subset:
            return {}
        resolved: Dict[str, Dict[str, str]] = {}
        for offset in range(0, len(subset), PS_LNK_BATCH_SIZE):
            chunk = subset[offset:offset + PS_LNK_BATCH_SIZE]
            b64 = encode_ps_payload_json(chunk)
            ps_script = f"""
$json = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{b64}'))
$paths = @($json | ConvertFrom-Json)
$shell = New-Object -ComObject WScript.Shell
$out = @()
foreach ($p in $paths) {{
    try {{
        $sc = $shell.CreateShortcut($p)
        $out += [pscustomobject]@{{
            Path = [string]$p
            TargetPath = [string]$sc.TargetPath
            Arguments = [string]$sc.Arguments
            WorkingDirectory = [string]$sc.WorkingDirectory
        }}
    }} catch {{
    }}
}}
@($out) | ConvertTo-Json -Depth 3 -Compress
"""
            ok, data, _ = run_powershell_json(ps_script, timeout=30)
            if ok:
                for item in as_list(data):
                    if isinstance(item, dict) and item.get("Path"):
                        resolved[normalize_win_path(str(item["Path"]))] = {
                            "target": str(item.get("TargetPath") or ""),
                            "args": str(item.get("Arguments") or ""),
                            "cwd": str(item.get("WorkingDirectory") or ""),
                        }
        return resolved

    # -----------------------------------------------------------------------
    # Individual Security Checks
    # -----------------------------------------------------------------------

    def check_system_info(self) -> Tuple[str, str, str, int]:
        build_num = 0
        try:
            ver = sys.getwindowsversion()  # type: ignore[attr-defined]
            build_num = ver.build
        except Exception:
            pass
        os_name = "Windows 11" if build_num >= 22000 else platform.platform()
        ps_script = """
$os = $null
$cs = $null
try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch {}
try { $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } catch {}
$uptimeH = $null
if ($os -and $os.LastBootUpTime) {
    $uptimeH = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
}
[pscustomobject]@{
    Caption = if ($os) { [string]$os.Caption } else { '' }
    Version = if ($os) { [string]$os.Version } else { '' }
    BuildNumber = if ($os) { [string]$os.BuildNumber } else { '' }
    Architecture = if ($os) { [string]$os.OSArchitecture } else { '' }
    ComputerName = if ($cs) { [string]$cs.Name } else { $env:COMPUTERNAME }
    UserName = [string]$env:USERNAME
    UptimeHours = $uptimeH
} | ConvertTo-Json -Depth 3 -Compress
"""
        ok, data, err = run_powershell_json(ps_script, timeout=20)
        if ok and isinstance(data, dict):
            self.os_info = data
            self.os_info["IsAdmin"] = self.admin
            os_name = data.get("Caption") or os_name
            build_str = data.get("BuildNumber") or str(build_num)
        else:
            self.os_info = {
                "Caption": os_name,
                "BuildNumber": str(build_num),
                "ComputerName": os.environ.get("COMPUTERNAME", ""),
                "UserName": os.environ.get("USERNAME", ""),
                "IsAdmin": self.admin,
                "Error": err,
            }
            build_str = str(build_num)

        # Fallback to Registry if CIM returned empty Caption/BuildNumber
        if not self.os_info.get("Caption") and winreg is not None:
            nt_ver_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
            reg_build = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, nt_ver_key, "CurrentBuildNumber", winreg.KEY_WOW64_64KEY)
            reg_disp = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, nt_ver_key, "DisplayVersion", winreg.KEY_WOW64_64KEY)
            reg_ed = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, nt_ver_key, "EditionID", winreg.KEY_WOW64_64KEY)
            reg_ubr = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, nt_ver_key, "UBR", winreg.KEY_WOW64_64KEY)
            b_int = int(reg_build) if isinstance(reg_build, str) and reg_build.isdigit() else build_num
            family = "Windows 11" if b_int >= 22000 else "Windows 10"
            ed_txt = f" {reg_ed}" if reg_ed else ""
            ver_txt = f" {reg_disp}" if reg_disp else ""
            os_name = f"Microsoft {family}{ed_txt}{ver_txt}".strip()
            build_str = f"{b_int}.{reg_ubr}" if reg_ubr is not None else str(b_int)
            self.os_info["Caption"] = os_name
            self.os_info["BuildNumber"] = build_str
            self.os_info["Architecture"] = platform.machine()

        if not self.admin:
            self.add_finding(
                category="system",
                severity="INFO",
                title_ar="السكربت يعمل بدون صلاحيات المسؤول (Administrator)",
                title_en="Scanner is not running as Administrator",
                detail_ar="بعض الفحوصات المتقدمة مثل استثناءات Windows Defender وسجل الأمان (Security Event Log) ومهام النظام تحتاج صلاحيات المسؤول لقراءة كامل التفاصيل.",
                detail_en="Some checks such as Defender exclusions, Security Event Log, and privileged tasks require Administrator rights.",
                evidence="IsUserAnAdmin = False",
                recommendation_ar="لأفضل دقة، افتح Terminal أو PowerShell كمسؤول (Run as administrator) وأعد تشغيل السكربت.",
                recommendation_en="Re-run from an elevated PowerShell/Terminal for full visibility.",
            )
            return (
                "warning",
                f"{os_name} (بناء {build_str}) — بدون صلاحيات مسؤول (رؤية جزئية)",
                f"{os_name} (Build {build_str}) — non-admin (partial visibility)",
                1,
            )
        return (
            "ok",
            f"{os_name} (بناء {build_str}) — صلاحيات مسؤول مفعّلة",
            f"{os_name} (Build {build_str}) — Administrator enabled",
            1,
        )

    def check_defender(self) -> Tuple[str, str, str, int]:
        ps_script = """
$status = $null
$prefs = $null
$threats = @()
$threatNames = @{}
$avProducts = @()
try { $status = Get-MpComputerStatus -ErrorAction Stop } catch {}
try { $prefs = Get-MpPreference -ErrorAction Stop } catch {}
try {
    foreach ($mt in @(Get-MpThreat -ErrorAction Stop)) {
        if ($mt.ThreatID) { $threatNames[[string]$mt.ThreatID] = [string]$mt.ThreatName }
    }
} catch {}
try { $threats = @(Get-MpThreatDetection -ErrorAction Stop | Select-Object -First 30) } catch {}
try { $avProducts = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop) } catch {}

$sigDate = $null
if ($status -and $status.AntivirusSignatureLastUpdated) {
    $sigDate = $status.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o')
}
$threatOut = @()
foreach ($t in $threats) {
    $dtStr = $null
    if ($t.InitialDetectionTime) { $dtStr = $t.InitialDetectionTime.ToUniversalTime().ToString('o') }
    $tid = [string]$t.ThreatID
    $threatOut += [pscustomobject]@{
        ThreatID = $tid
        ThreatName = if ($threatNames.ContainsKey($tid)) { $threatNames[$tid] } else { '' }
        ProcessName = [string]$t.ProcessName
        Resources = @($t.Resources)
        InitialDetectionTime = $dtStr
        ActionSuccess = $t.ActionSuccess
        CurrentThreatExecutionStatusID = $t.CurrentThreatExecutionStatusID
    }
}
[pscustomobject]@{
    HasStatus = ($null -ne $status)
    AMRunningMode = if ($status) { [string]$status.AMRunningMode } else { '' }
    AntivirusEnabled = if ($status) { $status.AntivirusEnabled } else { $null }
    RealTimeProtectionEnabled = if ($status) { $status.RealTimeProtectionEnabled } else { $null }
    BehaviorMonitorEnabled = if ($status) { $status.BehaviorMonitorEnabled } else { $null }
    IoavProtectionEnabled = if ($status) { $status.IoavProtectionEnabled } else { $null }
    IsTamperProtected = if ($status) { $status.IsTamperProtected } else { $null }
    SigLastUpdated = $sigDate
    QuickScanAge = if ($status) { $status.QuickScanAge } else { $null }
    FullScanAge = if ($status) { $status.FullScanAge } else { $null }
    HasPrefs = ($null -ne $prefs)
    ExclusionPath = if ($prefs -and $null -ne $prefs.ExclusionPath) { @($prefs.ExclusionPath) } else { @() }
    ExclusionProcess = if ($prefs -and $null -ne $prefs.ExclusionProcess) { @($prefs.ExclusionProcess) } else { @() }
    ExclusionExtension = if ($prefs -and $null -ne $prefs.ExclusionExtension) { @($prefs.ExclusionExtension) } else { @() }
    ExclusionIpAddress = if ($prefs -and $null -ne $prefs.ExclusionIpAddress) { @($prefs.ExclusionIpAddress) } else { @() }
    Threats = $threatOut
    AvProducts = @($avProducts | ForEach-Object { [pscustomobject]@{ Name = [string]$_.displayName; State = $_.productState } })
} | ConvertTo-Json -Depth 5 -Compress
"""
        ok, data, err = run_powershell_json(ps_script, timeout=30)
        if not ok or not isinstance(data, dict):
            return (
                "error",
                f"تعذر قراءة حالة Microsoft Defender: {err}",
                f"Unable to query Microsoft Defender: {err}",
                0,
            )

        items = 1
        found_issue = False
        av_products = as_list(data.get("AvProducts"))
        third_party_av = [
            str(p.get("Name", ""))
            for p in av_products
            if isinstance(p, dict) and p.get("Name") and "defender" not in str(p.get("Name", "")).lower()
        ]
        running_mode = str(data.get("AMRunningMode") or "")
        passive_mode = running_mode.lower() == "passive mode" or bool(third_party_av)

        if data.get("HasStatus"):
            if data.get("RealTimeProtectionEnabled") is False and not passive_mode:
                found_issue = True
                self.add_finding(
                    category="defender",
                    severity="CRITICAL",
                    title_ar="الحماية الفورية في Microsoft Defender معطّلة",
                    title_en="Microsoft Defender Real-Time Protection is disabled",
                    detail_ar="لم يُرصد برنامج مكافحة فيروسات بديل، ومع ذلك فإن الحماية الفورية معطلة — الجهاز معرّض للخطر.",
                    detail_en="No third-party AV detected and Real-Time Protection is disabled.",
                    evidence=f"RealTimeProtectionEnabled=False, AMRunningMode={running_mode}",
                    recommendation_ar="فعّل الحماية الفورية فوراً من: إعدادات ويندوز > الخصوصية والأمان > أمان ويندوز > الحماية من الفيروسات والمخاطر.",
                    recommendation_en="Re-enable Real-Time Protection in Windows Security immediately.",
                )
            elif data.get("RealTimeProtectionEnabled") is False and passive_mode:
                self.add_finding(
                    category="defender",
                    severity="INFO",
                    title_ar="Defender في الوضع غير النشط لوجود مضاد فيروسات آخر",
                    title_en="Defender inactive alongside third-party AV",
                    detail_ar="تم رصد برنامج مكافحة فيروسات خارجي، لذلك يعمل Defender بالوضع المساند.",
                    detail_en="A third-party antivirus product is registered on this system.",
                    evidence=f"AMRunningMode={running_mode}, AV={', '.join(third_party_av)}",
                    recommendation_ar="تأكد أن برنامج مكافحة الفيروسات البديل محدّث وفعّال.",
                    recommendation_en="Ensure the third-party antivirus is enabled and up to date.",
                )

            if data.get("IsTamperProtected") is False and not passive_mode:
                found_issue = True
                self.add_finding(
                    category="defender",
                    severity="MEDIUM",
                    title_ar="حماية العبث (Tamper Protection) معطّلة في Defender",
                    title_en="Defender Tamper Protection is disabled",
                    detail_ar="حماية العبث تمنع البرمجيات الخبيثة من تعطيل إعدادات Defender.",
                    detail_en="Tamper Protection prevents malware from altering Defender settings.",
                    evidence="IsTamperProtected=False",
                    recommendation_ar="فعّل Tamper Protection من إعدادات الحماية من الفيروسات في أمان ويندوز.",
                    recommendation_en="Enable Tamper Protection in Windows Security.",
                )

            if data.get("BehaviorMonitorEnabled") is False and not passive_mode:
                found_issue = True
                self.add_finding(
                    category="defender",
                    severity="HIGH",
                    title_ar="مراقبة السلوك (Behavior Monitoring) معطّلة في Defender",
                    title_en="Defender Behavior Monitoring is disabled",
                    detail_ar="هذه الميزة ترصد البرمجيات المشبوهة أثناء تنفيذها.",
                    detail_en="Behavior Monitoring detects suspicious runtime activity.",
                    evidence="BehaviorMonitorEnabled=False",
                    recommendation_ar="تحقق من إعدادات Windows Security وأعد تفعيل الحماية.",
                    recommendation_en="Check Windows Security settings and re-enable monitoring.",
                )

            sig_dt = parse_ps_date(data.get("SigLastUpdated"))
            if sig_dt and not passive_mode:
                age_days = (dt.datetime.now(dt.timezone.utc) - sig_dt).days
                if age_days > 7:
                    found_issue = True
                    self.add_finding(
                        category="defender",
                        severity="MEDIUM",
                        title_ar=f"توقيعات Microsoft Defender قديمة ({age_days} يوم)",
                        title_en=f"Defender signatures are outdated ({age_days} days)",
                        detail_ar="تحديث التوقيعات ضروري لاكتشاف الفيروسات الجديدة.",
                        detail_en="Updated signatures are required to detect recent threats.",
                        evidence=f"AntivirusSignatureLastUpdated={sig_dt.isoformat()}",
                        recommendation_ar="شغّل Windows Update أو حدّث التوقيعات عبر أمان ويندوز.",
                        recommendation_en="Update Defender definitions via Windows Security.",
                    )

            quick_age = data.get("QuickScanAge")
            if isinstance(quick_age, int) and not isinstance(quick_age, bool) and not passive_mode:
                if quick_age >= 4000000000:
                    self.add_finding(
                        category="defender",
                        severity="LOW",
                        title_ar="لم يُسجَّل إجراء فحص سريع بـ Microsoft Defender مسبقاً",
                        title_en="No prior Microsoft Defender Quick Scan recorded",
                        detail_ar="يُنصح بتشغيل فحص سريع أو كامل للتأكد من نظافة الجهاز.",
                        detail_en="Run a Defender Quick or Full scan to establish a clean baseline.",
                        evidence=f"QuickScanAge={quick_age} (never run)",
                        recommendation_ar="شغّل فحصاً سريعاً باستخدام الخيار --defender-scan quick أو من أمان ويندوز.",
                        recommendation_en="Run a Quick Scan via Windows Security or --defender-scan quick.",
                    )
                elif quick_age > 14:
                    self.add_finding(
                        category="defender",
                        severity="LOW",
                        title_ar=f"مرّ {quick_age} يوماً على آخر فحص سريع بـ Defender",
                        title_en=f"Last Defender Quick Scan was {quick_age} days ago",
                        detail_ar="يُفضّل إجراء فحص سريع بانتظام وفحص كامل شهرياً.",
                        detail_en="Regular Quick Scans are recommended.",
                        evidence=f"QuickScanAge={quick_age}",
                        recommendation_ar="شغّل فحصاً سريعاً باستخدام الخيار --defender-scan quick أو من أمان ويندوز.",
                        recommendation_en="Run a Quick Scan via Windows Security or --defender-scan quick.",
                    )

        # Exclusions check (masked for non-admin on Windows 11!)
        if self.admin and data.get("HasPrefs"):
            excl_paths = [str(x) for x in as_list(data.get("ExclusionPath")) if x and not str(x).startswith("N/A:")]
            excl_procs = [str(x) for x in as_list(data.get("ExclusionProcess")) if x and not str(x).startswith("N/A:")]
            excl_exts = [str(x) for x in as_list(data.get("ExclusionExtension")) if x and not str(x).startswith("N/A:")]
            excl_ips = [str(x) for x in as_list(data.get("ExclusionIpAddress")) if x and not str(x).startswith("N/A:")]
            items += len(excl_paths) + len(excl_procs) + len(excl_exts) + len(excl_ips)

            broad_markers = ("\\temp", "\\users\\public", "appdata", "downloads", "programdata", "*")
            for ep in excl_paths:
                ep_l = ep.lower().strip()
                is_root_drive = bool(re.fullmatch(r"[a-z]:\\?", ep_l))
                is_broad = (
                    is_root_drive
                    or ep_l.rstrip("\\") in ("c:\\users", "c:\\windows", "c:\\program files", "c:\\programdata")
                    or any(m in ep_l for m in broad_markers)
                )
                sev = "HIGH" if is_broad else "MEDIUM"
                found_issue = True
                self.add_finding(
                    category="defender",
                    severity=sev,
                    title_ar="تم العثور على مسار مستثنى من فحص Windows Defender",
                    title_en="Windows Defender path exclusion configured",
                    detail_ar="تضيف البرمجيات الخبيثة أحياناً استثناءات لتختبئ من Defender. تحقّق مما إذا كنت أنت من أضاف هذا المسار.",
                    detail_en="Malware often adds Defender exclusions to hide. Verify whether this exclusion is intentional.",
                    evidence=f"ExclusionPath: {ep}",
                    recommendation_ar="إن لم تكن أضفته بنفسك، احذفه من: أمان ويندوز > إدارة الإعدادات > الاستثناءات.",
                    recommendation_en="Remove unexpected exclusions in Windows Security settings.",
                )
            for ex in excl_exts:
                ex_l = ex.lower().strip()
                sev = "HIGH" if ex_l.lstrip(".") in ("exe", "dll", "ps1", "bat", "vbs", "scr", "hta", "js", "sys", "*") else "MEDIUM"
                found_issue = True
                self.add_finding(
                    category="defender",
                    severity=sev,
                    title_ar="تم العثور على امتداد ملفات مستثنى من Defender",
                    title_en="Windows Defender extension exclusion configured",
                    detail_ar="استثناء امتدادات تنفيذية يسمح بتشغيل ملفات خبيثة دون فحصها.",
                    detail_en="Excluding executable extensions bypasses AV scanning.",
                    evidence=f"ExclusionExtension: {ex}",
                    recommendation_ar="احذف الاستثناء إن لم يكن معروفاً ومبرراً.",
                    recommendation_en="Remove this extension exclusion if not explicitly required.",
                )
            for pr in excl_procs:
                found_issue = True
                self.add_finding(
                    category="defender",
                    severity="MEDIUM",
                    title_ar="تم العثور على عملية مستثناة من Defender",
                    title_en="Windows Defender process exclusion configured",
                    detail_ar="تحقق من أن العملية المستثناة شرعية وموثوقة.",
                    detail_en="Verify that the excluded process is legitimate.",
                    evidence=f"ExclusionProcess: {pr}",
                    recommendation_ar="راجع الاستثناء من إعدادات Windows Security.",
                    recommendation_en="Review this process exclusion in Windows Security.",
                )
            for ipx in excl_ips:
                found_issue = True
                self.add_finding(
                    category="defender",
                    severity="MEDIUM",
                    title_ar="تم العثور على عنوان IP مستثنى من فحص الشبكة في Defender",
                    title_en="Windows Defender IP exclusion configured",
                    detail_ar="راجع عنوان IP المستثنى وتأكد من موثوقيته.",
                    detail_en="Verify the excluded IP address is trusted.",
                    evidence=f"ExclusionIpAddress: {ipx}",
                    recommendation_ar="احذفه من إعدادات Defender إن كان غير معروف.",
                    recommendation_en="Remove unknown IP exclusions.",
                )
        elif not self.admin:
            self.add_finding(
                category="defender",
                severity="INFO",
                title_ar="تعذّر التحقق من استثناءات Defender بدون صلاحيات المسؤول",
                title_en="Defender exclusions hidden without Administrator privileges",
                detail_ar="يُخفي ويندوز 11 قائمة الاستثناءات عن الحسابات غير المرتفعة لحماية الخصوصية والأمان.",
                detail_en="Windows 11 restricts reading Defender exclusions to Administrators.",
                evidence="Admin=False",
                recommendation_ar="أعد التشغيل كمسؤول لفحص استثناءات Defender بدقة.",
                recommendation_en="Re-run as Administrator to audit Defender exclusions.",
            )

        # Recent threat detections
        threats = as_list(data.get("Threats"))
        items += len(threats)
        for th in threats:
            if not isinstance(th, dict):
                continue
            status_id = th.get("CurrentThreatExecutionStatusID")
            resources = ", ".join(str(r) for r in as_list(th.get("Resources"))[:5])
            proc_name = str(th.get("ProcessName") or "")
            tname = str(th.get("ThreatName") or "")
            sev = "HIGH" if th.get("ActionSuccess") is False or status_id in (1, 2, 3) else "MEDIUM"
            found_issue = True
            self.add_finding(
                category="defender",
                severity=sev,
                title_ar=f"رصد تهديد في سجل Microsoft Defender{(': ' + tname) if tname else ''}",
                title_en=f"Threat detection recorded by Microsoft Defender{(': ' + tname) if tname else ''}",
                detail_ar="سجّل Defender تهديداً على الجهاز. يُنصح بمراجعة سجل الحماية للتأكد من إزالته بالكامل.",
                detail_en="Defender logged a threat detection. Verify remediation status in Protection History.",
                evidence=f"ThreatID={th.get('ThreatID')} | Name={tname} | ActionSuccess={th.get('ActionSuccess')} | Time={th.get('InitialDetectionTime')} | Process={proc_name} | Resources={resources}",
                recommendation_ar="افتح سجل الحماية في Windows Security ونفّذ فحص Microsoft Defender Offline Scan إن لم يكتمل التنظيف.",
                recommendation_en="Open Windows Security Protection History and run Defender Offline Scan if needed.",
            )

        if not data.get("HasStatus"):
            self.add_finding(
                category="defender",
                severity="INFO",
                title_ar="تعذر التحقق المباشر من حالة Microsoft Defender",
                title_en="Could not query Microsoft Defender status directly",
                detail_ar="لم تُرجِع أداة Get-MpComputerStatus بيانات (قد يكون ذلك بسبب تقييد صلاحيات CIM أو استخدام برنامج حماية آخر).",
                detail_en="Get-MpComputerStatus returned no data (restricted CIM/WMI context or alternative AV).",
                evidence=f"HasStatus=False, AvProducts={', '.join(third_party_av) or 'N/A'}",
                recommendation_ar="افتح تطبيق Windows Security يدوياً للتأكد من تفعيل الحماية الفورية وتشغيل السكربت كمسؤول.",
                recommendation_en="Verify Real-Time Protection manually in Windows Security and re-run as Administrator.",
            )
            return (
                "error",
                "تعذرت قراءة حالة Microsoft Defender — لا يمكن تأكيد حالة الحماية الفورية",
                "Unable to verify Microsoft Defender status",
                items,
            )
        if found_issue:
            return (
                "alert",
                f"توجد ملاحظات أو تهديدات في Defender ({len(threats)} كشف مسجّل)",
                f"Defender issues or detections found ({len(threats)} logged)",
                items,
            )
        if not self.admin:
            return (
                "warning",
                "حالة الحماية الأساسية تبدو سليمة (الاستثناءات تتطلب صلاحيات مسؤول)",
                "Basic protection looks OK (exclusions require Admin)",
                items,
            )
        return (
            "ok",
            "Microsoft Defender مفعّل ولا توجد استثناءات مشبوهة أو تهديدات مسجلة",
            "Microsoft Defender active with no suspicious exclusions or detections",
            items,
        )

    def check_firewall_and_hardening(self) -> Tuple[str, str, str, int]:
        items = 0
        alerts = 0
        ps_script = """
$fw = @()
try { $fw = @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name, Enabled) } catch {}
$winrm = $null
try { $winrm = Get-Service -Name WinRM -ErrorAction Stop | Select-Object Status, StartType } catch {}
[pscustomobject]@{
    Firewall = $fw
    WinRM = if ($winrm) { [pscustomobject]@{ Status = [string]$winrm.Status; StartType = [string]$winrm.StartType } } else { $null }
} | ConvertTo-Json -Depth 4 -Compress
"""
        ok, data, _ = run_powershell_json(ps_script, timeout=20)
        fw_checked = 0
        if ok and isinstance(data, dict):
            for prof in as_list(data.get("Firewall")):
                if not isinstance(prof, dict):
                    continue
                items += 1
                fw_checked += 1
                if prof.get("Enabled") is False or str(prof.get("Enabled")).lower() == "false":
                    alerts += 1
                    self.add_finding(
                        category="system",
                        severity="HIGH",
                        title_ar=f"جدار حماية ويندوز معطّل لملف: {prof.get('Name')}",
                        title_en=f"Windows Firewall disabled for profile: {prof.get('Name')}",
                        detail_ar="تعطيل جدار الحماية يزيد خطر الاتصالات غير المصرح بها والاختراق عبر الشبكة.",
                        detail_en="A disabled firewall profile exposes the device to network attacks.",
                        evidence=f"Profile={prof.get('Name')}, Enabled={prof.get('Enabled')}",
                        recommendation_ar="فعّل جدار حماية ويندوز من: أمان ويندوز > جدار الحماية وحماية الشبكة.",
                        recommendation_en="Re-enable the firewall profile in Windows Security.",
                    )
            winrm = data.get("WinRM")
            if isinstance(winrm, dict) and str(winrm.get("Status", "")).lower() == "running":
                items += 1
                self.add_finding(
                    category="system",
                    severity="LOW",
                    title_ar="خدمة الإدارة عن بُعد (WinRM) قيد التشغيل",
                    title_en="WinRM remote management service is running",
                    detail_ar="تُستخدم أحياناً لأغراض إدارية مشروعة، لكنها قد تُستغل إذا لم تكن مطلوبة.",
                    detail_en="WinRM is normally unnecessary on personal laptops.",
                    evidence=f"WinRM Status={winrm.get('Status')}, StartType={winrm.get('StartType')}",
                    recommendation_ar="إن لم تكن تستخدم إدارة عن بُعد، عطّل الخدمة أو تأكد من تقييدها بجدار الحماية.",
                    recommendation_en="Disable WinRM if remote management is not needed.",
                )

        # Fallback: read Windows Firewall profile states directly from Registry if CIM failed
        if fw_checked == 0 and winreg is not None:
            fw_base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
            for reg_sub, prof_name in (
                ("DomainProfile", "Domain"),
                ("StandardProfile", "Private"),
                ("PublicProfile", "Public"),
            ):
                fw_val = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, f"{fw_base}\\{reg_sub}", "EnableFirewall", winreg.KEY_WOW64_64KEY)
                if fw_val is not None:
                    items += 1
                    fw_checked += 1
                    if fw_val == 0:
                        alerts += 1
                        self.add_finding(
                            category="system",
                            severity="HIGH",
                            title_ar=f"جدار حماية ويندوز معطّل لملف: {prof_name}",
                            title_en=f"Windows Firewall disabled for profile: {prof_name}",
                            detail_ar="تعطيل جدار الحماية يزيد خطر الاتصالات غير المصرح بها والاختراق عبر الشبكة.",
                            detail_en="A disabled firewall profile exposes the device to network attacks.",
                            evidence=f"{reg_sub}\\EnableFirewall = 0",
                            recommendation_ar="فعّل جدار حماية ويندوز من: أمان ويندوز > جدار الحماية وحماية الشبكة.",
                            recommendation_en="Re-enable the firewall profile in Windows Security.",
                        )

        # Registry hardening checks
        if winreg is not None:
            # UAC
            uac_val = self._read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                "EnableLUA",
            )
            items += 1
            if uac_val == 0:
                alerts += 1
                self.add_finding(
                    category="system",
                    severity="HIGH",
                    title_ar="ميزة التحكم بحساب المستخدم (UAC) معطّلة",
                    title_en="User Account Control (UAC) is disabled",
                    detail_ar="تعطيل UAC يسمح لأي برنامج بتشغيل صلاحيات المسؤول بصمت.",
                    detail_en="Disabling UAC allows silent elevation to Administrator.",
                    evidence="HKLM\\...\\Policies\\System\\EnableLUA = 0",
                    recommendation_ar="أعد تفعيل UAC إلى المستوى الافتراضي من لوحة التحكم.",
                    recommendation_en="Re-enable UAC in Control Panel.",
                )

            # RDP
            rdp_val = self._read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Terminal Server",
                "fDenyTSConnections",
            )
            items += 1
            if rdp_val == 0:
                alerts += 1
                self.add_finding(
                    category="system",
                    severity="MEDIUM",
                    title_ar="سطح المكتب البعيد (RDP) مفعّل",
                    title_en="Remote Desktop (RDP) is enabled",
                    detail_ar="إذا لم تكن تستخدم RDP عن قصد، فإن تفعيله يفتح باب هجوم على الجهاز.",
                    detail_en="RDP should be disabled on personal laptops unless intentionally used.",
                    evidence="fDenyTSConnections = 0",
                    recommendation_ar="عطّله من: الإعدادات > النظام > سطح المكتب البعيد، أو فعّل NLA وكلمات مرور قوية.",
                    recommendation_en="Disable RDP in System Settings if unused.",
                )

            # Defender policies tampering
            pol_path = r"SOFTWARE\Policies\Microsoft\Windows Defender"
            for val_name, desc_ar in (
                ("DisableAntiSpyware", "سياسة تعطيل AntiSpyware في Defender"),
                ("DisableAntiVirus", "سياسة تعطيل AntiVirus في Defender"),
            ):
                val = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, pol_path, val_name)
                if val == 1:
                    alerts += 1
                    self.add_finding(
                        category="defender",
                        severity="HIGH",
                        title_ar=f"تم العثور على {desc_ar}",
                        title_en=f"Defender tampering policy found: {val_name}",
                        detail_ar="غالباً ما تضيف البرمجيات الخبيثة هذه القيمة لتعطيل Defender عبر سياسات النظام.",
                        detail_en="Malware often sets Group Policy keys to disable Defender.",
                        evidence=f"HKLM\\{pol_path}\\{val_name} = 1",
                        recommendation_ar="تحقق من هذه السياسة واحذفها إذا لم تكن مضبوطة من مؤسستك أو برنامج أمان شرعي.",
                        recommendation_en="Verify and remove unauthorized Defender policy overrides.",
                    )

            rt_pol = self._read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                pol_path + r"\Real-Time Protection",
                "DisableRealtimeMonitoring",
            )
            if rt_pol == 1:
                alerts += 1
                self.add_finding(
                    category="defender",
                    severity="HIGH",
                    title_ar="سياسة لتعطيل الحماية الفورية في Defender",
                    title_en="Policy disables Defender Real-Time Monitoring",
                    detail_ar="قيمة سياسة قد تمنع الحماية الفورية من العمل.",
                    detail_en="Registry policy forces real-time monitoring off.",
                    evidence=f"HKLM\\{pol_path}\\Real-Time Protection\\DisableRealtimeMonitoring = 1",
                    recommendation_ar="احذف القيمة بعد التأكد من عدم تبعية الجهاز لسياسة شركة أو مضاد فيروسات بديل.",
                    recommendation_en="Remove unauthorized policy override.",
                )

            # Proxy / PAC check (common spyware/adware hijack)
            inet_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            proxy_enabled = self._read_reg_value(winreg.HKEY_CURRENT_USER, inet_path, "ProxyEnable")
            proxy_server = self._read_reg_value(winreg.HKEY_CURRENT_USER, inet_path, "ProxyServer")
            auto_cfg = self._read_reg_value(winreg.HKEY_CURRENT_USER, inet_path, "AutoConfigURL")
            items += 1
            if proxy_enabled == 1 and proxy_server:
                alerts += 1
                self.add_finding(
                    category="network",
                    severity="MEDIUM",
                    title_ar="تم تفعيل خادم وكيل (Proxy) للإنترنت",
                    title_en="Windows HTTP Proxy is enabled",
                    detail_ar="قد يكون VPN/إعداد شركة شرعي، لكن بعض البرمجيات الخبيثة تفعّل Proxy لاعتراض بيانات التصفح.",
                    detail_en="Verify this proxy setting is intentional (e.g. VPN/corporate network).",
                    evidence=f"ProxyServer={proxy_server}",
                    recommendation_ar="تحقق من: الإعدادات > الشبكة والإنترنت > الوكيل (Proxy) وعطّله إذا لم تعرفه.",
                    recommendation_en="Inspect Settings > Network & Internet > Proxy.",
                )
            if auto_cfg:
                alerts += 1
                self.add_finding(
                    category="network",
                    severity="MEDIUM",
                    title_ar="تم ضبط رابط إعداد وكيل تلقائي (AutoConfigURL / PAC)",
                    title_en="Windows Proxy AutoConfigURL (PAC) is set",
                    detail_ar="ملفات PAC غير المعروفة قد تحوّل حركة الإنترنت عبر خادم خارجي.",
                    detail_en="Unknown PAC URLs can hijack web traffic.",
                    evidence=f"AutoConfigURL={auto_cfg}",
                    recommendation_ar="تحقق من مصدر الرابط وعطّله إن لم يكن من جهة عملك.",
                    recommendation_en="Remove AutoConfigURL if unrecognized.",
                )

        if alerts:
            return (
                "warning",
                f"تم رصد {alerts} ملاحظة في جدار الحماية أو إعدادات الأمان",
                f"{alerts} firewall/hardening notices detected",
                items,
            )
        return (
            "ok",
            "جدار الحماية و UAC وإعدادات السياسات الأساسية سليمة",
            "Firewall, UAC, and core policy settings look good",
            items,
        )

    def check_hosts_file(self) -> Tuple[str, str, str, int]:
        hosts_path = os.path.join(get_system_root(), "System32", "drivers", "etc", "hosts")
        if not os.path.isfile(hosts_path):
            return "warning", "ملف hosts غير موجود", "hosts file not found", 0
        try:
            with open(hosts_path, "rb") as fh:
                raw = fh.read(2 * 1024 * 1024)
            text = decode_hosts_bytes(raw)
        except OSError as exc:
            return "error", f"تعذرت قراءة ملف hosts: {exc}", f"Failed to read hosts: {exc}", 0

        sec_hits, other_hits = parse_hosts_content(text)
        total = len(sec_hits) + len(other_hits)
        for ip_s, domain in sec_hits:
            self.add_finding(
                category="hosts",
                severity="CRITICAL",
                title_ar=f"إعادة توجيه مشبوهة لنطاق أمني في ملف hosts: {domain}",
                title_en=f"Security domain redirected in hosts file: {domain}",
                detail_ar="تعدّل بعض الفيروسات ملف hosts لمنع الوصول إلى مواقع التحديثات ومكافحة الفيروسات.",
                detail_en="Malware modifies the hosts file to block AV/update sites.",
                evidence=f"{ip_s}  {domain} ({hosts_path})",
                recommendation_ar="افتح ملف hosts كمَسؤول وتحقق من السطر واحذفه إن لم تكن أضفته بنفسك.",
                recommendation_en="Inspect and clean unauthorized lines in the hosts file.",
            )
        if other_hits:
            preview = ", ".join(f"{ip}->{dom}" for ip, dom in other_hits[:12])
            if len(other_hits) > 12:
                preview += f" ... (+{len(other_hits) - 12})"
            self.add_finding(
                category="hosts",
                severity="LOW",
                title_ar=f"توجد {len(other_hits)} إدخالات مخصصة في ملف hosts",
                title_en=f"{len(other_hits)} custom entries found in hosts file",
                detail_ar="قد تكون من مطور ويب أو برنامج حجب إعلانات، لكن يُنصح بمراجعتها.",
                detail_en="Verify custom hosts entries are intentional.",
                evidence=preview,
                recommendation_ar="راجع محتوى ملف hosts وتأكد أن كل النطاقات معروفة لك.",
                recommendation_en="Review hosts file entries to ensure all are trusted.",
            )
        if sec_hits:
            return (
                "alert",
                f"تحذير: توجد {len(sec_hits)} إعادة توجيه لنطاقات أمنية في hosts",
                f"{len(sec_hits)} security-domain redirects found in hosts",
                total,
            )
        if other_hits:
            return (
                "warning",
                f"توجد {len(other_hits)} إدخالات مخصصة غير أمنية في ملف hosts",
                f"{len(other_hits)} non-default entries in hosts file",
                total,
            )
        return "ok", "ملف hosts نظيف ولا يحتوي على إعادة توجيه مشبوهة", "hosts file is clean", 1

    def check_processes(self) -> Tuple[str, str, str, int]:
        ps_script = """
$err = ''
$procs = @()
try {
    $raw = Get-CimInstance Win32_Process -ErrorAction Stop
    $procs = @($raw | ForEach-Object {
        $created = $null
        if ($_.CreationDate) {
            try { $created = $_.CreationDate.ToUniversalTime().ToString('o') } catch {}
        }
        [pscustomobject]@{
            ProcessId = [int]$_.ProcessId
            ParentProcessId = [int]$_.ParentProcessId
            Name = [string]$_.Name
            ExecutablePath = [string]$_.ExecutablePath
            CommandLine = [string]$_.CommandLine
            CreationDate = $created
        }
    })
} catch {
    $err = [string]$_.Exception.Message
}
[pscustomobject]@{
    Error = $err
    Processes = $procs
} | ConvertTo-Json -Depth 4 -Compress
"""
        ok, data, err = run_powershell_json(ps_script, timeout=40)
        used_fallback = False
        fallback_note = ""
        procs: List[Dict[str, Any]] = []
        if ok and isinstance(data, dict) and as_list(data.get("Processes")):
            procs = [p for p in as_list(data.get("Processes")) if isinstance(p, dict)]
        elif ok and isinstance(data, list) and data:
            # Compatibility if mocked directly as a list in unit tests
            procs = [p for p in data if isinstance(p, dict)]
        else:
            ps_err = (data.get("Error") if isinstance(data, dict) else "") or err
            # Fallback 1: Get-Process (no CIM required, though no CommandLine/PPID)
            fb_script = """
$p = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
    $ep = ''
    try { $ep = [string]$_.Path } catch {}
    $nm = [string]$_.ProcessName
    if ($nm -and -not $nm.ToLower().EndsWith('.exe')) { $nm = $nm + '.exe' }
    [pscustomobject]@{
        ProcessId = [int]$_.Id
        ParentProcessId = $null
        Name = $nm
        ExecutablePath = $ep
        CommandLine = ''
        CreationDate = $null
    }
})
@($p) | ConvertTo-Json -Depth 3 -Compress
"""
            fb_ok, fb_data, _ = run_powershell_json(fb_script, timeout=25)
            if fb_ok and as_list(fb_data):
                procs = [p for p in as_list(fb_data) if isinstance(p, dict)]
                used_fallback = True
                fallback_note = f"Get-Process fallback (no CommandLine/PPID; CIM error: {truncate_text(str(ps_err), 120)})"
            else:
                # Fallback 2: tasklist CSV
                tl_ok, tl_out, tl_err = run_native_cmd(["tasklist", "/FO", "CSV", "/NH"], timeout=20)
                if tl_ok:
                    procs = parse_tasklist_csv(tl_out)
                    used_fallback = True
                    fallback_note = f"tasklist fallback (names/PIDs only; CIM error: {truncate_text(str(ps_err), 120)})"
                else:
                    msg_err = ps_err or tl_err or "empty process list"
                    return (
                        "error",
                        f"تعذرت قراءة العمليات النشطة: {truncate_text(str(msg_err), 160)}",
                        f"Failed to query processes: {truncate_text(str(msg_err), 160)}",
                        0,
                    )

        if not procs:
            return (
                "error",
                "لم تُرجَع أي عمليات نشطة (قد يكون هناك تقييد صلاحيات)",
                "No running processes returned (likely restricted context)",
                0,
            )

        self._process_map = {}
        for p in procs:
            pid = p.get("ProcessId")
            if isinstance(pid, int):
                self._process_map[pid] = p

        # Collect non-standard exe paths for signature verification in a single batch
        paths_to_sig: List[str] = []
        for p in procs:
            pid = p.get("ProcessId")
            if pid == self._self_pid:
                continue
            name = str(p.get("Name") or "")
            exe = str(p.get("ExecutablePath") or "")
            if exe:
                norm = normalize_win_path(exe)
                if classify_high_risk_exec_dir(norm) or is_system_process_masquerade(name, norm):
                    paths_to_sig.append(norm)

        if paths_to_sig:
            self.check_signatures_batch(paths_to_sig)

        flagged = 0
        for p in procs:
            pid = p.get("ProcessId")
            ppid = p.get("ParentProcessId")
            if pid == self._self_pid:
                continue
            name = str(p.get("Name") or "")
            name_l = name.lower()
            exe = str(p.get("ExecutablePath") or "")
            norm_exe = normalize_win_path(exe) if exe else ""
            cmdline = str(p.get("CommandLine") or "")

            # Skip our own script invocation (e.g. py.exe launcher or direct python.exe)
            if name_l in ("python.exe", "pythonw.exe", "py.exe") and self._script_norm:
                cmd_norm_lower = cmdline.replace("/", "\\").lower()
                if self._script_norm.lower() in cmd_norm_lower:
                    continue
            if isinstance(ppid, int) and ppid == self._self_pid and name_l in ("powershell.exe", "pwsh.exe", "conhost.exe"):
                continue

            # 1) Critical system process masquerading
            if norm_exe and is_system_process_masquerade(name, norm_exe):
                sig_status, signer = self._sig_status_text(norm_exe)
                flagged += 1
                self.add_finding(
                    category="process",
                    severity="CRITICAL" if sig_status != "Valid" else "HIGH",
                    title_ar=f"عملية تنتحل اسم عملية نظام من مسار غير صحيح: {name}",
                    title_en=f"Possible system process masquerading: {name}",
                    detail_ar="تعمل هذه العملية باسم عملية حساسة في ويندوز لكن من خارج مجلد النظام الرسمي.",
                    detail_en="Critical Windows process name executing from an unexpected directory.",
                    evidence=f"PID={pid} | Path={exe} | Sig={sig_status} ({signer})",
                    recommendation_ar="افحص الملف فوراً على VirusTotal أو عبر Microsoft Defender Offline Scan ولا تحذف ملفات النظام الأصلية.",
                    recommendation_en="Verify the file hash and scan with Defender Offline Scan immediately.",
                    hash_path=norm_exe,
                )

            # 2) Bidi / double-extension filename tricks
            if name and detect_bidi_spoofing(name):
                flagged += 1
                self.add_finding(
                    category="process",
                    severity="HIGH",
                    title_ar=f"عملية تحتوي على محرف إخفاء/عكس اسم الملف (RLO): {name}",
                    title_en=f"Running process uses bidi-override filename spoofing: {name}",
                    detail_ar="تقنية خداع شائعة لإظهار الملف التنفيذي كأنه مستند أو صورة.",
                    detail_en="Bidi override characters are commonly used to spoof file extensions.",
                    evidence=f"PID={pid} | Path={exe}",
                    recommendation_ar="تحقق من الملف فوراً وافحصه بـ Defender.",
                    recommendation_en="Inspect and scan the executable immediately.",
                    hash_path=norm_exe or None,
                )
            dbl = detect_double_extension(name)
            if dbl:
                flagged += 1
                self.add_finding(
                    category="process",
                    severity="HIGH",
                    title_ar=f"عملية قيد التشغيل بامتداد مزدوج مضلل: {name}",
                    title_en=f"Running process with deceptive double extension: {name}",
                    detail_ar=f"الاسم يوحي بأنه {dbl[0]} لكنه في الحقيقة ملف تنفيذي ({dbl[1]}).",
                    detail_en=f"File masquerades as {dbl[0]} while being {dbl[1]}.",
                    evidence=f"PID={pid} | Path={exe}",
                    recommendation_ar="افحص الملف وأوقف العملية فقط بعد التأكد من أنها غير شرعية.",
                    recommendation_en="Verify and scan this file immediately.",
                    hash_path=norm_exe or None,
                )

            # 3) Running from high-risk writable dirs
            if norm_exe:
                risk_info = classify_high_risk_exec_dir(norm_exe)
                if risk_info:
                    risk_tier, risk_ar, risk_en = risk_info
                    sig_status, signer = self._sig_status_text(norm_exe)
                    # Signed installers/updaters in Temp/Downloads are common; keep severity calibrated!
                    if sig_status == "Valid":
                        sev = "LOW"
                    elif risk_tier in ("recycle", "public"):
                        sev = "HIGH"
                    else:
                        sev = "MEDIUM"
                    flagged += 1
                    self.add_finding(
                        category="process",
                        severity=sev,
                        title_ar=f"عملية قيد التشغيل من {risk_ar}: {name}",
                        title_en=f"Process running from risky location ({risk_en}): {name}",
                        detail_ar=f"حالة التوقيع الرقمي: {sig_status}. البرمجيات الخبيثة غالباً ما تعمل من المجلدات المؤقتة أو العامة.",
                        detail_en=f"Digital signature status: {sig_status}. Malware commonly executes from writable temp/public folders.",
                        evidence=f"PID={pid} | PPID={ppid} | Path={exe} | Sig={sig_status} | Signer={truncate_text(signer, 120)}",
                        recommendation_ar="إن كان الملف غير موقّع أو غير معروف لك (مثل مثبّت برنامج قمت بتنزيله)، افحص التجزئة (SHA-256) على VirusTotal.",
                        recommendation_en="If unsigned or unrecognized, check its SHA-256 hash on VirusTotal.",
                        hash_path=norm_exe,
                    )

            # 4) Office / PDF reader spawning shell or LOLBin
            parent = self._process_map.get(ppid) if isinstance(ppid, int) else None
            if parent:
                pname_l = str(parent.get("Name") or "").lower()
                if pname_l in OFFICE_PARENT_NAMES and name_l in SCRIPT_OR_SHELL_CHILDREN:
                    flagged += 1
                    self.add_finding(
                        category="process",
                        severity="HIGH",
                        title_ar=f"برنامج مستندات ({parent.get('Name')}) قام بتشغيل {name}",
                        title_en=f"Document app ({parent.get('Name')}) spawned {name}",
                        detail_ar="هذه العلاقة الأب/الابن مؤشر كلاسيكي على ماكرو خبيث أو استغلال مستند ملغم.",
                        detail_en="Office/PDF apps spawning shells or LOLBins strongly indicates a macro/exploit.",
                        evidence=f"Parent={parent.get('Name')} (PID {ppid}) -> Child={name} (PID {pid}) | Cmd={cmdline}",
                        recommendation_ar="راجع المستند الذي فتحته مؤخراً وأجرِ فحص Defender Offline Scan.",
                        recommendation_en="Inspect recently opened documents and run Defender Offline Scan.",
                    )

            # 5) Suspicious command-line patterns (especially on LOLBins or any process)
            if cmdline:
                # Skip inspecting our own inline PowerShell -EncodedCommand calls spawned by this scanner!
                is_child_of_self = isinstance(ppid, int) and ppid == self._self_pid
                if not is_child_of_self:
                    cmd_hits = match_suspicious_cmdline(cmdline)
                    for sev, reason_ar, reason_en in cmd_hits:
                        # Avoid flagging harmless python/editor command lines just containing text in paths
                        if name_l not in LOLBIN_NAMES and sev == "MEDIUM":
                            continue
                        flagged += 1
                        self.add_finding(
                            category="process",
                            severity=sev,
                            title_ar=f"سطر أوامر مشبوه ({name}): {reason_ar}",
                            title_en=f"Suspicious command line ({name}): {reason_en}",
                            detail_ar=reason_ar,
                            detail_en=reason_en,
                            evidence=f"PID={pid} | PPID={ppid} | Cmd={cmdline}",
                            recommendation_ar="تحقق من سبب تشغيل هذا الأمر والبرنامج الأب الذي أطلقه.",
                            recommendation_en="Investigate why this command ran and check its parent process.",
                            hash_path=norm_exe or None,
                        )

        if used_fallback:
            status = "alert" if flagged else "warning"
            summary_ar = f"تم فحص {len(procs)} عملية بالوضع الاحتياطي (بدون سطر الأوامر الكامل) — رُصدت {flagged} ملاحظة"
            summary_en = f"Scanned {len(procs)} processes (fallback mode: {fallback_note}) — {flagged} observation(s)"
        else:
            status = "alert" if flagged else "ok"
            summary_ar = (
                f"تم فحص {len(procs)} عملية — رُصدت {flagged} ملاحظة"
                if flagged
                else f"تم فحص {len(procs)} عملية — لا توجد مؤشرات مشبوهة واضحة"
            )
            summary_en = (
                f"Scanned {len(procs)} processes — {flagged} observation(s)"
                if flagged
                else f"Scanned {len(procs)} processes — clean"
            )
        return status, summary_ar, summary_en, len(procs)

    def check_network(self) -> Tuple[str, str, str, int]:
        ps_script = """
$err = ''
$conns = @()
try {
    $raw = Get-NetTCPConnection -ErrorAction Stop
    $conns = @($raw | Select-Object @{n='State';e={[string]$_.State}}, LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess)
} catch {
    $err = [string]$_.Exception.Message
}
[pscustomobject]@{
    Error = $err
    Connections = $conns
} | ConvertTo-Json -Depth 4 -Compress
"""
        ok, data, err = run_powershell_json(ps_script, timeout=30)
        used_fallback = False
        conns: List[Dict[str, Any]] = []
        if ok and isinstance(data, dict) and not data.get("Error") and as_list(data.get("Connections")):
            conns = [c for c in as_list(data.get("Connections")) if isinstance(c, dict)]
        elif ok and isinstance(data, list) and data:
            conns = [c for c in data if isinstance(c, dict)]
        else:
            ns_ok, ns_out, ns_err = run_native_cmd(["netstat", "-ano"], timeout=20)
            if ns_ok:
                conns = parse_netstat_output(ns_out)
                used_fallback = True
            else:
                ps_err = (data.get("Error") if isinstance(data, dict) else "") or err or ns_err
                return (
                    "error",
                    f"تعذرت قراءة اتصالات الشبكة: {truncate_text(str(ps_err), 160)}",
                    f"Failed to query TCP connections: {truncate_text(str(ps_err), 160)}",
                    0,
                )

        if not conns:
            return (
                "warning",
                "لم تُرصد أي اتصالات TCP (قد يكون الوصول للشبكة مقيّداً)",
                "No TCP connections returned",
                0,
            )
        flagged = 0
        seen_listen: Set[Tuple[int, int]] = set()
        seen_remote: Set[Tuple[int, str, int]] = set()

        for c in conns:
            state = c.get("State")
            laddr = str(c.get("LocalAddress") or "")
            lport = c.get("LocalPort")
            raddr = str(c.get("RemoteAddress") or "")
            rport = c.get("RemotePort")
            pid = c.get("OwningProcess")

            proc = self._process_map.get(pid) if isinstance(pid, int) else None
            pname = str(proc.get("Name") or f"PID:{pid}") if proc else f"PID:{pid}"
            pname_l = pname.lower()
            pexe = str(proc.get("ExecutablePath") or "") if proc else ""
            pnorm = normalize_win_path(pexe) if pexe else ""

            # Established outbound to public IP
            if is_tcp_state_established(state):
                if isinstance(rport, int) and is_public_ip(raddr):
                    key = (pid if isinstance(pid, int) else -1, raddr, rport)
                    if key in seen_remote:
                        continue
                    seen_remote.add(key)

                    if pname_l in LOLBIN_NAMES:
                        flagged += 1
                        self.add_finding(
                            category="network",
                            severity="HIGH",
                            title_ar=f"أداة نظام ({pname}) متصلة حالياً بعنوان إنترنت خارجي",
                            title_en=f"LOLBin ({pname}) connected to external public IP",
                            detail_ar="اتصال أدوات مثل PowerShell أو rundll32 أو mshta بالإنترنت قد يشير لتحميل برمجية أو قناة تحكم (C2).",
                            detail_en="System scripting/utility tools maintaining external connections can indicate C2 or payload download.",
                            evidence=f"{pname} (PID={pid}) -> {raddr}:{rport} | Path={pexe}",
                            recommendation_ar="تحقق من عنوان IP والعملية في Task Manager؛ إن لم تكن تعلم سبب الاتصال فافحص الجهاز فوراً.",
                            recommendation_en="Verify the remote IP and owning process command line immediately.",
                            hash_path=pnorm or None,
                        )
                    elif pnorm and is_in_high_risk_exec_dir(pnorm):
                        sig_status, _ = self._sig_status_text(pnorm)
                        sev = "HIGH" if sig_status != "Valid" else "MEDIUM"
                        flagged += 1
                        self.add_finding(
                            category="network",
                            severity=sev,
                            title_ar=f"عملية من مجلد خطر متصلة بالإنترنت: {pname}",
                            title_en=f"Process from risky directory connected externally: {pname}",
                            detail_ar=f"العملية تعمل من موقع مؤقت/عام وتجري اتصالاً خارجياً (التوقيع: {sig_status}).",
                            detail_en=f"Process in temp/public folder maintains an external connection (sig: {sig_status}).",
                            evidence=f"{pname} (PID={pid}) -> {raddr}:{rport} | Path={pexe}",
                            recommendation_ar="تحقق من الملف على VirusTotal وتحقق من البرنامج الأب الذي شغّله.",
                            recommendation_en="Check the executable hash on VirusTotal.",
                            hash_path=pnorm,
                        )
                    elif rport in SUSPICIOUS_PORTS:
                        flagged += 1
                        self.add_finding(
                            category="network",
                            severity="MEDIUM",
                            title_ar=f"اتصال خارجي عبر منفذ غير معتاد ({rport}) بواسطة {pname}",
                            title_en=f"Outbound connection on unusual port {rport} by {pname}",
                            detail_ar=SUSPICIOUS_PORTS[rport] + ". (تنبيه احتمالي فقط — قد تستخدم بعض البرامج المشروعة نفس المنفذ).",
                            detail_en=f"Port {rport} is frequently used by RAT/C2 tools (heuristic only).",
                            evidence=f"{pname} (PID={pid}) -> {raddr}:{rport} | Path={pexe}",
                            recommendation_ar="تحقق من هوية البرنامج المتصل ومن موثوقية عنوان IP البعيد.",
                            recommendation_en="Verify the process and remote IP address.",
                        )

            # Listening on non-loopback interfaces for sensitive remote-access / unusual ports
            if is_tcp_state_listen(state) and isinstance(lport, int):
                if is_non_loopback_bind(laddr) and lport in SENSITIVE_LISTENING_PORTS:
                    lkey = (pid if isinstance(pid, int) else -1, lport)
                    if lkey in seen_listen:
                        continue
                    seen_listen.add(lkey)
                    svc_tag, desc_ar = SENSITIVE_LISTENING_PORTS[lport]
                    sev = "MEDIUM" if lport in (23, 4444, 1337, 31337) else "LOW"
                    flagged += 1
                    self.add_finding(
                        category="network",
                        severity=sev,
                        title_ar=f"منفذ استماع حساس مفتوح على الشبكة: {lport} ({svc_tag})",
                        title_en=f"Sensitive listening port exposed on all interfaces: {lport} ({svc_tag})",
                        detail_ar=desc_ar,
                        detail_en=f"Port {lport} ({svc_tag}) is listening on {laddr}.",
                        evidence=f"Listen {laddr}:{lport} | Process={pname} (PID={pid}) | Path={pexe}",
                        recommendation_ar="إن لم تكن تستخدم هذه الخدمة، أغلقها أو امنعها عبر جدار حماية ويندوز.",
                        recommendation_en="Disable the service or restrict it via Windows Firewall if unneeded.",
                    )

        mode_ar = " (عبر netstat الاحتياطي)" if used_fallback else ""
        mode_en = " (via netstat fallback)" if used_fallback else ""
        status = "alert" if flagged else "ok"
        summary_ar = (
            f"تم فحص {len(conns)} اتصال/منفذ{mode_ar} — رُصدت {flagged} ملاحظة"
            if flagged
            else f"تم فحص {len(conns)} اتصال/منفذ{mode_ar} — لا توجد اتصالات مشبوهة واضحة"
        )
        summary_en = (
            f"Inspected {len(conns)} TCP entries{mode_en} — {flagged} observation(s)"
            if flagged
            else f"Inspected {len(conns)} TCP entries{mode_en} — clean"
        )
        return status, summary_ar, summary_en, len(conns)

    # -----------------------------------------------------------------------
    # Registry Helpers & Persistence Checks
    # -----------------------------------------------------------------------

    def _read_reg_value(self, hive: Any, subkey: str, value_name: str, view_flag: int = 0) -> Any:
        if winreg is None:
            return None
        access = winreg.KEY_READ | view_flag
        try:
            with winreg.OpenKey(hive, subkey, 0, access) as key:
                val, _ = winreg.QueryValueEx(key, value_name)
                return val
        except OSError:
            return None

    def _enum_reg_values(self, hive: Any, subkey: str, view_flag: int = 0) -> List[Tuple[str, Any]]:
        if winreg is None:
            return []
        out: List[Tuple[str, Any]] = []
        access = winreg.KEY_READ | view_flag
        try:
            with winreg.OpenKey(hive, subkey, 0, access) as key:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, idx)
                        out.append((name, val))
                        idx += 1
                    except OSError:
                        break
        except OSError:
            return []
        return out

    def check_persistence_registry(self) -> Tuple[str, str, str, int]:
        if winreg is None:
            return "skipped", "وحدة winreg غير متاحة على هذا النظام", "winreg unavailable", 0

        items = 0
        flagged = 0
        run_entries: List[Tuple[str, str, str, str]] = []  # (hive_label, subkey, name, cmd)
        candidate_sigs: List[str] = []

        run_keys = [
            ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0),
            ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", 0),
            ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", 0),
            ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", winreg.KEY_WOW64_64KEY),
            ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", winreg.KEY_WOW64_64KEY),
            ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", winreg.KEY_WOW64_64KEY),
            ("HKLM32", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", winreg.KEY_WOW64_32KEY),
            ("HKLM32", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", winreg.KEY_WOW64_32KEY),
        ]

        seen_entries: Set[Tuple[str, str, str]] = set()
        for hlabel, hive, subkey, vflag in run_keys:
            for name, val in self._enum_reg_values(hive, subkey, vflag):
                if not isinstance(val, str) or not val.strip():
                    continue
                ekey = (hlabel, name.lower(), val.strip().lower())
                if ekey in seen_entries:
                    continue
                seen_entries.add(ekey)
                items += 1
                run_entries.append((hlabel, subkey, name, val.strip()))
                exe = extract_executable_path(val.strip())
                if exe and os.path.isfile(exe):
                    if is_in_high_risk_exec_dir(exe) or "\\appdata\\" in exe.lower():
                        candidate_sigs.append(exe)

        if candidate_sigs:
            self.check_signatures_batch(candidate_sigs)

        for hlabel, subkey, name, cmd in run_entries:
            exe = extract_executable_path(cmd)
            exe_name = os.path.basename(exe).lower() if exe else ""
            cmd_hits = match_suspicious_cmdline(cmd)
            if cmd_hits:
                for sev, reason_ar, reason_en in cmd_hits:
                    flagged += 1
                    self.add_finding(
                        category="persistence",
                        severity=sev,
                        title_ar=f"إدخال تشغيل تلقائي مشبوه ({name}): {reason_ar}",
                        title_en=f"Suspicious Run key ({name}): {reason_en}",
                        detail_ar=f"عنصر في سجل التشغيل التلقائي ({hlabel}) يحتوي على أمر مشبوه.",
                        detail_en=f"Autorun registry value ({hlabel}) matches a suspicious pattern.",
                        evidence=f"{hlabel}\\{subkey}\\{name} = {cmd}",
                        recommendation_ar="راجع الإدخال عبر أداة Autoruns من Microsoft أو Registry Editor بعد أخذ نسخة احتياطية.",
                        recommendation_en="Inspect this entry with Microsoft Autoruns before modifying.",
                        hash_path=exe if exe and os.path.isfile(exe) else None,
                    )
                continue

            if exe:
                if detect_bidi_spoofing(cmd) or detect_double_extension(os.path.basename(exe)):
                    flagged += 1
                    self.add_finding(
                        category="persistence",
                        severity="HIGH",
                        title_ar=f"إدخال تشغيل تلقائي باسم ملف مموّه: {name}",
                        title_en=f"Suspicious disguised autorun filename: {name}",
                        detail_ar="تم رصد خداع امتداد أو محرف اتجاه نص في إدخال التشغيل التلقائي.",
                        detail_en="Extension spoofing or bidi override found in Run key.",
                        evidence=f"{hlabel}\\{subkey}\\{name} = {cmd}",
                        recommendation_ar="افحص الملف فوراً بـ Defender أو VirusTotal.",
                        recommendation_en="Scan the referenced file immediately.",
                        hash_path=exe if os.path.isfile(exe) else None,
                    )
                risk_info = classify_high_risk_exec_dir(exe)
                if risk_info:
                    _, risk_ar, risk_en = risk_info
                    sig_status, signer = self._sig_status_text(exe)
                    sev = "HIGH" if sig_status != "Valid" else "MEDIUM"
                    flagged += 1
                    self.add_finding(
                        category="persistence",
                        severity=sev,
                        title_ar=f"تشغيل تلقائي من {risk_ar}: {name}",
                        title_en=f"Autorun entry executing from {risk_en}: {name}",
                        detail_ar=f"حالة التوقيع: {sig_status}. وجود برنامج تشغيل تلقائي في مجلد مؤقت أو عام علامة مشبوهة شائعة.",
                        detail_en=f"Signature status: {sig_status}. Persistence in temp/public folders is suspicious.",
                        evidence=f"{hlabel}\\{subkey}\\{name} = {cmd} | Sig={sig_status} | Signer={truncate_text(signer, 100)}",
                        recommendation_ar="تحقق من مصدر البرنامج؛ إن لم تتعرف عليه عطّله من مدير المهام > تطبيقات بدء التشغيل وافحص الملف.",
                        recommendation_en="Verify the binary and disable unknown startup items.",
                        hash_path=exe if os.path.isfile(exe) else None,
                    )
                elif exe_name in LOLBIN_NAMES and exe_name not in ("rundll32.exe",):
                    flagged += 1
                    self.add_finding(
                        category="persistence",
                        severity="MEDIUM",
                        title_ar=f"تشغيل تلقائي يستدعي أداة نظام/سكربت ({exe_name}): {name}",
                        title_en=f"Autorun invokes LOLBin/script host ({exe_name}): {name}",
                        detail_ar="تستخدم البرمجيات الخبيثة أحياناً PowerShell أو cmd أو wscript لتحقيق الثبات عند التشغيل.",
                        detail_en="Verify why a script host is configured to run at startup.",
                        evidence=f"{hlabel}\\{subkey}\\{name} = {cmd}",
                        recommendation_ar="راجع الأمر الكامل للتأكد أنه يتبع برنامجاً موثوقاً.",
                        recommendation_en="Inspect the full command line carefully.",
                    )

        # Winlogon Shell & Userinit (HKLM & HKCU)
        winlogon_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
        shell_val = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, winlogon_key, "Shell", winreg.KEY_WOW64_64KEY)
        items += 1
        if isinstance(shell_val, str) and shell_val.strip().lower() != "explorer.exe":
            flagged += 1
            self.add_finding(
                category="persistence",
                severity="CRITICAL",
                title_ar="تعديل غير طبيعي على مفتاح Winlogon\\Shell",
                title_en="Modified Winlogon Shell value",
                detail_ar="القيمة الافتراضية هي explorer.exe فقط. تعديلها يُستخدم لتشغيل برمجيات خبيثة مع تسجيل الدخول.",
                detail_en="Default Shell is explorer.exe. Modifications indicate hijacking or persistence.",
                evidence=f"HKLM\\{winlogon_key}\\Shell = {shell_val}",
                recommendation_ar="تحقق فوراً من المسار المضاف ولا تعدّل القيمة دون التأكد (لئلا يتعطل سطح المكتب).",
                recommendation_en="Verify the modified Shell entry carefully.",
            )

        hkcu_shell = self._read_reg_value(winreg.HKEY_CURRENT_USER, winlogon_key, "Shell")
        items += 1
        if isinstance(hkcu_shell, str) and hkcu_shell.strip() and hkcu_shell.strip().lower() != "explorer.exe":
            flagged += 1
            self.add_finding(
                category="persistence",
                severity="HIGH",
                title_ar="تعديل غير طبيعي على مفتاح المستخدم HKCU\\Winlogon\\Shell",
                title_en="Modified HKCU Winlogon Shell value",
                detail_ar="يمكن للمستخدم (أو برمجية خبيثة بدون صلاحيات مسؤول) استغلال هذا المفتاح للتشغيل التلقائي.",
                detail_en="HKCU Winlogon Shell enables user-level persistence/hijacking.",
                evidence=f"HKCU\\{winlogon_key}\\Shell = {hkcu_shell}",
                recommendation_ar="تحقق فوراً من القيمة المضافة وأعدها للوضع الطبيعي بعد التأكد.",
                recommendation_en="Inspect and remove unauthorized HKCU Shell overrides.",
            )

        hkcu_win_key = r"Software\Microsoft\Windows NT\CurrentVersion\Windows"
        for val_name in ("Load", "Run"):
            wval = self._read_reg_value(winreg.HKEY_CURRENT_USER, hkcu_win_key, val_name)
            items += 1
            if isinstance(wval, str) and wval.strip():
                flagged += 1
                self.add_finding(
                    category="persistence",
                    severity="HIGH",
                    title_ar=f"قيمة تشغيل تلقائي غير معتادة في HKCU\\...\\Windows\\{val_name}",
                    title_en=f"Unusual HKCU Windows\\{val_name} autorun value",
                    detail_ar="هذا المفتاح القديم نادراً ما تستخدمه البرامج الحديثة لكنه يُستغل للثبات.",
                    detail_en="Legacy Windows\\Load and Run values are rarely used legitimately.",
                    evidence=f"HKCU\\{hkcu_win_key}\\{val_name} = {wval}",
                    recommendation_ar="تحقق من المسار المشار إليه وافحص الملف.",
                    recommendation_en="Verify and scan the referenced file.",
                )

        userinit_val = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, winlogon_key, "Userinit", winreg.KEY_WOW64_64KEY)
        items += 1
        if isinstance(userinit_val, str):
            norm_ui = userinit_val.strip().lower().rstrip(",")
            expected_ui = normalize_win_path(os.path.join(get_system_root(), "system32", "userinit.exe")).lower()
            if norm_ui.replace("/", "\\") != expected_ui:
                flagged += 1
                self.add_finding(
                    category="persistence",
                    severity="HIGH",
                    title_ar="تعديل غير طبيعي على مفتاح Winlogon\\Userinit",
                    title_en="Modified Winlogon Userinit value",
                    detail_ar="تُضاف أحياناً ملفات إضافية هنا لتعمل تلقائياً عند كل تسجيل دخول.",
                    detail_en="Unexpected Userinit value indicates logon persistence.",
                    evidence=f"HKLM\\{winlogon_key}\\Userinit = {userinit_val}",
                    recommendation_ar="راجع القيمة وقارنها بالافتراضية: C:\\Windows\\system32\\userinit.exe,",
                    recommendation_en="Compare with default C:\\Windows\\system32\\userinit.exe,",
                )

        # IFEO Debugger hijacks (including Sticky Keys backdoor!)
        ifeo_base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ifeo_base, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                idx = 0
                while True:
                    try:
                        subname = winreg.EnumKey(key, idx)
                        idx += 1
                    except OSError:
                        break
                    items += 1
                    dbg = self._read_reg_value(
                        winreg.HKEY_LOCAL_MACHINE,
                        f"{ifeo_base}\\{subname}",
                        "Debugger",
                        winreg.KEY_WOW64_64KEY,
                    )
                    if dbg:
                        sev = "CRITICAL" if subname.lower() in ACCESSIBILITY_HIJACK_TARGETS else "HIGH"
                        flagged += 1
                        self.add_finding(
                            category="persistence",
                            severity=sev,
                            title_ar=f"اختطاف تشغيل برنامج عبر IFEO Debugger: {subname}",
                            title_en=f"IFEO Debugger hijack on {subname}",
                            detail_ar="وجود قيمة Debugger يوجّه تشغيل البرنامج إلى برنامج آخر (تقنية باب خلفي شائعة خاصة مع sethc.exe و utilman.exe).",
                            detail_en="IFEO Debugger redirects execution of a binary (classic Sticky Keys backdoor if targeting accessibility tools).",
                            evidence=f"{ifeo_base}\\{subname}\\Debugger = {dbg}",
                            recommendation_ar="تحقق فوراً من القيمة؛ إن لم تكن تستخدم أداة تصحيح مطوّر معروفة فهذا مؤشر اختراق قوي.",
                            recommendation_en="Investigate immediately unless intentionally configured by a developer tool.",
                        )
        except OSError:
            pass

        # AppInit_DLLs
        for label, vflag in (("64-bit", winreg.KEY_WOW64_64KEY), ("32-bit", winreg.KEY_WOW64_32KEY)):
            win_nt = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
            load_flag = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, win_nt, "LoadAppInit_DLLs", vflag)
            dlls = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, win_nt, "AppInit_DLLs", vflag)
            items += 1
            if load_flag == 1 and isinstance(dlls, str) and dlls.strip():
                flagged += 1
                self.add_finding(
                    category="persistence",
                    severity="HIGH",
                    title_ar=f"تفعيل حقن مكتبات AppInit_DLLs ({label})",
                    title_en=f"AppInit_DLLs injection enabled ({label})",
                    detail_ar="يسمح بتحميل ملف DLL داخل معظم التطبيقات عند تشغيلها.",
                    detail_en="AppInit_DLLs injects DLLs into user-mode processes.",
                    evidence=f"LoadAppInit_DLLs=1 | AppInit_DLLs={dlls}",
                    recommendation_ar="تحقق من توقيع ملف الـ DLL ومصدره عبر VirusTotal.",
                    recommendation_en="Verify the DLL signature and hash on VirusTotal.",
                )

        # LSA Packages (ignore stock empty strings / literal '""' placeholders shipped in Windows 11)
        lsa_key = r"SYSTEM\CurrentControlSet\Control\Lsa"
        for pkg_val in ("Authentication Packages", "Notification Packages", "Security Packages"):
            vals = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, lsa_key, pkg_val, winreg.KEY_WOW64_64KEY)
            if isinstance(vals, list):
                items += len(vals)
                for entry in vals:
                    if not is_standard_lsa_package(str(entry)):
                        flagged += 1
                        self.add_finding(
                            category="persistence",
                            severity="MEDIUM",
                            title_ar=f"حزمة LSA غير قياسية في ({pkg_val}): {entry}",
                            title_en=f"Non-standard LSA package ({pkg_val}): {entry}",
                            detail_ar="قد تتبع برنامج حماية أو تسجيل دخول موحد، لكنها أحياناً تُستخدم لسرقة كلمات المرور.",
                            detail_en="Non-default LSA packages can be used for credential interception.",
                            evidence=f"HKLM\\{lsa_key}\\{pkg_val}: {entry}",
                            recommendation_ar="تحقق من اسم الحزمة والملف المرتبط بها في System32.",
                            recommendation_en="Verify the owning DLL in System32.",
                        )

        status = "alert" if flagged else "ok"
        summary_ar = (
            f"تم فحص {items} عنصر ثبات في الريجستري — رُصدت {flagged} ملاحظة"
            if flagged
            else f"تم فحص {items} عنصر ثبات في الريجستري — لا توجد إدخالات مشبوهة"
        )
        summary_en = (
            f"Checked {items} registry persistence items — {flagged} observation(s)"
            if flagged
            else f"Checked {items} registry persistence items — clean"
        )
        return status, summary_ar, summary_en, items

    def check_startup_folders(self) -> Tuple[str, str, str, int]:
        folders = []
        appdata = os.environ.get("APPDATA", "")
        progdata = os.environ.get("ProgramData", r"C:\ProgramData")
        if appdata:
            folders.append(os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
        if progdata:
            folders.append(os.path.join(progdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))

        files: List[str] = []
        lnk_files: List[str] = []
        for folder in folders:
            if not os.path.isdir(folder):
                continue
            try:
                for entry in os.scandir(folder):
                    if entry.is_file(follow_symlinks=False):
                        if entry.name.lower() == "desktop.ini":
                            continue
                        files.append(entry.path)
                        if entry.name.lower().endswith(".lnk"):
                            lnk_files.append(entry.path)
            except OSError:
                continue

        shortcuts = self.resolve_shortcuts_batch(lnk_files)
        flagged = 0
        for fpath in files:
            fname = os.path.basename(fpath)
            ext = os.path.splitext(fname)[1].lower()
            norm = normalize_win_path(fpath)

            if detect_bidi_spoofing(fname) or detect_double_extension(fname):
                flagged += 1
                self.add_finding(
                    category="persistence",
                    severity="HIGH",
                    title_ar=f"ملف مشبوه مموّه في مجلد بدء التشغيل: {fname}",
                    title_en=f"Spoofed file in Startup folder: {fname}",
                    detail_ar="اسم الملف يستخدم خداع امتداد مزدوج أو محرف اتجاه نص.",
                    detail_en="Double extension or bidi override found in Startup folder.",
                    evidence=fpath,
                    recommendation_ar="افحص الملف بـ Defender أو VirusTotal.",
                    recommendation_en="Scan this startup file immediately.",
                    hash_path=fpath,
                )
            elif ext in HIGH_RISK_DROP_EXTENSIONS or ext in SUSPICIOUS_SCRIPT_DROP_EXTENSIONS:
                flagged += 1
                self.add_finding(
                    category="persistence",
                    severity="HIGH" if ext in HIGH_RISK_DROP_EXTENSIONS else "MEDIUM",
                    title_ar=f"سكربت يعمل تلقائياً عند بدء التشغيل: {fname}",
                    title_en=f"Script in Startup folder: {fname}",
                    detail_ar="ملفات السكربت في مجلد Startup تعمل مع كل تسجيل دخول.",
                    detail_en="Script files in Startup execute automatically at logon.",
                    evidence=fpath,
                    recommendation_ar="افتح الملف بمحرر نصوص (لا تنقر عليه مرتين!) وتحقق من محتواه أو افحصه بـ Defender.",
                    recommendation_en="Inspect in Notepad (do not double-click) or scan with Defender.",
                    hash_path=fpath,
                )
            elif ext == ".lnk":
                info = shortcuts.get(norm)
                if info:
                    full_cmd = f"{info['target']} {info['args']}".strip()
                    target_norm = normalize_win_path(info["target"]) if info["target"] else ""
                    target_name = os.path.basename(target_norm).lower() if target_norm else ""
                    cmd_hits = match_suspicious_cmdline(full_cmd)
                    if cmd_hits:
                        flagged += 1
                        self.add_finding(
                            category="persistence",
                            severity=cmd_hits[0][0],
                            title_ar=f"اختصار بدء تشغيل مشبوه ({fname}): {cmd_hits[0][1]}",
                            title_en=f"Suspicious Startup shortcut ({fname}): {cmd_hits[0][2]}",
                            detail_ar="الاختصار يشير إلى أمر مشبوه يعمل عند كل تسجيل دخول.",
                            detail_en="Startup shortcut invokes a suspicious command.",
                            evidence=f"{fpath} -> {full_cmd}",
                            recommendation_ar="تحقق من الاختصار واحذفه إذا كان غير معروف.",
                            recommendation_en="Remove unknown suspicious startup shortcuts.",
                        )
                    elif target_norm and classify_high_risk_exec_dir(target_norm):
                        _, risk_ar, risk_en = classify_high_risk_exec_dir(target_norm)  # type: ignore[misc]
                        flagged += 1
                        self.add_finding(
                            category="persistence",
                            severity="MEDIUM",
                            title_ar=f"اختصار بدء تشغيل يشير لمجلد خطر ({risk_ar}): {fname}",
                            title_en=f"Startup shortcut points to risky directory ({risk_en}): {fname}",
                            detail_ar="الهدف موجود في مجلد قابل للكتابة مثل Temp أو Public.",
                            detail_en="Shortcut target lives in a temp/public folder.",
                            evidence=f"{fpath} -> {full_cmd}",
                            recommendation_ar="افحص الملف الهدف وتأكد من شرعيته.",
                            recommendation_en="Verify and scan the target file.",
                            hash_path=target_norm if os.path.isfile(target_norm) else None,
                        )
                    elif target_name in LOLBIN_NAMES:
                        flagged += 1
                        self.add_finding(
                            category="persistence",
                            severity="MEDIUM",
                            title_ar=f"اختصار بدء تشغيل يستدعي {target_name}: {fname}",
                            title_en=f"Startup shortcut launches {target_name}: {fname}",
                            detail_ar="تأكد من سبب استدعاء أداة النظام تلقائياً عند تسجيل الدخول.",
                            detail_en="Verify why this shortcut invokes a system utility.",
                            evidence=f"{fpath} -> {full_cmd}",
                            recommendation_ar="راجع الوسائط الكاملة للاختصار.",
                            recommendation_en="Review the full shortcut arguments.",
                        )

        status = "alert" if flagged else "ok"
        summary_ar = (
            f"تم فحص {len(files)} عنصر في مجلدات بدء التشغيل — رُصدت {flagged} ملاحظة"
            if flagged
            else f"تم فحص {len(files)} عنصر في مجلدات بدء التشغيل — سليمة"
        )
        summary_en = (
            f"Checked {len(files)} Startup items — {flagged} observation(s)"
            if flagged
            else f"Checked {len(files)} Startup items — clean"
        )
        return status, summary_ar, summary_en, len(files)

    def check_scheduled_tasks(self) -> Tuple[str, str, str, int]:
        ps_script = """
$err = ''
$out = @()
try {
    $tasks = Get-ScheduledTask -ErrorAction Stop
    foreach ($t in $tasks) {
        $acts = @()
        foreach ($a in $t.Actions) {
            if ($a.Execute -or $a.Arguments) {
                $acts += [pscustomobject]@{
                    Execute = [string]$a.Execute
                    Arguments = [string]$a.Arguments
                }
            }
        }
        $out += [pscustomobject]@{
            TaskPath = [string]$t.TaskPath
            TaskName = [string]$t.TaskName
            State = [string]$t.State
            Author = [string]$t.Author
            Actions = $acts
        }
    }
} catch {
    $err = [string]$_.Exception.Message
}
[pscustomobject]@{
    Error = $err
    Tasks = $out
} | ConvertTo-Json -Depth 4 -Compress
"""
        ok, data, err = run_powershell_json(ps_script, timeout=40)
        used_fallback = False
        tasks: List[Dict[str, Any]] = []
        if ok and isinstance(data, dict) and not data.get("Error") and as_list(data.get("Tasks")):
            tasks = [t for t in as_list(data.get("Tasks")) if isinstance(t, dict)]
        elif ok and isinstance(data, list) and data:
            tasks = [t for t in data if isinstance(t, dict)]
        else:
            st_ok, st_out, st_err = run_native_cmd(["schtasks", "/Query", "/FO", "CSV", "/V"], timeout=30)
            if st_ok:
                tasks = parse_schtasks_csv(st_out)
                used_fallback = True
            else:
                ps_err = (data.get("Error") if isinstance(data, dict) else "") or err or st_err
                return (
                    "error",
                    f"تعذرت قراءة المهام المجدولة: {truncate_text(str(ps_err), 160)}",
                    f"Failed to query scheduled tasks: {truncate_text(str(ps_err), 160)}",
                    0,
                )

        if not tasks:
            ps_err = (data.get("Error") if isinstance(data, dict) else "") or err
            if ps_err:
                return (
                    "error",
                    f"تعذرت قراءة المهام المجدولة: {truncate_text(str(ps_err), 160)}",
                    f"Failed to query scheduled tasks: {truncate_text(str(ps_err), 160)}",
                    0,
                )
            return "warning", "لم تُرجَع أي مهام مجدولة للتحقق منها", "No scheduled tasks returned", 0

        flagged = 0
        paths_to_sig: List[str] = []

        # Pre-collect suspicious task executables for signature batch check
        for t in tasks:
            for act in as_list(t.get("Actions")):
                if not isinstance(act, dict):
                    continue
                exe = extract_executable_path(str(act.get("Execute") or ""))
                if exe and os.path.isfile(exe) and classify_high_risk_exec_dir(exe):
                    paths_to_sig.append(exe)
        if paths_to_sig:
            self.check_signatures_batch(paths_to_sig)

        for t in tasks:
            tpath = str(t.get("TaskPath") or "")
            tname = str(t.get("TaskName") or "")
            tstate = str(t.get("State") or "")
            is_ms = tpath.lower().startswith("\\microsoft\\")
            state_disabled = tstate.lower() == "disabled"

            for act in as_list(t.get("Actions")):
                if not isinstance(act, dict):
                    continue
                exe_raw = str(act.get("Execute") or "")
                args_raw = str(act.get("Arguments") or "")
                full_cmd = f"{exe_raw} {args_raw}".strip()
                if not full_cmd:
                    continue
                exe = extract_executable_path(exe_raw)
                exe_name = os.path.basename(exe).lower() if exe else ""

                cmd_hits = match_suspicious_cmdline(full_cmd)
                if cmd_hits:
                    sev, reason_ar, reason_en = cmd_hits[0]
                    if state_disabled and sev == "HIGH":
                        sev = "MEDIUM"
                    flagged += 1
                    self.add_finding(
                        category="tasks",
                        severity=sev,
                        title_ar=f"مهمة مجدولة مشبوهة ({tname}): {reason_ar}",
                        title_en=f"Suspicious scheduled task ({tname}): {reason_en}",
                        detail_ar=f"المسار: {tpath} | الحالة: {tstate}",
                        detail_en=f"Path: {tpath} | State: {tstate}",
                        evidence=f"{tpath}{tname} [{tstate}] => {full_cmd}",
                        recommendation_ar="افحص المهمة في Task Scheduler وعطّلها/احذفها إن لم تتعرف عليها.",
                        recommendation_en="Inspect the task in Task Scheduler and disable if unknown.",
                        hash_path=exe if exe and os.path.isfile(exe) else None,
                    )
                    continue

                if exe and is_in_high_risk_exec_dir(exe):
                    sig_status, signer = self._sig_status_text(exe)
                    sev = "LOW" if (state_disabled or sig_status == "Valid") else "HIGH"
                    flagged += 1
                    self.add_finding(
                        category="tasks",
                        severity=sev,
                        title_ar=f"مهمة مجدولة تشغّل ملفاً من مجلد مؤقت/عام: {tname}",
                        title_en=f"Scheduled task executes from risky folder: {tname}",
                        detail_ar=f"حالة التوقيع: {sig_status} | حالة المهمة: {tstate}",
                        detail_en=f"Signature: {sig_status} | State: {tstate}",
                        evidence=f"{tpath}{tname} [{tstate}] => {full_cmd} | Signer={truncate_text(signer, 100)}",
                        recommendation_ar="راجع المهمة في Task Scheduler وافحص الملف على VirusTotal.",
                        recommendation_en="Review the task and verify the executable hash.",
                        hash_path=exe if os.path.isfile(exe) else None,
                    )
                elif not is_ms and not state_disabled and exe_name in LOLBIN_NAMES:
                    flagged += 1
                    self.add_finding(
                        category="tasks",
                        severity="MEDIUM",
                        title_ar=f"مهمة مجدولة خارجية تستدعي {exe_name}: {tname}",
                        title_en=f"Non-Microsoft scheduled task uses {exe_name}: {tname}",
                        detail_ar="تأكد أن هذه المهمة تتبع برنامجاً موثوقاً وليس وسيلة ثبات خفية.",
                        detail_en="Verify this task belongs to trusted software.",
                        evidence=f"{tpath}{tname} [{tstate}] => {full_cmd}",
                        recommendation_ar="راجع محتوى المهمة ومجلد السكربت في Task Scheduler.",
                        recommendation_en="Review task command line in Task Scheduler.",
                    )

        mode_ar = " (عبر schtasks الاحتياطي)" if used_fallback else ""
        mode_en = " (via schtasks fallback)" if used_fallback else ""
        status = "alert" if flagged else "ok"
        summary_ar = (
            f"تم فحص {len(tasks)} مهمة مجدولة{mode_ar} — رُصدت {flagged} ملاحظة"
            if flagged
            else f"تم فحص {len(tasks)} مهمة مجدولة{mode_ar} — لا توجد مهام مشبوهة"
        )
        summary_en = (
            f"Checked {len(tasks)} scheduled tasks{mode_en} — {flagged} observation(s)"
            if flagged
            else f"Checked {len(tasks)} scheduled tasks{mode_en} — clean"
        )
        return status, summary_ar, summary_en, len(tasks)

    def check_services(self) -> Tuple[str, str, str, int]:
        ps_script = """
$err = ''
$svcs = @()
try {
    $svcs = @(Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name, DisplayName, State, StartMode, PathName, StartName)
} catch {
    $err = [string]$_.Exception.Message
}
[pscustomobject]@{
    Error = $err
    Services = $svcs
} | ConvertTo-Json -Depth 4 -Compress
"""
        ok, data, err = run_powershell_json(ps_script, timeout=30)
        used_fallback = False
        svcs: List[Dict[str, Any]] = []
        if ok and isinstance(data, dict) and not data.get("Error") and as_list(data.get("Services")):
            svcs = [s for s in as_list(data.get("Services")) if isinstance(s, dict)]
        elif ok and isinstance(data, list) and data:
            svcs = [s for s in data if isinstance(s, dict)]
        elif winreg is not None:
            # Fast, reliable Registry fallback for services (no CIM required)
            svc_base = r"SYSTEM\CurrentControlSet\Services"
            start_map = {0: "Boot", 1: "System", 2: "Auto", 3: "Manual", 4: "Disabled"}
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, svc_base, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as root_key:
                    idx = 0
                    while True:
                        try:
                            sname = winreg.EnumKey(root_key, idx)
                            idx += 1
                        except OSError:
                            break
                        img = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, f"{svc_base}\\{sname}", "ImagePath", winreg.KEY_WOW64_64KEY)
                        if not isinstance(img, str) or not img.strip():
                            continue
                        svc_type = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, f"{svc_base}\\{sname}", "Type", winreg.KEY_WOW64_64KEY)
                        # Focus on Win32 services (0x10 / 0x20 / etc.); still skip bare drivers unless requested
                        if isinstance(svc_type, int) and svc_type in (1, 2):
                            continue
                        disp = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, f"{svc_base}\\{sname}", "DisplayName", winreg.KEY_WOW64_64KEY) or sname
                        st_code = self._read_reg_value(winreg.HKEY_LOCAL_MACHINE, f"{svc_base}\\{sname}", "Start", winreg.KEY_WOW64_64KEY)
                        svcs.append(
                            {
                                "Name": sname,
                                "DisplayName": str(disp),
                                "State": "Registry",
                                "StartMode": start_map.get(st_code, str(st_code)),
                                "PathName": img.strip(),
                                "StartName": "",
                            }
                        )
                if svcs:
                    used_fallback = True
            except OSError:
                pass

        if not svcs:
            ps_err = (data.get("Error") if isinstance(data, dict) else "") or err or "no services returned"
            return (
                "error",
                f"تعذرت قراءة خدمات النظام: {truncate_text(str(ps_err), 160)}",
                f"Failed to query services: {truncate_text(str(ps_err), 160)}",
                0,
            )

        sig_paths: List[str] = []
        for s in svcs:
            pn = str(s.get("PathName") or "")
            if not pn:
                continue
            exe = extract_executable_path(pn)
            if exe and classify_high_risk_exec_dir(exe) and os.path.isfile(exe):
                sig_paths.append(exe)

        if sig_paths:
            self.check_signatures_batch(sig_paths)

        flagged = 0
        unquoted_count = 0
        unquoted_examples: List[str] = []

        for s in svcs:
            name = str(s.get("Name") or "")
            disp = str(s.get("DisplayName") or "")
            state = str(s.get("State") or "")
            start_mode = str(s.get("StartMode") or "")
            pn = str(s.get("PathName") or "")
            if not pn:
                continue
            exe = extract_executable_path(pn)
            exe_name = os.path.basename(exe).lower() if exe else ""

            cmd_hits = match_suspicious_cmdline(pn)
            if cmd_hits:
                flagged += 1
                self.add_finding(
                    category="services",
                    severity=cmd_hits[0][0],
                    title_ar=f"خدمة ويندوز بأمر مشبوه ({name}): {cmd_hits[0][1]}",
                    title_en=f"Suspicious Windows service ({name}): {cmd_hits[0][2]}",
                    detail_ar=f"الاسم الظاهر: {disp} | الحالة: {state}",
                    detail_en=f"DisplayName: {disp} | State: {state}",
                    evidence=f"{name} [{state}/{start_mode}] => {pn}",
                    recommendation_ar="راجع الخدمة فوراً في services.msc وافحص الملف/الأمر المرتبط بها.",
                    recommendation_en="Inspect the service in services.msc immediately.",
                    hash_path=exe if exe and os.path.isfile(exe) else None,
                )
            elif exe and is_in_high_risk_exec_dir(exe):
                sig_status, signer = self._sig_status_text(exe)
                sev = "HIGH" if sig_status != "Valid" else "MEDIUM"
                flagged += 1
                self.add_finding(
                    category="services",
                    severity=sev,
                    title_ar=f"خدمة ويندوز تعمل من مجلد خطر: {name}",
                    title_en=f"Windows service binary in risky folder: {name}",
                    detail_ar=f"التوقيع: {sig_status} | الحالة: {state}",
                    detail_en=f"Signature: {sig_status} | State: {state}",
                    evidence=f"{name} ({disp}) [{state}/{start_mode}] => {pn} | Signer={truncate_text(signer, 100)}",
                    recommendation_ar="تحقق من هوية الخدمة وافحص ملفها على VirusTotal.",
                    recommendation_en="Verify the service executable on VirusTotal.",
                    hash_path=exe if os.path.isfile(exe) else None,
                )
            elif exe_name in ("cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe"):
                flagged += 1
                self.add_finding(
                    category="services",
                    severity="HIGH",
                    title_ar=f"خدمة ويندوز تشغّل غلاف أوامر/سكربت ({exe_name}): {name}",
                    title_en=f"Service invokes shell/script host ({exe_name}): {name}",
                    detail_ar="الخدمات الشرعية نادراً ما تستدعي cmd/powershell/mshta مباشرة.",
                    detail_en="Legitimate services rarely execute shell/script hosts directly.",
                    evidence=f"{name} ({disp}) [{state}/{start_mode}] => {pn}",
                    recommendation_ar="تحقق من الخدمة فوراً في services.msc.",
                    recommendation_en="Verify this service immediately.",
                )

            if has_unquoted_space_service_path(pn):
                unquoted_count += 1
                if len(unquoted_examples) < 5:
                    unquoted_examples.append(f"{name}: {pn}")

        if unquoted_count:
            flagged += 1
            self.add_finding(
                category="services",
                severity="LOW",
                title_ar=f"توجد {unquoted_count} خدمات بمسار غير محاط بعلامتي اقتباس (ملاحظة تحصين)",
                title_en=f"{unquoted_count} unquoted service paths found (hardening note)",
                detail_ar="هذا ليس فيروساً بذاته، لكنه ثغرة تصعيد صلاحيات محلية في بعض الإعدادات.",
                detail_en="Not malware itself; minor local privilege escalation hardening note.",
                evidence=" | ".join(unquoted_examples),
                recommendation_ar="تأكد من تحديث البرامج المثبتة وعدم منح صلاحيات كتابة لمجلدات Program Files.",
                recommendation_en="Keep software updated and avoid writable Program Files subfolders.",
            )

        mode_ar = " (عبر الريجستري الاحتياطي)" if used_fallback else ""
        mode_en = " (via Registry fallback)" if used_fallback else ""
        status = "alert" if flagged else "ok"
        summary_ar = (
            f"تم فحص {len(svcs)} خدمة{mode_ar} — رُصدت {flagged} ملاحظة"
            if flagged
            else f"تم فحص {len(svcs)} خدمة{mode_ar} — لا توجد خدمات مشبوهة"
        )
        summary_en = (
            f"Checked {len(svcs)} services{mode_en} — {flagged} observation(s)"
            if flagged
            else f"Checked {len(svcs)} services{mode_en} — clean"
        )
        return status, summary_ar, summary_en, len(svcs)

    def check_wmi_persistence(self) -> Tuple[str, str, str, int]:
        ps_script = """
$err = ''
$filters = @()
$cmdConsumers = @()
$scriptConsumers = @()
$bindings = @()
try {
    $filters = @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop | Select-Object Name, Query)
    $cmdConsumers = @(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction Stop | Select-Object Name, CommandLineTemplate, ExecutablePath)
    $scriptConsumers = @(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer -ErrorAction Stop | Select-Object Name, ScriptingEngine, ScriptText)
    $bindings = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop | Select-Object @{n='Filter';e={[string]$_.Filter}}, @{n='Consumer';e={[string]$_.Consumer}})
} catch {
    $err = [string]$_.Exception.Message
}
[pscustomobject]@{
    Error = $err
    Filters = $filters
    CommandLineConsumers = $cmdConsumers
    ActiveScriptConsumers = $scriptConsumers
    Bindings = $bindings
} | ConvertTo-Json -Depth 4 -Compress
"""
        ok, data, err = run_powershell_json(ps_script, timeout=25)
        if not ok or not isinstance(data, dict):
            return "error", f"تعذر فحص اشتراكات WMI: {err}", f"Failed to inspect WMI subscriptions: {err}", 0
        if data.get("Error"):
            wmi_err = truncate_text(str(data.get("Error")), 160)
            return "error", f"تعذر فحص اشتراكات WMI (مقيّد): {wmi_err}", f"WMI subscription query failed: {wmi_err}", 0

        filters = [f for f in as_list(data.get("Filters")) if isinstance(f, dict)]
        cmd_c = [c for c in as_list(data.get("CommandLineConsumers")) if isinstance(c, dict)]
        scr_c = [c for c in as_list(data.get("ActiveScriptConsumers")) if isinstance(c, dict)]
        bindings = [b for b in as_list(data.get("Bindings")) if isinstance(b, dict)]
        total = len(filters) + len(cmd_c) + len(scr_c) + len(bindings)
        flagged = 0

        for c in cmd_c:
            flagged += 1
            self.add_finding(
                category="wmi",
                severity="CRITICAL",
                title_ar=f"اشتراك WMI لتنفيذ أوامر (ثبات خفي محتمل): {c.get('Name')}",
                title_en=f"WMI CommandLineEventConsumer found: {c.get('Name')}",
                detail_ar="تُستخدم اشتراكات WMI أحياناً من قبل برمجيات خبيثة بدون ملفات (Fileless Malware) لتبقى نشطة بصمت.",
                detail_en="WMI CommandLineEventConsumers are commonly used for stealthy fileless persistence.",
                evidence=f"Name={c.get('Name')} | Exe={c.get('ExecutablePath')} | Cmd={c.get('CommandLineTemplate')}",
                recommendation_ar="تحقق فوراً من هذا الاشتراك عبر أداة Autoruns (تبويب WMI) وافحص الأمر.",
                recommendation_en="Inspect immediately in Microsoft Autoruns (WMI tab).",
            )

        for c in scr_c:
            flagged += 1
            self.add_finding(
                category="wmi",
                severity="CRITICAL",
                title_ar=f"اشتراك WMI لتنفيذ سكربت (ثبات خفي محتمل): {c.get('Name')}",
                title_en=f"WMI ActiveScriptEventConsumer found: {c.get('Name')}",
                detail_ar="نادر جداً على الأجهزة العادية، ويُعد مؤشراً قوياً على ثبات خفي لبرمجية خبيثة.",
                detail_en="ActiveScriptEventConsumers are rare on clean laptops and strongly suggest persistence.",
                evidence=f"Name={c.get('Name')} | Engine={c.get('ScriptingEngine')} | Script={truncate_text(str(c.get('ScriptText') or ''), 300)}",
                recommendation_ar="تحقق فوراً من الاشتراك عبر Autoruns وافحص الجهاز بـ Defender Offline Scan.",
                recommendation_en="Inspect via Autoruns and run Defender Offline Scan.",
            )

        for f in filters:
            fname = str(f.get("Name") or "")
            if fname.lower() == "scm event log filter":
                continue
            flagged += 1
            self.add_finding(
                category="wmi",
                severity="MEDIUM",
                title_ar=f"مرشّح حدث WMI غير قياسي: {fname}",
                title_en=f"Non-default WMI EventFilter: {fname}",
                detail_ar="هذا المرشّح ليس المرشّح الافتراضي في ويندوز.",
                detail_en="Non-default WMI filter in root\\subscription.",
                evidence=f"Name={fname} | Query={f.get('Query')}",
                recommendation_ar="تحقق من ارتباطه بأي برنامج شرعي عبر Autoruns.",
                recommendation_en="Verify via Microsoft Autoruns.",
            )

        if flagged:
            return "alert", f"تم رصد {flagged} اشتراك/مرشّح WMI غير معتاد", f"{flagged} unusual WMI subscriptions detected", total
        return "ok", "لا توجد اشتراكات WMI خبيثة (Fileless persistence)", "No suspicious WMI persistence found", total

    def check_accounts_and_events(self) -> Tuple[str, str, str, int]:
        items = 0
        flagged = 0

        # 1) Local users & Administrators group (using SID S-1-5-32-544 for localized Windows!)
        ps_accounts = """
$users = @()
$admins = @()
try {
    $users = @(Get-LocalUser -ErrorAction Stop | Select-Object Name, Enabled, PasswordRequired, Description, @{n='LastLogon';e={if($_.LastLogon){$_.LastLogon.ToUniversalTime().ToString('o')}else{''}}})
} catch {}
try {
    $grp = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
    $admins = @(Get-LocalGroupMember -Group $grp -ErrorAction Stop | Select-Object Name, ObjectClass, PrincipalSource)
} catch {}
[pscustomobject]@{
    Users = $users
    Admins = $admins
} | ConvertTo-Json -Depth 4 -Compress
"""
        ok, acc_data, _ = run_powershell_json(ps_accounts, timeout=25)
        if ok and isinstance(acc_data, dict):
            users = [u for u in as_list(acc_data.get("Users")) if isinstance(u, dict)]
            admins = [a for a in as_list(acc_data.get("Admins")) if isinstance(a, dict)]
            items += len(users) + len(admins)
            for u in users:
                uname = str(u.get("Name") or "")
                enabled = bool(u.get("Enabled"))
                if enabled and uname.endswith("$"):
                    flagged += 1
                    self.add_finding(
                        category="accounts",
                        severity="HIGH",
                        title_ar=f"حساب مستخدم محلي مخفي محتمل ينتهي بـ $: {uname}",
                        title_en=f"Hidden-style local user ending with '$': {uname}",
                        detail_ar="تستخدم بعض طرق الاختراق أسماء حسابات تنتهي بـ $ لإخفائها في شاشة الدخول.",
                        detail_en="Attackers sometimes create accounts ending in '$' to hide them.",
                        evidence=f"User={uname}, Enabled={enabled}, LastLogon={u.get('LastLogon')}",
                        recommendation_ar="تحقق من الحساب في (إدارة الكمبيوتر > المستخدمون والمجموعات المحلية) واحذفه إذا كان غير معروف.",
                        recommendation_en="Verify in Local Users and Groups and remove if unauthorized.",
                    )
                elif enabled and uname.lower() in ("guest", "ضيف") and u.get("Enabled"):
                    flagged += 1
                    self.add_finding(
                        category="accounts",
                        severity="HIGH",
                        title_ar=f"حساب الضيف ({uname}) مفعّل",
                        title_en=f"Guest account ({uname}) is enabled",
                        detail_ar="تفعيل حساب الضيف يشكّل مخاطرة أمنية غير ضرورية.",
                        detail_en="The Guest account should remain disabled.",
                        evidence=f"User={uname}, Enabled=True",
                        recommendation_ar="عطّل حساب الضيف فوراً من إعدادات الحسابات.",
                        recommendation_en="Disable the Guest account.",
                    )

            if admins:
                admin_names = ", ".join(str(a.get("Name") or "") for a in admins[:10])
                self.add_finding(
                    category="accounts",
                    severity="INFO",
                    title_ar=f"أعضاء مجموعة المسؤولين المحليين ({len(admins)})",
                    title_en=f"Local Administrators group members ({len(admins)})",
                    detail_ar="راجع الأسماء وتأكد من عدم وجود حساب غريب يملك صلاحيات مسؤول.",
                    detail_en="Verify that every member of Administrators is expected.",
                    evidence=admin_names,
                    recommendation_ar="أزل أي حساب غير معروف من مجموعة Administrators.",
                    recommendation_en="Remove any unrecognized Administrator accounts.",
                )

        if self.skip_events:
            return (
                "warning" if flagged else "ok",
                "تم فحص الحسابات المحلية (تم تخطي سجلات الأحداث بطلب المستخدم)",
                "Local accounts checked (event logs skipped by option)",
                items,
            )

        # 2) Event logs (System + PowerShell Operational + Security if Admin)
        # Note: Keyword matching for Event ID 4104 is intentionally performed in Python
        # (never embedded in PowerShell -EncodedCommand) to avoid false AV/AMSI triggers.
        ps_events = f"""
$start = (Get-Date).AddDays(-{self.days})
$res = [ordered]@{{
    SecurityAccessible = $false
    PsLogAccessible = $false
    FailedLogons = 0
    FailedLogonsCapped = $false
    LogClearedSec = @()
    NewUsers = @()
    AdminGroupChanges = @()
    NewTasks = @()
    LogClearedSys = @()
    NewServices = @()
    PsEvents = @()
}}
try {{
    $secTest = @(Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4625; StartTime=$start}} -MaxEvents 200 -ErrorAction Stop)
    $res.SecurityAccessible = $true
    $res.FailedLogons = $secTest.Count
    if ($secTest.Count -ge 200) {{ $res.FailedLogonsCapped = $true }}
}} catch {{
    if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') {{
        $res.SecurityAccessible = $true
    }}
}}
if ($res.SecurityAccessible) {{
    try {{
        $lc = @(Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=1102; StartTime=$start}} -MaxEvents 10 -ErrorAction Stop)
        $res.LogClearedSec = @($lc | ForEach-Object {{ $_.TimeCreated.ToUniversalTime().ToString('o') }})
    }} catch {{}}
    try {{
        $nu = @(Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4720; StartTime=$start}} -MaxEvents 20 -ErrorAction Stop)
        $res.NewUsers = @($nu | ForEach-Object {{
            $m = ([string]$_.Message) -replace '\\s+',' '
            [pscustomobject]@{{ Time = $_.TimeCreated.ToUniversalTime().ToString('o'); Msg = $m.Substring(0, [Math]::Min(200, $m.Length)) }}
        }})
    }} catch {{}}
    try {{
        $ag = @(Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4732; StartTime=$start}} -MaxEvents 25 -ErrorAction Stop)
        $res.AdminGroupChanges = @($ag | ForEach-Object {{
            $m = ([string]$_.Message) -replace '\\s+',' '
            if ($m -match 'S-1-5-32-544|Administrators') {{
                [pscustomobject]@{{ Time = $_.TimeCreated.ToUniversalTime().ToString('o'); Msg = $m.Substring(0, [Math]::Min(220, $m.Length)) }}
            }}
        }})
    }} catch {{}}
    try {{
        $nt = @(Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4698; StartTime=$start}} -MaxEvents 20 -ErrorAction Stop)
        $res.NewTasks = @($nt | ForEach-Object {{
            $m = ([string]$_.Message) -replace '\\s+',' '
            [pscustomobject]@{{ Time = $_.TimeCreated.ToUniversalTime().ToString('o'); Msg = $m.Substring(0, [Math]::Min(260, $m.Length)) }}
        }})
    }} catch {{}}
}}
try {{
    $lcs = @(Get-WinEvent -FilterHashtable @{{LogName='System'; Id=104; StartTime=$start}} -MaxEvents 10 -ErrorAction Stop)
    $res.LogClearedSys = @($lcs | ForEach-Object {{ $_.TimeCreated.ToUniversalTime().ToString('o') }})
}} catch {{}}
try {{
    $ns = @(Get-WinEvent -FilterHashtable @{{LogName='System'; Id=7045; StartTime=$start}} -MaxEvents 25 -ErrorAction Stop)
    $res.NewServices = @($ns | ForEach-Object {{
        $msg = ([string]$_.Message) -replace '\\s+',' '
        [pscustomobject]@{{ Time = $_.TimeCreated.ToUniversalTime().ToString('o'); Msg = $msg.Substring(0, [Math]::Min(260, $msg.Length)) }}
    }})
}} catch {{}}
try {{
    $psEv = @(Get-WinEvent -FilterHashtable @{{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=$start}} -MaxEvents 120 -ErrorAction Stop)
    $res.PsLogAccessible = $true
    $outPs = @()
    foreach ($ev in $psEv) {{
        $txt = [string]$ev.Message
        $outPs += [pscustomobject]@{{
            Time = $ev.TimeCreated.ToUniversalTime().ToString('o')
            Message = $txt.Substring(0, [Math]::Min(4000, $txt.Length))
        }}
    }}
    $res.PsEvents = $outPs
}} catch {{
    if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') {{
        $res.PsLogAccessible = $true
    }}
}}
$res | ConvertTo-Json -Depth 4 -Compress
"""
        ok_ev, ev_data, err_ev = run_powershell_json(ps_events, timeout=45)
        if not ok_ev or not isinstance(ev_data, dict):
            self.add_finding(
                category="events",
                severity="INFO",
                title_ar="تعذر قراءة سجلات أحداث ويندوز",
                title_en="Unable to query Windows Event Logs",
                detail_ar="حدث خطأ أثناء قراءة سجلات الأحداث. أعد التشغيل كمسؤول للحصول على فحص كامل.",
                detail_en="An error occurred while reading Windows Event Logs. Re-run as Administrator.",
                evidence=truncate_text(str(err_ev or "empty event log response"), 260),
                recommendation_ar="أعد تشغيل السكربت كمسؤول أو افحص Event Viewer يدوياً.",
                recommendation_en="Re-run as Administrator or inspect Event Viewer manually.",
            )
            return (
                "error",
                f"تعذرت قراءة سجلات الأحداث: {truncate_text(str(err_ev or 'no data'), 140)}",
                f"Failed to read event logs: {truncate_text(str(err_ev or 'no data'), 140)}",
                items,
            )

        if ok_ev and isinstance(ev_data, dict):
            sec_acc = bool(ev_data.get("SecurityAccessible"))
            items += 1
            if not sec_acc and not self.admin:
                self.add_finding(
                    category="events",
                    severity="INFO",
                    title_ar="تعذرت قراءة سجل الأمان (Security Event Log) بدون صلاحيات مسؤول",
                    title_en="Security Event Log requires Administrator privileges",
                    detail_ar="أحداث فشل تسجيل الدخول وإنشاء الحسابات ومسح السجل تتطلب تشغيل السكربت كمسؤول.",
                    detail_en="Events 4625/4720/4732/1102 require Administrator rights to inspect.",
                    evidence=f"Lookback={self.days} days",
                    recommendation_ar="أعد تشغيل السكربت كمسؤول لقراءة سجل الأمان.",
                    recommendation_en="Re-run as Administrator to audit Security Event Log.",
                )

            failed_logons = int(ev_data.get("FailedLogons") or 0)
            capped = bool(ev_data.get("FailedLogonsCapped"))
            if failed_logons >= 15:
                flagged += 1
                fl_txt = f"{failed_logons}+" if capped else str(failed_logons)
                self.add_finding(
                    category="events",
                    severity="MEDIUM",
                    title_ar=f"عدد مرتفع من محاولات تسجيل الدخول الفاشلة ({fl_txt}) خلال {self.days} أيام",
                    title_en=f"High number of failed logons ({fl_txt}) in last {self.days} days",
                    detail_ar="قد يشير إلى محاولات تخمين كلمة المرور (Brute Force) أو خدمة قديمة تستخدم كلمة مرور خاطئة.",
                    detail_en="May indicate brute-force attempts or misconfigured credentials.",
                    evidence=f"Event ID 4625 count={fl_txt} (last {self.days} days)",
                    recommendation_ar="راجع Event Viewer > Windows Logs > Security وتحقق من مصدر المحاولات.",
                    recommendation_en="Inspect Event ID 4625 details in Event Viewer.",
                )

            for t in as_list(ev_data.get("LogClearedSec")):
                flagged += 1
                self.add_finding(
                    category="events",
                    severity="HIGH",
                    title_ar="تم مسح سجل الأمان (Event ID 1102) مؤخراً",
                    title_en="Security Event Log was cleared (Event ID 1102)",
                    detail_ar="يمسح المهاجمون سجلات الأمان أحياناً لإخفاء آثارهم.",
                    detail_en="Attackers clear security logs to erase tracks.",
                    evidence=f"Cleared at: {t}",
                    recommendation_ar="تحقق من توقيت المسح وما إذا كنت قد مسحته يدوياً.",
                    recommendation_en="Verify whether this log clear was intentional.",
                )

            for t in as_list(ev_data.get("LogClearedSys")):
                flagged += 1
                self.add_finding(
                    category="events",
                    severity="MEDIUM",
                    title_ar="تم مسح سجل النظام (Event ID 104) مؤخراً",
                    title_en="System Event Log was cleared (Event ID 104)",
                    detail_ar="قد يكون أداة تنظيف نظام أو محاولة إخفاء آثار.",
                    detail_en="System log clearing may be suspicious if unexpected.",
                    evidence=f"Cleared at: {t}",
                    recommendation_ar="تحقق من سبب وتوقيت مسح السجل.",
                    recommendation_en="Check if any cleanup tool or admin cleared the log.",
                )

            for nu in as_list(ev_data.get("NewUsers")):
                if isinstance(nu, dict):
                    flagged += 1
                    self.add_finding(
                        category="events",
                        severity="MEDIUM",
                        title_ar="تم إنشاء حساب مستخدم جديد مؤخراً (Event ID 4720)",
                        title_en="New user account created recently (Event ID 4720)",
                        detail_ar="تأكد أن إنشاء هذا الحساب تم بعلمك.",
                        detail_en="Verify this account creation was authorized.",
                        evidence=f"Time={nu.get('Time')} | {nu.get('Msg')}",
                        recommendation_ar="راجع قائمة الحسابات المحلية في النظام.",
                        recommendation_en="Review local user accounts.",
                    )

            for ag in as_list(ev_data.get("AdminGroupChanges")):
                if isinstance(ag, dict):
                    flagged += 1
                    self.add_finding(
                        category="events",
                        severity="HIGH",
                        title_ar="تمت إضافة عضو إلى مجموعة المسؤولين المحليين (Event ID 4732)",
                        title_en="Member added to Administrators group (Event ID 4732)",
                        detail_ar="رفع صلاحيات مستخدم إلى مسؤول يستدعي التحقق الفوري إن لم يكن بعلمك.",
                        detail_en="Adding an account to Administrators grants full control.",
                        evidence=f"Time={ag.get('Time')} | {ag.get('Msg')}",
                        recommendation_ar="تحقق من أعضاء مجموعة Administrators فوراً.",
                        recommendation_en="Verify Administrators group membership immediately.",
                    )

            for nt in as_list(ev_data.get("NewTasks")):
                if isinstance(nt, dict):
                    msg = str(nt.get("Msg") or "")
                    if match_suspicious_cmdline(msg) or any(k in msg.lower() for k in ("\\temp\\", "\\users\\public\\", "powershell", "mshta", "rundll32")):
                        flagged += 1
                        self.add_finding(
                            category="events",
                            severity="HIGH",
                            title_ar="إنشاء مهمة مجدولة حديثة بمحتوى مشبوه (Event ID 4698)",
                            title_en="Recent scheduled task with suspicious content (Event ID 4698)",
                            detail_ar="راجع المهمة الجديدة في Task Scheduler.",
                            detail_en="Inspect the newly created task in Task Scheduler.",
                            evidence=f"Time={nt.get('Time')} | {msg}",
                            recommendation_ar="افحص المهمة وعطّلها إذا كانت غير معروفة.",
                            recommendation_en="Inspect and disable if unauthorized.",
                        )

            for ns in as_list(ev_data.get("NewServices")):
                if not isinstance(ns, dict):
                    continue
                msg = str(ns.get("Msg") or "")
                hits = match_suspicious_cmdline(msg)
                low_msg = msg.lower()
                if hits or any(k in low_msg for k in ("\\temp\\", "\\users\\public\\", "\\$recycle.bin\\", "powershell", "cmd.exe")):
                    flagged += 1
                    self.add_finding(
                        category="events",
                        severity="HIGH",
                        title_ar="تثبيت خدمة جديدة بمسار/أمر مشبوه مؤخراً (Event ID 7045)",
                        title_en="Suspicious new service installed recently (Event ID 7045)",
                        detail_ar="سجّل النظام تثبيت خدمة حديثة ذات مؤشر مشبوه.",
                        detail_en="Recent service installation matches suspicious path/command criteria.",
                        evidence=f"Time={ns.get('Time')} | {msg}",
                        recommendation_ar="تحقق من الخدمة فوراً في services.msc وسجل النظام.",
                        recommendation_en="Investigate this service immediately.",
                    )

            ps_events_raw = [e for e in as_list(ev_data.get("PsEvents")) if isinstance(e, dict)]
            items += len(ps_events_raw)
            ps_hits: List[Tuple[str, str, List[Tuple[str, str]]]] = []
            for ev in ps_events_raw:
                msg_raw = str(ev.get("Message") or "")
                # Skip our own read-only audit script blocks if logged
                if "Win11SecScannerReadOnlyAudit" in msg_raw and PS_JSON_SENTINEL in msg_raw:
                    continue
                hits = find_ps_scriptlog_hits(msg_raw)
                if hits:
                    clean = re.sub(r"\s+", " ", msg_raw).strip()
                    ps_hits.append((str(ev.get("Time") or ""), truncate_text(clean, 280), hits))

            if ps_hits:
                matched_reasons: Set[str] = set()
                for _, _, hits in ps_hits[:5]:
                    for ar_r, en_r in hits:
                        matched_reasons.add(self._msg(ar_r, en_r))
                ev_str = " || ".join(f"[{t}] {snip}" for t, snip, _ in ps_hits[:3])
                reason_note = (" — " + "، ".join(sorted(matched_reasons)[:4])) if matched_reasons else ""
                flagged += 1
                self.add_finding(
                    category="events",
                    severity="HIGH",
                    title_ar=f"تم رصد {len(ps_hits)} سجل PowerShell يحتوي على أنماط مشبوهة (4104){reason_note}",
                    title_en=f"{len(ps_hits)} PowerShell Script Block logs contain suspicious keywords (4104){reason_note}",
                    detail_ar="قد يشير إلى تنفيذ سكربتات تحميل/تشفير/تجاوز حماية. (راجع المقتطفات للتأكد أنها ليست أدوات تطوير أو إدارية شرعية).",
                    detail_en="May indicate malicious scripting; verify snippets against known admin/dev tools.",
                    evidence=ev_str,
                    recommendation_ar="راجع Event Viewer > Applications and Services Logs > Microsoft > Windows > PowerShell > Operational.",
                    recommendation_en="Inspect Event ID 4104 details in Event Viewer.",
                )

        ps_note_ar = " (تحذير: سجل PowerShell غير متاح)" if (ok_ev and isinstance(ev_data, dict) and not ev_data.get("PsLogAccessible", True)) else ""
        ps_note_en = " (warning: PowerShell log unavailable)" if (ok_ev and isinstance(ev_data, dict) and not ev_data.get("PsLogAccessible", True)) else ""
        status = "alert" if flagged else ("warning" if (not ok_ev or not (isinstance(ev_data, dict) and ev_data.get("SecurityAccessible"))) else "ok")
        summary_ar = (
            f"تم فحص الحسابات وسجل الأحداث (آخر {self.days} أيام){ps_note_ar} — رُصدت {flagged} ملاحظة"
            if flagged
            else f"تم فحص الحسابات وسجل الأحداث (آخر {self.days} أيام){ps_note_ar} — لا توجد مؤشرات مقلقة"
        )
        summary_en = (
            f"Checked accounts & events (last {self.days}d){ps_note_en} — {flagged} observation(s)"
            if flagged
            else f"Checked accounts & events (last {self.days}d){ps_note_en} — clean"
        )
        return status, summary_ar, summary_en, items

    def _walk_bounded(self, root: str, max_depth: int, max_files: int) -> List[Tuple[str, os.stat_result]]:
        """Safely walk directory up to max_depth and max_files without following symlinks."""
        results: List[Tuple[str, os.stat_result]] = []
        if not root or not os.path.isdir(root):
            return results
        root_abs = os.path.abspath(root)
        base_depth = root_abs.rstrip("\\/").count(os.sep)

        stack: List[str] = [root_abs]
        while stack and len(results) < max_files:
            current = stack.pop()
            cur_depth = current.rstrip("\\/").count(os.sep) - base_depth
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        if len(results) >= max_files:
                            break
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if cur_depth < max_depth:
                                    stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                results.append((entry.path, entry.stat(follow_symlinks=False)))
                        except OSError:
                            continue
            except OSError:
                continue
        return results

    def check_suspicious_files(self) -> Tuple[str, str, str, int]:
        if self.skip_files:
            return "skipped", "تم تخطي فحص الملفات بطلب المستخدم", "File scan skipped by option", 0

        targets: List[Tuple[str, int, str, str, bool]] = []  # (path, max_depth, label_ar, label_en, is_public_drop)
        userprofile = os.environ.get("USERPROFILE", "")
        localapp = os.environ.get("LOCALAPPDATA", "")
        sysdrive = os.environ.get("SystemDrive", "C:")
        temp_dir = os.environ.get("TEMP", "")
        if temp_dir:
            targets.append((temp_dir, 2, "مجلد Temp", "Temp folder", False))
        if localapp:
            targets.append((os.path.join(localapp, "Temp"), 2, "مجلد Local\\Temp", "Local\\Temp folder", False))
        if userprofile:
            targets.append((os.path.join(userprofile, "Downloads"), 2, "مجلد التنزيلات", "Downloads folder", False))
            targets.append((os.path.join(userprofile, "Desktop"), 0, "سطح المكتب", "Desktop", False))
        targets.append((os.path.join(sysdrive + "\\", "Users", "Public"), 2, "مجلد Users\\Public", "Users\\Public folder", True))
        targets.append((os.environ.get("ProgramData", r"C:\ProgramData"), 0, "جذر ProgramData", "ProgramData root", True))

        for extra in self.extra_scan_dirs:
            bname = os.path.basename(extra.rstrip("\\/")) or extra
            targets.append((extra, 5, f"مجلد مخصص ({bname})", f"Custom folder ({bname})", False))

        seen_roots: Set[str] = set()
        now_ts = time.time()
        recent_cutoff = now_ts - (30 * 86400)
        total_scanned = 0
        flagged = 0
        lnk_to_check: List[Tuple[str, str, str]] = []
        sig_candidates: List[str] = []
        risky_recent_drops: List[Tuple[str, str, str, str, float]] = []

        for root, depth, label_ar, label_en, is_public_drop in targets:
            norm_root = normalize_win_path(root)
            if not norm_root or norm_root in seen_roots or not os.path.isdir(root):
                continue
            seen_roots.add(norm_root)
            entries = self._walk_bounded(root, depth, self.max_files_per_dir)
            total_scanned += len(entries)

            for fpath, st in entries:
                fname = os.path.basename(fpath)
                norm_path = normalize_win_path(fpath)
                if norm_path == self._script_norm:
                    continue
                lower_path = norm_path.lower()
                ext = os.path.splitext(fname)[1].lower()

                # 1) Bidi spoofing character in filename
                if detect_bidi_spoofing(fname):
                    flagged += 1
                    self.add_finding(
                        category="files",
                        severity="HIGH",
                        title_ar=f"ملف يستخدم خداع عكس النص (RLO) في اسمه داخل {label_ar}",
                        title_en=f"File uses bidi-override filename spoofing in {label_en}",
                        detail_ar="تُستخدم هذه الحيلة لإخفاء الامتداد الحقيقي للملف التنفيذي وجعله يبدو كمستند أو صورة.",
                        detail_en="RLO/bidi characters disguise executable extensions as harmless documents.",
                        evidence=repr(fpath),
                        recommendation_ar="لا تفتح الملف! افحصه بـ Microsoft Defender أو ارفع تجزئته (SHA-256) يدوياً للتحقق في VirusTotal.",
                        recommendation_en="Do not open! Scan with Defender or look up its SHA-256 on VirusTotal.",
                        hash_path=fpath,
                    )

                # 2) Double extension trick
                dbl = detect_double_extension(fname)
                if dbl:
                    flagged += 1
                    self.add_finding(
                        category="files",
                        severity="HIGH",
                        title_ar=f"ملف بامتداد مزدوج مضلل ({dbl[0]}{dbl[1]}): {fname}",
                        title_en=f"File with deceptive double extension ({dbl[0]}{dbl[1]}): {fname}",
                        detail_ar=f"وُجد في {label_ar}. هذه الطريقة شائعة لخداع المستخدم لفتح ملف خبيث.",
                        detail_en=f"Found in {label_en}. Common malware masquerading technique.",
                        evidence=fpath,
                        recommendation_ar="لا تشغّل الملف وافحصه بـ Defender فوراً.",
                        recommendation_en="Do not execute; scan immediately with Defender.",
                        hash_path=fpath,
                    )

                # 3) Collect .lnk files for command-line inspection
                if ext == ".lnk" and len(lnk_to_check) < 100:
                    lnk_to_check.append((fpath, label_ar, label_en))

                # 4) High-risk drop extensions in Temp / Public / Downloads / ProgramData root
                if ext in HIGH_RISK_DROP_EXTENSIONS:
                    if is_public_drop or st.st_mtime >= recent_cutoff:
                        risky_recent_drops.append((fpath, label_ar, label_en, ext, st.st_mtime))
                        if ext == ".scr":
                            sig_candidates.append(fpath)
                elif ext in SUSPICIOUS_SCRIPT_DROP_EXTENSIONS and is_public_drop:
                    if all(skip not in lower_path for skip in ("\\node_modules\\", "\\.git\\", "\\site-packages\\", "\\windowspowershell\\")):
                        risky_recent_drops.append((fpath, label_ar, label_en, ext, st.st_mtime))

        if sig_candidates:
            self.check_signatures_batch(sig_candidates)

        for fpath, label_ar, label_en, ext, mtime in risky_recent_drops[:30]:
            sig_status = self._sig_status_text(normalize_win_path(fpath))[0] if ext == ".scr" else "N/A"
            if ext == ".scr" and sig_status == "Valid":
                continue
            mod_str = dt.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M")
            sev = "HIGH" if ext in (".scr", ".pif", ".hta", ".jse", ".vbe") else "MEDIUM"
            flagged += 1
            self.add_finding(
                category="files",
                severity=sev,
                title_ar=f"ملف سكربت/تنفيذي عالي الخطورة ({ext}) في {label_ar}",
                title_en=f"High-risk file type ({ext}) in {label_en}",
                detail_ar=f"آخر تعديل: {mod_str}. هذا النوع من الملفات يُستخدم بكثرة لإيصال البرمجيات الخبيثة.",
                detail_en=f"Modified: {mod_str}. Commonly used to drop or launch malware.",
                evidence=fpath,
                recommendation_ar="إذا لم تكن تتوقع وجود هذا الملف، لا تفتحه وافحصه عبر Defender أو VirusTotal.",
                recommendation_en="Do not run if unexpected; scan with Defender or check SHA-256 on VirusTotal.",
                hash_path=fpath,
            )

        if len(risky_recent_drops) > 30:
            self.add_finding(
                category="files",
                severity="INFO",
                title_ar=f"يوجد {len(risky_recent_drops) - 30} ملف إضافي عالي الخطورة لم يُعرض لتجنب الإطالة",
                title_en=f"{len(risky_recent_drops) - 30} additional high-risk file types omitted",
                detail_ar="يُنصح بإجراء فحص كامل باستخدام Microsoft Defender.",
                detail_en="Run a full Microsoft Defender scan for comprehensive coverage.",
                evidence=f"Total flagged drop-type files: {len(risky_recent_drops)}",
                recommendation_ar="استخدم الخيار --defender-scan full أو شغّل فحصاً كاملاً من أمان ويندوز.",
                recommendation_en="Run a full scan with Microsoft Defender.",
            )

        # Inspect collected .lnk files
        if lnk_to_check:
            resolved = self.resolve_shortcuts_batch([p for p, _, _ in lnk_to_check])
            for fpath, label_ar, label_en in lnk_to_check:
                info = resolved.get(normalize_win_path(fpath))
                if not info:
                    continue
                full_cmd = f"{info['target']} {info['args']}".strip()
                cmd_hits = match_suspicious_cmdline(full_cmd)
                if cmd_hits:
                    flagged += 1
                    self.add_finding(
                        category="files",
                        severity=cmd_hits[0][0],
                        title_ar=f"اختصار (.lnk) مشبوه في {label_ar}: {os.path.basename(fpath)}",
                        title_en=f"Suspicious .lnk shortcut in {label_en}: {os.path.basename(fpath)}",
                        detail_ar=cmd_hits[0][1],
                        detail_en=cmd_hits[0][2],
                        evidence=f"{fpath} -> {full_cmd}",
                        recommendation_ar="لا تنقر على هذا الاختصار! افحصه بـ Defender واحذفه إن كان غير معروف.",
                        recommendation_en="Do not click this shortcut; scan and remove if unrecognized.",
                    )

        status = "alert" if flagged else "ok"
        summary_ar = (
            f"تم فحص {total_scanned} ملف في المجلدات الحرجة — رُصدت {flagged} ملاحظة"
            if flagged
            else f"تم فحص {total_scanned} ملف في المجلدات الحرجة — لا توجد ملفات مموّهة أو مشبوهة"
        )
        summary_en = (
            f"Scanned {total_scanned} files — {flagged} observation(s)"
            if flagged
            else f"Scanned {total_scanned} files — clean"
        )
        return status, summary_ar, summary_en, total_scanned

    def check_browser_extensions(self) -> Tuple[str, str, str, int]:
        if self.skip_browsers:
            return "skipped", "تم تخطي فحص إضافات المتصفح بطلب المستخدم", "Browser scan skipped by option", 0

        local_app = os.environ.get("LOCALAPPDATA", "")
        if not local_app:
            return "skipped", "متغير LOCALAPPDATA غير متاح", "LOCALAPPDATA unavailable", 0

        browser_roots = [
            ("Chrome", os.path.join(local_app, "Google", "Chrome", "User Data")),
            ("Edge", os.path.join(local_app, "Microsoft", "Edge", "User Data")),
            ("Brave", os.path.join(local_app, "BraveSoftware", "Brave-Browser", "User Data")),
        ]
        risky_perms = {"proxy", "debugger", "nativeMessaging", "webRequestBlocking", "management"}
        total_ext = 0
        flagged = 0

        for bname, root in browser_roots:
            if not os.path.isdir(root):
                continue
            try:
                profiles = [
                    e.path for e in os.scandir(root)
                    if e.is_dir(follow_symlinks=False)
                    and (e.name == "Default" or e.name.startswith("Profile "))
                ]
            except OSError:
                continue
            for prof in profiles:
                ext_root = os.path.join(prof, "Extensions")
                if not os.path.isdir(ext_root):
                    continue
                try:
                    ext_dirs = [e for e in os.scandir(ext_root) if e.is_dir(follow_symlinks=False)]
                except OSError:
                    continue
                for ed in ext_dirs:
                    if ed.name.lower() == "temp":
                        continue
                    try:
                        vers = [v for v in os.scandir(ed.path) if v.is_dir(follow_symlinks=False)]
                    except OSError:
                        continue
                    if not vers:
                        continue
                    # Pick latest numeric version folder (handles 10.x > 9.x properly)
                    vers.sort(
                        key=lambda x: tuple(int(n) for n in re.findall(r"\d+", x.name)),
                        reverse=True,
                    )
                    manifest_path = os.path.join(vers[0].path, "manifest.json")
                    if not os.path.isfile(manifest_path):
                        continue
                    try:
                        with open(manifest_path, "r", encoding="utf-8-sig", errors="replace") as fh:
                            manifest = json.load(fh)
                    except (OSError, ValueError):
                        continue
                    if not isinstance(manifest, dict):
                        continue
                    total_ext += 1
                    ext_name = str(manifest.get("name") or ed.name)
                    if ext_name.startswith("__MSG_"):
                        ext_name = f"{ext_name} ({ed.name})"
                    perms = {str(x) for x in as_list(manifest.get("permissions")) if isinstance(x, str)}
                    host_perms = {str(x) for x in as_list(manifest.get("host_permissions")) if isinstance(x, str)}
                    all_hosts = ("<all_urls>" in perms) or ("<all_urls>" in host_perms) or any(
                        p in ("*://*/*", "http://*/*", "https://*/*") for p in (perms | host_perms)
                    )
                    hit_risky = sorted(perms & risky_perms)
                    self._browser_inventory.append(
                        {
                            "browser": bname,
                            "profile": os.path.basename(prof),
                            "id": ed.name,
                            "name": ext_name,
                            "version": str(manifest.get("version") or ""),
                            "risky_permissions": hit_risky,
                            "all_urls": all_hosts,
                        }
                    )
                    if all_hosts and len(hit_risky) >= 2:
                        flagged += 1
                        self.add_finding(
                            category="browser",
                            severity="LOW",
                            title_ar=f"إضافة متصفح ({bname}) بصلاحيات واسعة جداً: {ext_name}",
                            title_en=f"Browser extension ({bname}) has broad permissions: {ext_name}",
                            detail_ar="تجمع هذه الإضافة بين الوصول لجميع المواقع وصلاحيات حساسة مثل الوكيل أو المصحح. (قد تكون إضافة مشروعة لحجب الإعلانات أو الحماية — راجعها فقط).",
                            detail_en="Extension combines all-site access with sensitive permissions. Review if unrecognized.",
                            evidence=f"{bname} [{os.path.basename(prof)}] ID={ed.name} | Perms={', '.join(hit_risky)} + all_urls",
                            recommendation_ar="افتح صفحة إضافات المتصفح واحذف أي إضافة لا تعرفها أو لا تستخدمها.",
                            recommendation_en="Review installed extensions in browser settings and remove unknown ones.",
                        )

        status = "warning" if flagged else "ok"
        summary_ar = (
            f"تم فحص {total_ext} إضافة متصفح — {flagged} بصلاحيات واسعة للمراجعة"
            if flagged
            else f"تم فحص {total_ext} إضافة متصفح — لا توجد صلاحيات عالية الخطورة"
        )
        summary_en = (
            f"Reviewed {total_ext} browser extensions — {flagged} broad-permission note(s)"
            if flagged
            else f"Reviewed {total_ext} browser extensions — clean"
        )
        return status, summary_ar, summary_en, total_ext

    # -----------------------------------------------------------------------
    # Optional Active Microsoft Defender Scan
    # -----------------------------------------------------------------------

    def run_defender_scan(self, scan_type: str) -> None:
        """Optionally invoke Microsoft Defender QuickScan or FullScan (explicit user choice)."""
        if scan_type not in ("quick", "full"):
            return
        ps_type = "QuickScan" if scan_type == "quick" else "FullScan"
        self._print(
            self._color(
                self._msg(
                    f"\n[*] جارٍ تشغيل فحص Microsoft Defender ({ps_type}) ... قد يستغرق ذلك عدة دقائق.",
                    f"\n[*] Starting Microsoft Defender {ps_type} ... this may take several minutes.",
                ),
                ANSI_CYAN,
            )
        )
        ps_exe = get_powershell_exe()
        if not ps_exe:
            self._print(self._color("PowerShell غير متاح.", ANSI_RED))
            return
        timeout = 900 if scan_type == "quick" else 7200
        cmd = [ps_exe, "-NoProfile", "-NonInteractive", "-Command", f"Start-MpScan -ScanType {ps_type}"]
        try:
            proc = subprocess.run(cmd, timeout=timeout, check=False)
            if proc.returncode == 0:
                self._print(
                    self._color(
                        self._msg("[OK] اكتمل فحص Microsoft Defender بنجاح.", "[OK] Defender scan completed."),
                        ANSI_GREEN,
                    )
                )
            else:
                self._print(
                    self._color(
                        self._msg(
                            f"[WARN] انتهى فحص Defender برمز ({proc.returncode}). تحقق من Windows Security.",
                            f"[WARN] Defender scan exited with code {proc.returncode}. Check Windows Security.",
                        ),
                        ANSI_YELLOW,
                    )
                )
        except subprocess.TimeoutExpired:
            self._print(
                self._color(
                    self._msg("[WARN] تجاوز فحص Defender المهلة المحددة.", "[WARN] Defender scan timed out."),
                    ANSI_YELLOW,
                )
            )
        except OSError as exc:
            self._print(self._color(f"[ERR] {exc}", ANSI_RED))

    # -----------------------------------------------------------------------
    # Execution Orchestrator
    # -----------------------------------------------------------------------

    def run_all(self) -> Dict[str, Any]:
        header = self._msg(
            f"=== فاحص أمان واختراق ويندوز 11 (الإصدار {SCRIPT_VERSION}) ===",
            f"=== Windows 11 Security & Compromise Scanner (v{SCRIPT_VERSION}) ===",
        )
        self._print(self._color(header, ANSI_BOLD))
        self._print(
            self._msg(
                "وضع الفحص: للقراءة فقط (لا يحذف أو يعدّل أي ملف أو إعداد في جهازك).\n",
                "Mode: Read-only audit (no files, processes, or settings are modified).\n",
            )
        )

        self._run_check("system", "معلومات النظام والصلاحيات", "System info & privileges", self.check_system_info)
        self._run_check("defender", "فحص Microsoft Defender والاستثناءات والتهديدات", "Microsoft Defender status & exclusions", self.check_defender)
        self._run_check("hardening", "فحص جدار الحماية وإعدادات الحماية والوكيل", "Firewall, UAC, policies & proxy", self.check_firewall_and_hardening)
        self._run_check("hosts", "فحص ملف hosts", "hosts file integrity", self.check_hosts_file)
        self._run_check("processes", "فحص العمليات النشطة وأسطر الأوامر", "Running processes & command lines", self.check_processes)
        self._run_check("network", "فحص اتصالات الشبكة والمنافذ المفتوحة", "TCP connections & listening ports", self.check_network)
        self._run_check("registry", "فحص مفاتيح التشغيل التلقائي والاختطاف (Registry)", "Registry persistence & hijacks", self.check_persistence_registry)
        self._run_check("startup", "فحص مجلدات بدء التشغيل", "Startup folders", self.check_startup_folders)
        self._run_check("tasks", "فحص المهام المجدولة (Scheduled Tasks)", "Scheduled Tasks", self.check_scheduled_tasks)
        self._run_check("services", "فحص خدمات النظام (Services)", "Windows Services", self.check_services)
        self._run_check("wmi", "فحص اشتراكات WMI (الثبات الخفي)", "WMI Event Subscriptions", self.check_wmi_persistence)
        self._run_check("accounts_events", "فحص الحسابات المحلية وسجلات الأحداث", "Local accounts & Event Logs", self.check_accounts_and_events)
        self._run_check("files", "فحص الملفات المشبوهة والمموّهة", "Suspicious & spoofed files", self.check_suspicious_files)
        self._run_check("browsers", "فحص صلاحيات إضافات المتصفح", "Browser extension permissions", self.check_browser_extensions)

        # Sort findings by severity descending
        self.findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 0), reverse=True)
        return self.build_report_dict()

    def build_report_dict(self) -> Dict[str, Any]:
        score, verdict_ar, verdict_en = compute_risk_score(self.findings)
        counts: Dict[str, int] = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return {
            "scanner_version": SCRIPT_VERSION,
            "generated_at": dt.datetime.now().astimezone().isoformat(),
            "started_at": self.started_at.isoformat(),
            "is_admin": self.admin,
            "system": self.os_info,
            "risk_score": score,
            "verdict_ar": verdict_ar,
            "verdict_en": verdict_en,
            "severity_counts": counts,
            "checks": [asdict(c) for c in self.checks],
            "findings": [asdict(f) for f in self.findings],
            "browser_extensions_count": len(self._browser_inventory),
            "disclaimer_ar": (
                "هذا التقرير ناتج عن فحص استدلالي (Heuristic) للقراءة فقط، وقد تظهر فيه ملاحظات لمستويات عالية الصلاحية "
                "أو أدوات إدارية مشروعة (إيجابيات كاذبة). تحقّق دائماً قبل حذف أي ملف، ولا يُغني السكربت عن فحص "
                "Microsoft Defender Offline Scan أو أداة متخصصة مثل Malwarebytes."
            ),
            "disclaimer_en": (
                "Heuristic read-only audit results may include false positives for legitimate admin/dev tools. "
                "Always verify before deleting files. Complement this report with Microsoft Defender Offline Scan."
            ),
        }

    # -----------------------------------------------------------------------
    # Report Writers (JSON + Offline Self-Contained RTL HTML)
    # -----------------------------------------------------------------------

    def save_reports(self, output_dir: str) -> Tuple[str, str]:
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        json_file = out_path / f"win11_security_report_{ts}.json"
        html_file = out_path / f"win11_security_report_{ts}.html"

        report = self.build_report_dict()
        with open(json_file, "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)

        html_content = render_html_report(report, lang=self.lang)
        with open(html_file, "w", encoding="utf-8") as fh:
            fh.write(html_content)

        return str(json_file), str(html_file)

    def print_summary(self, json_path: str, html_path: str) -> None:
        report = self.build_report_dict()
        score = report["risk_score"]
        counts = report["severity_counts"]
        verdict = report["verdict_ar"] if self.lang == "ar" else report["verdict_en"]
        score_color = ANSI_GREEN if score < 25 else (ANSI_YELLOW if score < 60 else ANSI_RED)

        self._print("\n" + "=" * 68)
        self._print(self._color(self._msg("ملخص نتيجة الفحص الأمني", "Security Scan Summary"), ANSI_BOLD))
        self._print(self._color(f"{self._msg('درجة الخطر التقديرية', 'Estimated Risk Score')}: {score}/100 — {verdict}", score_color))
        self._print(
            self._msg(
                f"حرج: {counts['CRITICAL']} | مرتفع: {counts['HIGH']} | متوسط: {counts['MEDIUM']} | منخفض: {counts['LOW']} | معلومات: {counts['INFO']}",
                f"CRITICAL: {counts['CRITICAL']} | HIGH: {counts['HIGH']} | MEDIUM: {counts['MEDIUM']} | LOW: {counts['LOW']} | INFO: {counts['INFO']}",
            )
        )

        # Print warning if any check could not complete
        err_checks = [c for c in self.checks if c.status == "error"]
        if err_checks:
            names = ", ".join(self._msg(c.name_ar, c.name_en) for c in err_checks)
            self._print(
                self._color(
                    self._msg(
                        f"تنبيه: لم يكتمل ({len(err_checks)}) فحص: {names} — أعد التشغيل كمسؤول (Run as administrator) لنتائج كاملة.",
                        f"Warning: {len(err_checks)} check(s) could not complete: {names} — re-run as Administrator for full coverage.",
                    ),
                    ANSI_YELLOW,
                )
            )

        # Print top HIGH/CRITICAL findings in console
        important = [f for f in self.findings if f.severity in ("CRITICAL", "HIGH")][:10]
        if important:
            self._print("\n" + self._color(self._msg("أهم النتائج التي تستحق المراجعة الفورية:", "Top findings to review immediately:"), ANSI_BOLD))
            for f in important:
                sev_label = SEVERITY_LABELS_AR[f.severity] if self.lang == "ar" else f.severity
                col = SEVERITY_COLORS_ANSI.get(f.severity, "")
                self._print(f"  {self._color(f'[{sev_label}]', col)} {self._msg(f.title_ar, f.title_en)}")
                self._print(f"      {truncate_text(f.evidence, 180)}")

        self._print("\n" + self._msg("تم حفظ التقارير في:", "Reports saved to:"))
        self._print(f"  HTML: {html_path}")
        self._print(f"  JSON: {json_path}")
        self._print("=" * 68)


# ---------------------------------------------------------------------------
# Offline Self-Contained HTML Report Renderer (All Dynamic Values Escaped!)
# ---------------------------------------------------------------------------

def render_html_report(report: Dict[str, Any], lang: str = "ar") -> str:
    is_ar = lang != "en"
    dir_attr = "rtl" if is_ar else "ltr"
    lang_attr = "ar" if is_ar else "en"
    e = lambda v: html.escape(str(v or ""), quote=True)

    score = int(report.get("risk_score", 0))
    if score >= 60:
        score_cls = "sev-high"
    elif score >= 28:
        score_cls = "sev-medium"
    elif score > 0:
        score_cls = "sev-low"
    else:
        score_cls = "sev-ok"

    counts = report.get("severity_counts", {})
    sys_info = report.get("system", {})
    verdict = report.get("verdict_ar") if is_ar else report.get("verdict_en")
    disclaimer = report.get("disclaimer_ar") if is_ar else report.get("disclaimer_en")

    checks_rows = []
    status_badges = {
        "ok": ("سليم", "OK", "badge-ok"),
        "warning": ("تحذير", "WARN", "badge-warn"),
        "alert": ("ملاحظات", "ALERT", "badge-alert"),
        "skipped": ("تم التخطي", "SKIP", "badge-skip"),
        "error": ("خطأ", "ERR", "badge-alert"),
    }
    for c in report.get("checks", []):
        b_ar, b_en, b_cls = status_badges.get(c.get("status", ""), ("..", "..", "badge-skip"))
        checks_rows.append(
            f"<tr>"
            f"<td>{e(c.get('name_ar') if is_ar else c.get('name_en'))}</td>"
            f"<td><span class='badge {b_cls}'>{e(b_ar if is_ar else b_en)}</span></td>"
            f"<td>{e(c.get('summary_ar') if is_ar else c.get('summary_en'))}</td>"
            f"<td>{e(c.get('items_checked'))}</td>"
            f"<td>{e(c.get('duration_sec'))}s</td>"
            f"</tr>"
        )

    finding_cards = []
    for f in report.get("findings", []):
        sev = str(f.get("severity", "INFO")).upper()
        sev_label = SEVERITY_LABELS_AR.get(sev, sev) if is_ar else sev
        title = f.get("title_ar") if is_ar else f.get("title_en")
        detail = f.get("detail_ar") if is_ar else f.get("detail_en")
        rec = f.get("recommendation_ar") if is_ar else f.get("recommendation_en")
        sha = f.get("sha256")
        vt_url = f.get("virustotal_url")
        hash_html = ""
        if sha:
            vt_link = ""
            if vt_url and str(vt_url).startswith("https://www.virustotal.com/gui/file/"):
                vt_label = "التحقق في VirusTotal (يدوي)" if is_ar else "Lookup on VirusTotal"
                vt_link = f" <a class='vt-link' href='{e(vt_url)}' target='_blank' rel='noopener noreferrer'>{e(vt_label)}</a>"
            hash_html = f"<div class='meta-line'><strong>SHA-256:</strong> <code>{e(sha)}</code>{vt_link}</div>"
        finding_cards.append(
            f"<div class='finding sev-{e(sev.lower())}' data-sev='{e(sev)}'>"
            f"  <div class='finding-head'>"
            f"    <span class='badge badge-{e(sev.lower())}'>{e(sev_label)}</span>"
            f"    <span class='cat'>{e(f.get('category'))}</span>"
            f"    <h3>{e(title)}</h3>"
            f"  </div>"
            f"  <p>{e(detail)}</p>"
            f"  <pre class='evidence'>{e(f.get('evidence'))}</pre>"
            f"  {hash_html}"
            f"  <div class='rec'><strong>{'التوصية:' if is_ar else 'Recommendation:'}</strong> {e(rec)}</div>"
            f"</div>"
        )

    if not finding_cards:
        empty_msg = "لم تُسجّل أي ملاحظات أو مؤشرات اختراق في هذا الفحص." if is_ar else "No findings recorded."
        finding_cards.append(f"<div class='empty-state'>{e(empty_msg)}</div>")

    title_txt = "تقرير فحص أمان ويندوز 11" if is_ar else "Windows 11 Security Scan Report"
    filter_all = "الكل" if is_ar else "All"
    admin_label = "صلاحيات مسؤول: " if is_ar else "Admin: "
    admin_val = ("نعم" if report.get("is_admin") else "لا") if is_ar else ("Yes" if report.get("is_admin") else "No")

    return f"""<!DOCTYPE html>
<html lang="{lang_attr}" dir="{dir_attr}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title_txt)}</title>
<style>
  :root {{
    --bg: #0f172a;
    --card: #1e293b;
    --card-2: #162032;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --border: #334155;
    --crit: #ef4444;
    --high: #f97316;
    --med: #eab308;
    --low: #38bdf8;
    --info: #94a3b8;
    --ok: #22c55e;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    font-family: "Segoe UI", Tahoma, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.6;
  }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  header {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 22px 26px;
    margin-bottom: 20px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
  }}
  h1 {{ margin: 0 0 6px; font-size: 1.5rem; }}
  .subtitle {{ color: var(--muted); font-size: 0.92rem; }}
  .score-box {{
    text-align: center;
    padding: 12px 22px;
    border-radius: 12px;
    background: var(--card-2);
    border: 2px solid var(--border);
    min-width: 140px;
  }}
  .score-box.sev-high {{ border-color: var(--crit); }}
  .score-box.sev-medium {{ border-color: var(--med); }}
  .score-box.sev-low {{ border-color: var(--low); }}
  .score-box.sev-ok {{ border-color: var(--ok); }}
  .score-num {{ font-size: 2rem; font-weight: 700; line-height: 1.1; }}
  .verdict {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 18px;
    margin-bottom: 18px;
    font-weight: 600;
  }}
  .disclaimer {{
    background: rgba(234, 179, 8, 0.08);
    border: 1px solid rgba(234, 179, 8, 0.35);
    color: #fde68a;
    border-radius: 10px;
    padding: 12px 16px;
    margin-bottom: 20px;
    font-size: 0.92rem;
  }}
  .stats {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
    gap: 12px;
    margin-bottom: 22px;
  }}
  .stat {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px;
    text-align: center;
  }}
  .stat .num {{ font-size: 1.6rem; font-weight: 700; }}
  .stat.c-crit .num {{ color: var(--crit); }}
  .stat.c-high .num {{ color: var(--high); }}
  .stat.c-med .num {{ color: var(--med); }}
  .stat.c-low .num {{ color: var(--low); }}
  .stat.c-info .num {{ color: var(--info); }}
  section {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 20px;
    margin-bottom: 22px;
  }}
  h2 {{ margin: 0 0 14px; font-size: 1.2rem; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.92rem; }}
  th, td {{
    padding: 10px;
    border-bottom: 1px solid var(--border);
    text-align: start;
    vertical-align: top;
  }}
  th {{ color: var(--muted); font-weight: 600; }}
  .filters {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }}
  .filters button {{
    background: var(--card-2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 6px 14px;
    cursor: pointer;
    font-size: 0.88rem;
  }}
  .filters button.active {{ background: #2563eb; border-color: #2563eb; }}
  .finding {{
    background: var(--card-2);
    border: 1px solid var(--border);
    border-inline-start: 5px solid var(--info);
    border-radius: 10px;
    padding: 14px 16px;
    margin-bottom: 12px;
  }}
  .finding.sev-critical {{ border-inline-start-color: var(--crit); }}
  .finding.sev-high {{ border-inline-start-color: var(--high); }}
  .finding.sev-medium {{ border-inline-start-color: var(--med); }}
  .finding.sev-low {{ border-inline-start-color: var(--low); }}
  .finding-head {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; }}
  .finding-head h3 {{ margin: 0; font-size: 1rem; flex: 1; min-width: 220px; }}
  .cat {{
    font-size: 0.78rem;
    color: var(--muted);
    background: rgba(148, 163, 184, 0.12);
    padding: 2px 8px;
    border-radius: 6px;
  }}
  .badge {{
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 0.76rem;
    font-weight: 700;
  }}
  .badge-critical {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .badge-high {{ background: rgba(249,115,22,0.2); color: #fdba74; }}
  .badge-medium {{ background: rgba(234,179,8,0.2); color: #fde047; }}
  .badge-low {{ background: rgba(56,189,248,0.2); color: #7dd3fc; }}
  .badge-info, .badge-skip {{ background: rgba(148,163,184,0.2); color: #cbd5e1; }}
  .badge-ok {{ background: rgba(34,197,94,0.2); color: #86efac; }}
  .badge-warn {{ background: rgba(234,179,8,0.2); color: #fde047; }}
  .badge-alert {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .evidence {{
    background: #0b1220;
    border: 1px solid #263449;
    border-radius: 8px;
    padding: 10px 12px;
    overflow-x: auto;
    direction: ltr;
    text-align: left;
    font-family: Consolas, "Courier New", monospace;
    font-size: 0.84rem;
    white-space: pre-wrap;
    word-break: break-word;
    margin: 8px 0;
  }}
  .meta-line {{ font-size: 0.86rem; margin: 6px 0; direction: ltr; text-align: left; word-break: break-all; }}
  .vt-link {{ color: #60a5fa; text-decoration: none; margin-inline-start: 8px; }}
  .vt-link:hover {{ text-decoration: underline; }}
  .rec {{ font-size: 0.9rem; color: #cbd5e1; margin-top: 6px; }}
  .empty-state {{ text-align: center; padding: 24px; color: #86efac; font-weight: 600; }}
  footer {{ text-align: center; color: var(--muted); font-size: 0.84rem; margin-top: 20px; }}
  @media (max-width: 720px) {{
    body {{ padding: 12px; }}
    table {{ display: block; overflow-x: auto; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>{e(title_txt)}</h1>
      <div class="subtitle">
        {e(sys_info.get('Caption', 'Windows 11'))} (Build {e(sys_info.get('BuildNumber', ''))}) |
        {e(sys_info.get('ComputerName', ''))} / {e(sys_info.get('UserName', ''))} |
        {e(admin_label)}{e(admin_val)} |
        {e(report.get('generated_at', ''))}
      </div>
    </div>
    <div class="score-box {score_cls}">
      <div class="score-num">{score}/100</div>
      <div class="subtitle">{e('مؤشر الخطر' if is_ar else 'Risk Score')}</div>
    </div>
  </header>

  <div class="verdict">{e(verdict)}</div>
  <div class="disclaimer">{e(disclaimer)}</div>

  <div class="stats">
    <div class="stat c-crit"><div class="num">{int(counts.get('CRITICAL', 0))}</div><div>{e('حرج' if is_ar else 'CRITICAL')}</div></div>
    <div class="stat c-high"><div class="num">{int(counts.get('HIGH', 0))}</div><div>{e('مرتفع' if is_ar else 'HIGH')}</div></div>
    <div class="stat c-med"><div class="num">{int(counts.get('MEDIUM', 0))}</div><div>{e('متوسط' if is_ar else 'MEDIUM')}</div></div>
    <div class="stat c-low"><div class="num">{int(counts.get('LOW', 0))}</div><div>{e('منخفض' if is_ar else 'LOW')}</div></div>
    <div class="stat c-info"><div class="num">{int(counts.get('INFO', 0))}</div><div>{e('معلومات' if is_ar else 'INFO')}</div></div>
  </div>

  <section>
    <h2>{e('النتائج والملاحظات المكتشفة' if is_ar else 'Findings')}</h2>
    <div class="filters">
      <button class="active" data-filter="ALL">{e(filter_all)}</button>
      <button data-filter="CRITICAL">{e('حرج' if is_ar else 'CRITICAL')}</button>
      <button data-filter="HIGH">{e('مرتفع' if is_ar else 'HIGH')}</button>
      <button data-filter="MEDIUM">{e('متوسط' if is_ar else 'MEDIUM')}</button>
      <button data-filter="LOW">{e('منخفض' if is_ar else 'LOW')}</button>
      <button data-filter="INFO">{e('معلومات' if is_ar else 'INFO')}</button>
    </div>
    <div id="findings-list">
      {"".join(finding_cards)}
    </div>
  </section>

  <section>
    <h2>{e('ملخص أقسام الفحص' if is_ar else 'Checks Summary')}</h2>
    <table>
      <thead>
        <tr>
          <th>{e('الفحص' if is_ar else 'Check')}</th>
          <th>{e('الحالة' if is_ar else 'Status')}</th>
          <th>{e('الملخص' if is_ar else 'Summary')}</th>
          <th>{e('العناصر' if is_ar else 'Items')}</th>
          <th>{e('الزمن' if is_ar else 'Time')}</th>
        </tr>
      </thead>
      <tbody>
        {"".join(checks_rows)}
      </tbody>
    </table>
  </section>

  <footer>
    win11_security_scanner.py v{e(report.get('scanner_version', SCRIPT_VERSION))} — {'فحص محلي آمن للقراءة فقط (لم يتم إرسال أي ملف إلى الإنترنت).' if is_ar else 'Local read-only scan (no files uploaded).'}
  </footer>
</div>
<script>
document.querySelectorAll('.filters button').forEach(function(btn) {{
  btn.addEventListener('click', function() {{
    document.querySelectorAll('.filters button').forEach(function(b) {{ b.classList.remove('active'); }});
    btn.classList.add('active');
    var f = btn.getAttribute('data-filter');
    document.querySelectorAll('.finding').forEach(function(card) {{
      var s = card.getAttribute('data-sev');
      card.style.display = (f === 'ALL' || s === f) ? '' : 'none';
    }});
  }});
}});
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Windows 11 Security & Compromise Scanner (فاحص أمان واختراق ويندوز 11 — للقراءة فقط)",
    )
    parser.add_argument("--lang", choices=("ar", "en"), default="ar", help="لغة التقرير والرسائل (ar أو en). الافتراضي: ar")
    parser.add_argument("--output-dir", default="", help="مجلد حفظ تقارير HTML و JSON. الافتراضي: ./security_reports")
    parser.add_argument("--scan-dir", action="append", default=[], help="إضافة مجلد إضافي لفحص الملفات المشبوهة (يمكن تكراره)")
    parser.add_argument("--days", type=int, default=7, help="عدد أيام الرجوع لسجلات الأحداث (1-90). الافتراضي: 7")
    parser.add_argument("--max-files", type=int, default=5000, help="الحد الأقصى للملفات المفحوصة لكل مجلد. الافتراضي: 5000")
    parser.add_argument("--defender-scan", choices=("none", "quick", "full"), default="none", help="تشغيل فحص Microsoft Defender بعد الفحص (quick أو full)")
    parser.add_argument("--no-hash", action="store_true", help="تعطيل حساب بصمة SHA-256 للملفات المشبوهة")
    parser.add_argument("--no-sig-check", action="store_true", help="تخطي فحص التوقيع الرقمي لتسريع العملية")
    parser.add_argument("--skip-events", action="store_true", help="تخطي فحص سجلات الأحداث")
    parser.add_argument("--skip-files", action="store_true", help="تخطي فحص الملفات")
    parser.add_argument("--skip-browsers", action="store_true", help="تخطي فحص إضافات المتصفح")
    parser.add_argument("--open-report", action="store_true", help="فتح تقرير HTML تلقائياً في المتصفح")
    parser.add_argument("--no-color", action="store_true", help="تعطيل الألوان في الطرفية")
    parser.add_argument("--non-interactive", action="store_true", help="عدم الانتظار لأي إدخال من المستخدم")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    enable_windows_vt_and_utf8()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if os.name != "nt":
        print("Error: This script is designed for Windows 11.", file=sys.stderr)
        return 2

    default_out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "security_reports")
    output_dir = args.output_dir.strip() or default_out

    use_color = (not args.no_color) and (sys.stdout.isatty() or "WT_SESSION" in os.environ)
    scanner = Win11SecurityScanner(
        lang=args.lang,
        days=args.days,
        max_files_per_dir=args.max_files,
        extra_scan_dirs=args.scan_dir,
        enable_hash=not args.no_hash,
        enable_sig_check=not args.no_sig_check,
        skip_events=args.skip_events,
        skip_files=args.skip_files,
        skip_browsers=args.skip_browsers,
        use_color=use_color,
    )

    scanner.run_all()
    if args.defender_scan != "none":
        scanner.run_defender_scan(args.defender_scan)

    json_path, html_path = scanner.save_reports(output_dir)
    scanner.print_summary(json_path, html_path)

    if args.open_report:
        try:
            webbrowser.open(Path(html_path).resolve().as_uri())
        except Exception:
            pass

    if (not args.non_interactive) and launched_from_explorer():
        try:
            input("\nاضغط Enter لإغلاق النافذة..." if args.lang == "ar" else "\nPress Enter to exit...")
        except EOFError:
            pass

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
