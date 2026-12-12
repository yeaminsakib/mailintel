"""
core/detection/patterns.py
The text patterns of the built-in rules (commands, script tricks, web attacks).

Each pattern has a few plain words that must be in the text before the regular
expression is tried, so a normal mail costs almost nothing.  All repetitions are
bounded: these patterns run on text written by attackers.

The techniques follow MITRE ATT&CK and the OWASP attack descriptions.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

MAX_TEXT = 400_000           # characters of one text that are looked at


@dataclass(frozen=True)
class Pattern:
    key: str
    label: str
    words: tuple[str, ...]        # at least one must be in the text (small letters)
    regex: str
    case: bool = False            # capital and small letters differ
    then: str = ""                # a second pattern that must follow within ``gap`` characters
    gap: int = 20_000
    compiled: re.Pattern[str] = field(init=False, repr=False, compare=False)
    compiled_then: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        flags = re.DOTALL | (0 if self.case else re.IGNORECASE)
        object.__setattr__(self, "compiled", re.compile(self.regex, flags))
        object.__setattr__(self, "compiled_then", re.compile(self.then, flags))

    def find(self, text: str, lowered: str) -> str:
        """The place that matches (shortened), or ``""``."""
        if not any(word in lowered for word in self.words):
            return ""
        if self.then:
            return self._find_pair(text)
        match = self.compiled.search(text)
        return " ".join(match.group(0).split())[:120] if match else ""

    def _find_pair(self, text: str) -> str:
        """First part, then the second part not too far behind it.

        Each part is searched once from start to end. One pattern with a long gap in the middle would
        start again at every first part, and a hostile mail with thousands of them would stop the scan.
        """
        firsts = list(self.compiled.finditer(text))
        if not firsts:
            return ""
        nearest = -1
        for second in self.compiled_then.finditer(text):
            while nearest + 1 < len(firsts) and firsts[nearest + 1].end() <= second.start():
                nearest += 1
            if nearest >= 0 and second.start() - firsts[nearest].end() <= self.gap:
                return " ".join(text[firsts[nearest].start():second.end()].split())[:120]
        return ""


P = Pattern

#: rule key -> its patterns
PATTERNS: dict[str, tuple[Pattern, ...]] = {
    # ---- commands and scripts ------------------------------------------------
    "powershell_activity": (
        P("encoded", "Hidden (encoded) command", ("powershell", "pwsh"),
          r"(?:powershell|pwsh)[^\n]{0,200}?\s-e(?:nc?|ncodedcommand)?\s+[a-z0-9+/=]{20,}"),
        P("download", "Downloads a file or script", ("downloadstring", "downloadfile", "downloaddata"),
          r"download(?:string|file|data)\s{0,5}\("),
        P("download_run", "Downloads and runs at once", ("iex", "invoke-expression"),
          r"\b(?:iwr|irm|curl|wget|invoke-webrequest|invoke-restmethod)\b[^\n]{0,300}\|\s{0,5}(?:iex|invoke-expression)\b"
          r"|\b(?:iex|invoke-expression)\b[^\n]{0,60}\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b"),
        P("hidden", "Hidden window", ("powershell", "pwsh"),
          r"(?:powershell|pwsh)[^\n]{0,200}?\s-w(?:in|indowstyle)?\s+(?:h(?:id|idden)?|1)\b"),
        P("bypass", "Switches the script protection off", ("bypass",),
          r"-e(?:p|x|xec|xecutionpolicy)\s+bypass"),
    ),
    "lolbin_command": (
        P("certutil", "certutil downloads or decodes", ("certutil",),
          r"certutil(?:\.exe)?\s[^\n]{0,200}?[-/](?:urlcache|decode|verifyctl)"),
        P("mshta", "mshta runs a web page or script", ("mshta",),
          r"mshta(?:\.exe)?[\"']?\s+[\"']?(?:https?:|javascript:|vbscript:)"),
        P("regsvr32", "regsvr32 loads a script from the web", ("regsvr32",),
          r"regsvr32[^\n]{0,200}?/i:\s{0,3}[\"']?https?:"),
        P("rundll32", "rundll32 runs a script", ("rundll32",), r"rundll32(?:\.exe)?\s[^\n]{0,60}?javascript:"),
        P("bitsadmin", "bitsadmin downloads a file", ("bitsadmin",), r"bitsadmin(?:\.exe)?\s[^\n]{0,60}?/transfer"),
        P("msiexec", "msiexec installs from the web", ("msiexec",), r"msiexec(?:\.exe)?\s[^\n]{0,60}?/i\s+[\"']?https?:"),
        P("wmic", "wmic starts a program", ("wmic",), r"wmic\s[^\n]{0,80}?process\s+call\s+create"),
    ),
    "paste_and_run": (
        P("run_dialog", "Asks to press Windows + R and paste", ("paste", "ctrl", "control"),
          r"\bwin(?:dows)?(?:\s(?:logo\s)?key)?\s{0,3}(?:\+|and|plus)\s{0,3}r\b.{0,600}?"
          r"(?:\bpaste\b|\b(?:ctrl|control)\s{0,3}\+?\s{0,3}v\b)"),
        P("terminal", "Asks to paste a command in a terminal", ("paste",),
          r"\bopen\b.{0,40}?\b(?:powershell|command prompt|terminal|run (?:dialog|box|window))\b.{0,300}?\bpaste\b"),
    ),
    "fileless_memory": (
        P("base64_load", "Unpacks hidden data in memory", ("frombase64string",), r"frombase64string\s{0,5}\("),
        P("assembly", "Loads a program straight into memory", ("reflection.assembly",),
          r"reflection\.assembly\]?\s{0,3}::\s{0,3}load"),
        P("wmi_event", "Hides in a WMI event", ("commandlineeventconsumer", "activescripteventconsumer"),
          r"(?:commandline|activescript)eventconsumer"),
        P("memorystream", "Unpacks a program from a memory stream", ("memorystream",),
          r"io\.memorystream.{0,300}?(?:gzipstream|deflatestream)"),
    ),
    "persistence_command": (
        P("schtasks", "Creates a scheduled task", ("schtasks", "register-scheduledtask"),
          r"schtasks(?:\.exe)?\s[^\n]{0,100}?/create|register-scheduledtask"),
        P("run_key", "Adds itself to the Windows start-up (registry)", ("currentversion\\run",),
          r"(?:reg(?:\.exe)?\s+add|set-itemproperty|new-itemproperty|regwrite)[^\n]{0,200}?\\currentversion\\run"),
        P("startup", "Copies a file to the Startup folder", ("programs\\startup",), r"\\start menu\\programs\\startup"),
        P("service", "Creates a service", ("binpath",), r"\bsc(?:\.exe)?\s+create\s+\S{1,100}\s+binpath"),
        P("cron", "Adds a cron job", ("crontab",), r"\|\s{0,3}crontab\s+-|crontab\s+-[el]\b"),
    ),
    "process_injection": (
        P("remote_memory", "Writes into another program", ("writeprocessmemory", "virtualallocex"),
          r"\b(?:writeprocessmemory|virtualallocex)\b"),
        P("remote_thread", "Starts code in another program", ("createremotethread", "queueuserapc", "ntmapviewofsection"),
          r"\b(?:createremotethread(?:ex)?|queueuserapc|ntmapviewofsection)\b"),
    ),
    "credential_theft": (
        P("mimikatz", "Mimikatz commands", ("sekurlsa", "lsadump::", "invoke-mimikatz"),
          r"sekurlsa::|lsadump::|invoke-mimikatz"),
        P("lsass", "Copies the memory of lsass", ("lsass", "comsvcs"),
          r"procdump[^\n]{0,100}?lsass|comsvcs(?:\.dll)?[^\n]{0,20}?(?:minidump|#24)"),
        P("sam", "Saves the password database", ("reg",), r"\breg(?:\.exe)?\s+save\s+(?:hklm|hkey_local_machine)\\(?:sam|security|system)\b"),
        P("browser", "Reads passwords saved in the browser", ("login data", "logins.json"),
          r"\\user data\\[^\n]{0,40}?\\login data|\\profiles\\[^\n]{0,60}?\\logins\.json"),
    ),
    "lateral_movement": (
        P("psexec", "Starts programs on another computer (PsExec)", ("psexec",), r"psexec(?:64)?(?:\.exe)?\s+\\\\"),
        P("wmic_node", "Runs wmic on another computer", ("wmic",), r"wmic\s+/node:"),
        P("remoting", "PowerShell on another computer", ("-computername",),
          r"(?:invoke-command|enter-pssession)\s[^\n]{0,60}?-computername"),
        P("winrs", "winrs on another computer", ("winrs",), r"\bwinrs(?:\.exe)?\s+[-/]r(?:emote)?:"),
        P("admin_share", "Opens a hidden admin share", ("net use",), r"net\s+use\s[^\n]{0,20}?\\\\[^\\\s]{1,80}\\(?:c|admin|ipc)\$"),
    ),
    "script_obfuscation": (
        P("chr", "Text built from character numbers", ("chr(", "chrw("), r"(?:chrw?\(\d{1,5}\)\s{0,3}[&+.]\s{0,3}){6,50}"),
        P("fromcharcode", "fromCharCode with many numbers", ("fromcharcode",),
          r"fromcharcode\s{0,3}\((?:\s{0,3}(?:0x)?[0-9a-f]{1,5}\s{0,3},){8,50}"),
        P("escapes", "Long run of \\x or \\u codes", ("\\x", "\\u"), r"(?:\\x[0-9a-f]{2}|\\u[0-9a-f]{4}){12,50}"),
        P("caret", "Command split with ^", ("^",), r"(?:[a-z]\^){5,50}[a-z]"),
        P("eval", "Runs unpacked text (eval)", ("eval",),
          r"\beval\s{0,3}\(\s{0,3}(?:unescape|atob|string\.fromcharcode|function\s{0,3}\(\s{0,3}p\s{0,3},\s{0,3}a\s{0,3},\s{0,3}c)"),
    ),
    "html_smuggling": (
        P("blob", "Page builds a file and saves it", ("new blob", "new file("),
          r"new\s+(?:blob|file)\s{0,3}\(", then=r"createobjecturl|mssaveoropenblob|mssaveblob|\.download\b"),
        P("atob_blob", "Hidden (base64) data becomes a file", ("atob",),
          r"\batob\s{0,3}\(", then=r"new\s+(?:blob|file)\s{0,3}\("),
        P("data_download", "Download link with the file inside", ("download",),
          r"<a\b[^>]{0,300}?\bhref\s{0,3}=\s{0,3}[\"']data:application/[^>]{0,200}"),
    ),
    # ---- web attacks (links, text) -------------------------------------------
    "web_sqli": (
        P("union", "UNION SELECT", ("union",), r"\bunion\b(?:\s|/\*.{0,20}?\*/|\+){1,10}(?:all\s{1,5})?select\b"),
        P("always_true", "Condition that is always true", (" or ", " and ", "'or", "\"or"),
          r"['\"]\s{0,5}(?:or|and)\s{1,5}['\"]?(\w{1,20})['\"]?\s{0,5}=\s{0,5}['\"]?\1\b"),
        P("delay", "Waiting trick (sleep, benchmark)", ("sleep", "benchmark", "waitfor"),
          r"\b(?:pg_sleep|sleep|benchmark)\s{0,3}\(\s{0,3}\d|\bwaitfor\s{1,5}delay\b"),
        P("stacked", "Second command after ;", (";",),
          r";\s{0,5}(?:drop|truncate|alter)\s{1,5}table\b|;\s{0,5}(?:insert\s{1,5}into|delete\s{1,5}from)\b"),
        P("schema", "Reads the table list", ("information_schema", "sqlite_master", "xp_cmdshell"),
          r"\binformation_schema\.|\bsqlite_master\b|\bxp_cmdshell\b"),
    ),
    "web_xss": (
        P("script", "Script tag", ("script",), r"<\s{0,3}script\b"),
        P("handler", "Event handler (onerror=, onload=)", ("on",),
          r"<\s{0,3}\w{1,15}\b[^>]{0,200}?\bon(?:error|load|click|mouseover|focus|toggle)\s{0,3}="),
        P("js_link", "javascript: address", ("javascript:",), r"javascript:\s{0,3}[\w(\[]"),
        P("cookie", "Reads the cookies", ("document.cookie",), r"document\.cookie"),
    ),
    "web_command_injection": (
        P("command", "System command after ; | && or `", (";", "|", "&&", "`", "$("),
          r"(?:;|\||&&|`|\$\()\s{0,5}(?:/(?:usr/)?bin/)?(?:cat|ls|id|whoami|wget|curl|nc|ncat|bash|sh|powershell|ping|uname)"
          r"(?:\s|$|[;|&`)])"),
        P("shellshock", "Shellshock", ("() {",), r"\(\)\s\{\s{0,3}:;\s{0,3}\}\s{0,3};"),
    ),
    "web_ssrf": (
        P("metadata", "Cloud metadata address", ("169.254.169.254", "metadata.google.internal"),
          r"=[^&\s]{0,60}(?:169\.254\.169\.254|metadata\.google\.internal)"),
        P("internal", "Address of an internal computer in a parameter", ("=",),
          r"[?&][\w.\-]{1,60}=(?:https?:)?//(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\]|0\.0\.0\.0)"),
        P("scheme", "gopher:, file: or dict: in a parameter", ("gopher:", "file:", "dict:"),
          r"=(?:gopher|file|dict)://"),
    ),
    "web_path_traversal": (
        P("dots", "Climbs up with ../../", ("../", "..\\"), r"(?:\.\./|\.\.\\){2,20}"),
    ),
    "web_lfi": (
        P("unix", "Unix system file", ("/etc/", "/proc/"), r"/etc/(?:passwd|shadow|group)\b|/proc/self/environ"),
        P("windows", "Windows system file", ("win.ini", "boot.ini", "web.config"), r"=[^&\s=]{0,200}(?:win\.ini|boot\.ini|web\.config)\b"),
        P("wrapper", "PHP wrapper", ("php://", "phar://", "expect://"), r"\b(?:php|phar|expect)://"),
    ),
    "web_rfi": (
        P("remote", "Loads a script from another site", ("http", "ftp"),
          r"[?&](?:page|file|include|inc|path|template|doc|document|folder|root|load)=(?:https?|ftp)://[^&\s]{1,300}?"
          r"\.(?:php\d?|txt|aspx?|jsp|pl|py|sh)\b"),
    ),
    "web_xxe": (
        P("external", "External entity in XML", ("<!entity",), r"<!entity\s{1,5}(?:%\s{1,5})?[\w.\-]{1,60}\s{1,5}(?:system|public)\b"),
    ),
    "web_ssti": (
        P("maths", "Calculation inside a template", ("{{", "${", "<%", "#{"),
          r"(?:\{\{|\$\{|#\{|<%=)\s{0,3}\d{1,6}\s{0,3}[*+]\s{0,3}['\"]?\d{1,6}['\"]?\s{0,3}(?:\}\}|\}|%>)"),
        P("objects", "Reaches into the program from a template", ("{{", "${"),
          r"(?:\{\{|\$\{).{0,80}?(?:__class__|__globals__|__import__|getruntime|processbuilder)"),
        P("jndi", "Log4Shell (${jndi:...})", ("${",), r"\$\{\s{0,3}jndi\s{0,3}:|\$\{(?:lower|upper|::-)[^}]{0,20}\}[^\s]{0,40}ndi"),
    ),
    "web_deserialization": (
        P("java", "Java object", ("ro0ab", "aced0005"), r"\brO0AB[\w+/=]{8,}|\baced0005[0-9a-f]{8,}", case=True),
        P("php", "PHP object", (":\"", ":%22"), r"\b[OC]:\d{1,4}:\"[\w\\]{1,100}\":\d{1,4}:\{", case=True),
        P("dotnet", ".NET object", ("aaeaaad/////",), r"AAEAAAD/////[\w+/=]{4,}", case=True),
        P("node", "Node.js function", ("_$$nd_func$$_",), r"_\$\$ND_FUNC\$\$_", case=True),
    ),
    "web_auth_bypass": (
        P("jwt_none", "Login token without signature (alg none)", ("eyj",), r"eyJhbGciOiJ(?:ub25l|Ob25l|OT05F)", case=True),
        P("comment", "Login name that cuts the password check", ("admin",), r"\badmin['\"]\s{0,3}(?:--|#|/\*)"),
        P("parameter", "Parameter that makes an administrator", ("admin", "authenticated", "role"),
          r"[?&](?:is_?admin|admin|authenticated|role|user_?role)=(?:1|true|yes|admin(?:istrator)?)(?:&|$|\s)"),
    ),
}

#: rules whose patterns are also looked for in the HTML code and in attached text files
CODE_RULES: tuple[str, ...] = (
    "powershell_activity", "lolbin_command", "fileless_memory", "persistence_command", "process_injection",
    "credential_theft", "lateral_movement", "script_obfuscation", "html_smuggling", "web_xxe", "web_deserialization")

#: what a decoded base64 text can be
BASE64_KINDS: dict[str, str] = {
    "program": "A program (.exe)",
    "script": "A command or script",
    "page": "A web page or web script",
    "link": "A link",
}
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,200000}={0,2}")


def find_patterns(rule: str, text: str, lowered: str | None = None) -> dict[str, str]:
    """``pattern key -> matching place`` of one rule in a text."""
    text = text[:MAX_TEXT]
    lowered = text.lower() if lowered is None else lowered
    found = {}
    for pattern in PATTERNS[rule]:
        place = pattern.find(text, lowered)
        if place:
            found[pattern.key] = place
    return found


def url_forms(url: str) -> str:
    """The link as written and with its %-codes undone (twice), one per line."""
    once = unquote_plus(url)
    return "\n".join(dict.fromkeys((url, once, unquote_plus(once))))


def base64_findings(text: str) -> dict[str, str]:
    """``kind -> start of the decoded text`` for suspicious base64 blocks."""
    found: dict[str, str] = {}
    for number, match in enumerate(_BASE64_RE.finditer(text[:MAX_TEXT])):
        if number >= 50 or len(found) == len(BASE64_KINDS):
            break
        block = match.group(0)[:8000]
        block = block[: len(block) - len(block) % 4]
        try:
            data = base64.b64decode(block, validate=True)
        except (binascii.Error, ValueError):
            continue
        if data[:2] == b"MZ" and b"\x00" in data[:64]:
            found.setdefault("program", "MZ ... (Windows program)")
            continue
        plain = data.decode("utf-16-le", "ignore") if data[1:2] == b"\x00" else data.decode("latin-1")
        low = plain.lower()
        if sum(ch.isprintable() or ch.isspace() for ch in plain) < 0.9 * len(plain):
            continue
        shown = " ".join(plain.split())[:100]
        if any(w in low for w in ("powershell", "cmd.exe", "wscript", "invoke-", "iex(", "iex ", "#!/bin/")):
            found.setdefault("script", shown)
        elif "<script" in low or "<html" in low or "document." in low:
            found.setdefault("page", shown)
        elif "http://" in low or "https://" in low:
            found.setdefault("link", shown)
    return found


def code_findings(text: str) -> dict[str, dict[str, str]]:
    """Everything the code rules find in HTML or in an attached text file: ``rule -> {pattern: place}``."""
    text = text[:MAX_TEXT]
    lowered = text.lower()
    found = {rule: hits for rule in CODE_RULES if (hits := find_patterns(rule, text, lowered))}
    hidden = base64_findings(text)
    if hidden:
        found["base64_payload"] = hidden
    return found
