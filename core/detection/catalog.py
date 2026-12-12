"""
core/detection/catalog.py
Every detection rule of the program: what it finds, its options and their defaults.

``RULES`` is the one list.  The settings screen draws one line per entry, the
engine (``core.detection.engine``) runs the check with the same key, and the risk
scoring has a finding with the same key.  A new rule is one entry here plus one
check there.

``UNAVAILABLE`` names techniques that cannot be seen in a mail, with what would be
needed.  They are shown to the user but can never be switched on.
"""
from __future__ import annotations

from dataclasses import dataclass

from core.ioc.flags import SUBJECT_PATTERN_LABELS

from .patterns import BASE64_KINDS, PATTERNS

SEVERITIES = ("Low", "Medium", "High")

# categories, in the order of the screen
SENDER = "Sender and sign-in"
SUBJECT = "Subject wording"
LINKS = "Links and web pages"
QR = "QR codes"
FILES = "Files and malware"
INDICATOR = "Indicators and online lookups"
HEADERS = "Header and delivery"
CONTENT = "Mail content"
WEB = "Web attack code"
COMMANDS = "Commands and scripts"
EVASION = "Hiding tricks"
CATEGORIES = (SENDER, SUBJECT, LINKS, QR, FILES, INDICATOR, HEADERS, CONTENT, WEB, COMMANDS, EVASION)
OTHER_CATEGORY = "Other"


@dataclass(frozen=True)
class Option:
    """One setting of a rule.

    * ``items``  - ready-made entries to tick, plus the user's own ("Other");
    * ``number`` - a limit; ``default`` is ``(relaxed, normal, strict)`` for the detection sensitivity;
    * ``choice`` - one of several.
    """

    key: str
    name: str
    kind: str                                     # "items", "number" or "choice"
    items: tuple[tuple[str, str], ...] = ()       # (value, label) for items / choice
    other: str = ""                               # kind of the user's own entries ("" = none allowed)
    example: str = ""                             # shown in the empty "Other" field
    default: tuple[int, int, int] = (0, 0, 0)
    low: int = 0
    high: int = 1000
    unit: str = ""
    from_file: str = ""                           # items come from scoring_weights.yaml ("section.key")


@dataclass(frozen=True)
class Rule:
    key: str
    name: str
    description: str
    category: str
    severity: str = "Medium"
    advanced: bool = False
    options: tuple[Option, ...] = ()
    tag: str = ""                                 # behaviour tag for MITRE ATT&CK (data/mitre_map.yaml)
    needs: str = ""                               # what it needs besides the mail
    existing: bool = False                        # was already in the program before the rule settings

    def option(self, key: str) -> Option:
        return next(o for o in self.options if o.key == key)


def _same(*values: str) -> tuple[tuple[str, str], ...]:
    return tuple((v, v) for v in values)


def _number(key: str, name: str, relaxed: int, normal: int, strict: int, low: int, high: int, unit: str = "") -> Option:
    return Option(key, name, "number", default=(relaxed, normal, strict), low=low, high=high, unit=unit)


def _fixed(key: str, name: str, value: int, low: int, high: int, unit: str = "") -> Option:
    return _number(key, name, value, value, value, low, high, unit)


_LOOKUP = "Needs an online lookup of the indicator (Dash or Intel page)."

#: what the user's own patterns of a rule are compared with
OTHER_MATCH = Option("other_match", "How \"Other\" entries are compared", "choice",
                     (("contains", "contains the text"), ("starts_with", "starts with"), ("ends_with", "ends with"),
                      ("equals", "is exactly"), ("wildcard", "pattern with * and ?"), ("regex", "regular expression")))
SCOPE = Option("scope", "Where to look", "choice",
               (("links", "Links only"), ("links_text", "Links and mail text")))


def _patterns(rule: str, scope: bool = False) -> tuple[Option, ...]:
    options = [Option("patterns", "What to look for", "items", tuple((p.key, p.label) for p in PATTERNS[rule]),
                      other="pattern", example="own text or pattern"), OTHER_MATCH]
    return (*options, SCOPE) if scope else tuple(options)


def _existing(key: str, name: str, description: str, category: str, severity: str = "Medium",
              options: tuple[Option, ...] = (), needs: str = "") -> Rule:
    return Rule(key, name, description, category, severity, options=options, needs=needs, existing=True)


def _advanced(key: str, name: str, description: str, category: str, severity: str = "High",
              options: tuple[Option, ...] = (), tag: str = "", needs: str = "") -> Rule:
    return Rule(key, name, description, category, severity, True, options, tag, needs)


_SUBJECT_RULES = tuple(
    _existing(f"subject_{name}", label[:1].upper() + label[1:], description, SUBJECT, "Low",
              (Option("words", "More words to look for", "items", other="word", example="own word or phrase"),))
    for (name, label), description in zip(SUBJECT_PATTERN_LABELS.items(), (
        "Words such as urgent, action required or expires today.",
        "Words such as invoice, payment, refund or overdue.",
        "Words such as verify, suspended, password or account locked.",
        "Words such as winner, gift card, lottery or bitcoin.",
        "Words such as parcel, delivery or tracking number."), strict=True))

RULES: tuple[Rule, ...] = (
    # ------------------------------------------------------------------ sender
    _existing("spf_fail", "SPF failed", "The sending server is not allowed to send for this domain.", SENDER, "High",
              (Option("results", "Results that count as failed", "items",
                      (("fail", "fail"), ("softfail", "softfail")), other="word", example="other result"),)),
    _existing("dkim_fail", "DKIM failed", "The signature of the mail is not valid.", SENDER, "High",
              (Option("results", "Results that count as failed", "items", (("fail", "fail"),), other="word",
                      example="other result, e.g. policy"),)),
    _existing("dmarc_fail", "DMARC failed", "The mail breaks the policy of the sender domain.", SENDER, "High",
              (Option("results", "Results that count as failed", "items", (("fail", "fail"),), other="word",
                      example="other result"),)),
    _existing("auth_weak", "Sign-in check weak or with an error",
              "SPF, DKIM or DMARC answered neutral, temperror or permerror.", SENDER, "Low"),
    _existing("auth_missing", "No sign-in check result",
              "The receiving server recorded no result for SPF, DKIM or DMARC.", SENDER, "Low"),
    _existing("reply_to_mismatch", "Reply-To goes to another domain",
              "Answers go to a different domain than the sender's.", SENDER),
    _existing("return_path_mismatch", "Return-Path on another domain",
              "Bounces go to a different domain. Also normal for mailing services.", SENDER, "Low"),
    _existing("display_name_spoof", "Display name shows another address",
              "The sender's name contains an address of a different domain.", SENDER, "High"),
    Rule("brand_sender", "Brand name in the sender's name",
         "The name says a protected brand, but the address is on another domain.", SENDER, "High", tag="masquerading"),

    *_SUBJECT_RULES,

    # ------------------------------------------------------------------ links
    _existing("link_in_mail", "Link in the mail", "The mail contains at least one web link.", LINKS, "Low"),
    _existing("ip_in_body", "IP address in the mail text", "A public IP address is written in the text.", LINKS, "Low"),
    Rule("url_shortener", "Short link", "The link hides its real target behind a short-link service.", LINKS, "Low",
         options=(Option("services", "Short-link services", "items", _same(
             "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "v.gd", "buff.ly", "rebrand.ly", "cutt.ly",
             "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "bl.ink", "lnkd.in", "qrco.de"),
             other="domain", example="own service, e.g. short.example.com"),)),
    Rule("url_ip_host", "Link to an IP address", "The link uses a number instead of a site name, also hidden forms "
         "such as http://3232235777/.", LINKS, "High"),
    Rule("url_suspicious_tld", "Unusual domain ending", "The site uses an ending that is often abused. The list is a "
         "starting point: change it to fit your mail.", LINKS, "Low",
         options=(Option("endings", "Endings", "items", _same(
             ".zip", ".mov", ".top", ".xyz", ".click", ".link", ".work", ".gq", ".cf", ".tk", ".ml", ".ga", ".icu",
             ".cyou", ".cfd", ".sbs", ".rest", ".monster", ".quest", ".buzz", ".lol", ".bond"),
             other="ending", example="own ending, e.g. .loan"),)),
    Rule("url_login_words", "Login words in the link", "The address has words of a login page, and the site is not a "
         "protected brand.", LINKS, "Medium", tag="credential_harvesting",
         options=(Option("words", "Words", "items", _same(
             "login", "signin", "logon", "verify", "account", "password", "secure", "update", "confirm", "webmail",
             "banking", "wallet", "unlock", "validate"), other="word", example="own word"),
             _number("least", "Different words needed", 3, 2, 1, 1, 5))),
    Rule("url_text_mismatch", "Link text shows another site", "The text says one site, the link opens a different one.",
         LINKS, "High", tag="masquerading"),
    Rule("url_free_hosting", "Page on a free hosting service", "Anybody can put a page on these services, so they are "
         "often used for fake login pages.", LINKS, "Low",
         options=(Option("services", "Services", "items", _same(
             "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "r2.dev", "netlify.app", "vercel.app",
             "github.io", "glitch.me", "weebly.com", "wixsite.com", "blogspot.com", "herokuapp.com", "onrender.com",
             "webflow.io", "square.site", "azurewebsites.net", "web.core.windows.net", "blob.core.windows.net",
             "storage.googleapis.com", "ipfs.io"), other="domain", example="own service"),)),
    Rule("url_port", "Link with an unusual port", "The link uses a port other than 80, 443, 8080 or 8443.", LINKS, "Low",
         options=(Option("ports", "Normal ports", "items", _same("80", "443", "8080", "8443"), other="port",
                         example="own port, e.g. 8000"),)),
    Rule("url_download", "Link to a dangerous file", "The link points straight at a program, script or disk image.",
         LINKS, "High", tag="user_execution_link",
         options=(Option("types", "File types", "items", other="extension", example="own type, e.g. .apk",
                         from_file="dangerous_attachment.extensions"),)),
    Rule("html_password_form", "Password form inside the mail", "The mail itself asks for a password.", LINKS, "High",
         tag="credential_harvesting"),
    _advanced("url_brand_impersonation", "Brand name in a foreign address",
              "A protected brand is part of the address, but the site belongs to somebody else, e.g. "
              "paypal.com.login.example.", LINKS, "High", tag="masquerading"),
    _advanced("url_punycode", "International domain (punycode)", "The site name uses letters of other alphabets "
              "(xn--...). Can be a normal foreign site.", LINKS, "Low"),
    _advanced("url_idn_homograph", "Foreign letters copy a brand",
              "Letters of another alphabet make the site look like a protected brand.", LINKS, "High",
              tag="masquerading"),
    _advanced("url_redirect", "Link that forwards to another site",
              "A well-known site is used to open a different one (open redirect).", LINKS, "Medium",
              (Option("parameters", "Parameter names", "items", _same(
                  "url", "u", "redirect", "redirect_uri", "redirect_url", "return", "returnurl", "next", "goto", "dest",
                  "destination", "target", "continue", "link", "out", "q"), other="word",
                  example="own parameter name"),)),
    _advanced("url_nested", "Link inside a link", "A second web address is written in the path of the link.",
              LINKS, "Medium"),
    _advanced("url_obfuscation", "Disguised address", "The link uses tricks to hide the real site.", LINKS, "High",
              (Option("tricks", "Tricks", "items", (
                  ("user_part", "Name before @ (https://paypal.com@evil.example)"),
                  ("encoded", "Normal letters written as %-codes"),
                  ("double", "%-codes written twice (%25..)"),
                  ("backslash", "Backslash in the address")), ),
               _number("least", "%-coded letters needed", 10, 5, 3, 1, 100))),
    _advanced("url_recipient", "Your address or secrets in the link",
              "The link carries the recipient's e-mail address (also as base64) or a parameter such as password=.",
              LINKS, "Medium",
              (Option("parameters", "Parameter names", "items", _same("password", "passwd", "pwd", "token", "otp",
                                                                      "sessionid"),
                      other="word", example="own parameter name"),), tag="credential_harvesting"),
    _advanced("url_deep_subdomain", "Very long site name", "Many parts before the real domain hide where the link goes.",
              LINKS, "Low", (_number("least", "Parts of the site name", 7, 6, 5, 3, 20),)),
    _advanced("url_script", "Link that runs code", "The link starts a script or a Windows program instead of a web page.",
              LINKS, "High",
              (Option("schemes", "Link types", "items", _same("javascript", "vbscript", "data", "file", "ms-msdt",
                                                              "search-ms", "ms-officecmd", "ms-appinstaller"),
                      other="word", example="own link type"),), tag="user_execution_link"),
    _advanced("url_c2_service", "Service abused by malware",
              "The link uses a service that malware often uses to send or fetch data (C2).", LINKS, "Medium",
              (Option("services", "Services", "items", _same(
                  "api.telegram.org", "discord.com/api/webhooks", "cdn.discordapp.com/attachments", "pastebin.com/raw",
                  "ngrok.io", "ngrok-free.app", "trycloudflare.com", "webhook.site", "interact.sh", "oast.fun",
                  "requestbin.net", "transfer.sh", "serveo.net"), other="service",
                  example="own site or site/path"),), tag="c2_domain"),
    _advanced("dga_domain", "Random-looking domain",
              "The name looks made by a program (DGA): long, mixed and hard to pronounce. This is only a hint.",
              LINKS, "Medium", (_number("length", "Shortest name to judge", 16, 12, 10, 7, 40, "letters"),
                                _number("score", "How random it must look", 80, 70, 60, 30, 100, "of 100")),
              tag="c2_domain"),

    # ------------------------------------------------------------------ QR codes
    Rule("qr_code", "QR code in the mail", "A picture in the mail contains a readable QR code.", QR, "Low"),
    Rule("qr_link", "QR code opens a link", "The QR code contains a web address, so the link is hidden from the reader.",
         QR, "Medium", tag="phishing_link"),
    Rule("qr_phishing", "QR code phishing (quishing)",
         "The QR code opens a link, and the mail asks to log in, verify, pay or scan.", QR, "High",
         options=(Option("words", "Words in the mail", "items", _same(
             "scan", "verify", "login", "log in", "sign in", "password", "mfa", "2fa", "authenticat", "account",
             "expire", "suspend", "invoice", "payment", "payroll", "docusign"), other="word",
             example="own word or phrase"),), tag="credential_harvesting"),
    Rule("qr_payload", "QR code does something else", "The QR code joins a Wi-Fi, calls, sends an SMS, pays or logs in.",
         QR, "Medium", options=(Option("types", "Contents", "items", (
             ("wifi:", "Joins a Wi-Fi"), ("tel:", "Calls a number"), ("sms", "Sends an SMS"),
             ("bitcoin:", "Pays in Bitcoin"), ("ethereum:", "Pays in Ethereum"), ("otpauth:", "Adds a login code"),
             ("javascript:", "Runs a script"), ("data:", "Contains a page or file"), ("intent:", "Opens an Android app"),
             ("wa.me", "Opens WhatsApp")), other="pattern", example="own start of the text, e.g. upi:"),)),
    _advanced("qr_redirect", "QR code hides its target", "The QR code uses a short link or a link that forwards.", QR,
              "Medium"),
    _advanced("qr_brand", "QR code copies a brand", "The site in the QR code looks like a protected brand.", QR, "High",
              tag="masquerading"),
    _advanced("qr_disguised", "QR code with a disguised address",
              "The address in the QR code uses tricks, an IP address or foreign letters.", QR, "High"),
    _advanced("qr_multiple", "Several QR codes", "The mail has more than one QR code.", QR, "Low",
              (_fixed("least", "QR codes needed", 2, 2, 20),)),
    _advanced("qr_known_bad", "QR code opens a known bad address",
              "The address in the QR code is on your blacklist or was reported by a lookup service.", QR, "High",
              needs="The blacklist works offline. Reports need an online lookup.", tag="malware_delivery"),

    # ------------------------------------------------------------------ files
    _existing("dangerous_attachment", "Dangerous attachment type", "A program, script or disk image, e.g. .exe, .js, .iso.",
              FILES, "High", (Option("types", "File types", "items", other="extension", example="own type, e.g. .apk",
                                     from_file="dangerous_attachment.extensions"),)),
    _existing("double_extension", "Attachment with a double extension",
              "A dangerous file that looks harmless, e.g. invoice.pdf.exe.", FILES, "High",
              (Option("types", "Last file types that count", "items", other="extension", example="own type, e.g. .apk",
                      from_file="dangerous_attachment.extensions"),)),
    _existing("macro_attachment", "Office file type with macros", "e.g. .docm, .xlsm, .pptm.", FILES, "Medium",
              (Option("types", "File types", "items", other="extension", example="own type, e.g. .xlam",
                      from_file="dangerous_attachment.macro_extensions"),)),
    _existing("any_attachment", "Any attachment", "The mail has at least one attached file, whatever its type.", FILES,
              "Low"),
    Rule("file_type_mismatch", "File is not what its name says",
         "The content has a different type than the ending of the name.", FILES, "Medium", tag="masquerading"),
    Rule("file_is_program", "Program, whatever its name", "The content is a program or a shell script.", FILES, "High",
         tag="user_execution_attachment"),
    Rule("archive_dangerous", "Dangerous file inside an archive", "A .zip or .tar.gz contains a program or script.",
         FILES, "High", options=(Option("types", "File types", "items", other="extension", example="own type, e.g. .apk",
                                        from_file="dangerous_attachment.extensions"),)),
    Rule("archive_locked", "File locked with a password",
         "Virus scanners cannot look into it. Also used for normal private files.", FILES, "Medium"),
    Rule("file_test_virus", "Antivirus test file (EICAR)", "The harmless standard file for testing virus scanners.",
         FILES, "High"),
    Rule("macro_content", "Office file that contains macros", "Macros were found inside the file, whatever its name.",
         FILES, "Medium", tag="macro_execution"),
    Rule("html_attachment", "Web page as attachment", "An attached page opens on the computer and avoids web filters.",
         FILES, "Medium"),
    _advanced("html_attachment_form", "Attached page asks for a password", "A login form inside an attached web page.",
              FILES, "High", tag="credential_harvesting"),
    _advanced("archive_suspicious", "Unusual archive", "Archives inside archives, or a file that grows enormously when "
              "opened (zip bomb).", FILES, "Medium",
              (_number("grows", "Unpacked size, times larger", 500, 100, 50, 10, 10000),)),
    _advanced("office_trick", "Office file with hidden content", "Loads a template from the web or carries other objects.",
              FILES, "High", (Option("tricks", "What to look for", "items", (
                  ("remote_template", "Template or object loaded from the web"),
                  ("embedded_object", "Embedded program or object"), ("dde", "Command in a field (DDE)"),
                  ("excel4_macro", "Old Excel 4 macro"))),), tag="user_execution_attachment"),
    _advanced("pdf_active", "PDF that does something", "The PDF contains a script, starts a program or carries a file.",
              FILES, "Medium", (Option("marks", "What to look for", "items", (
                  ("javascript", "Script"), ("launch", "Starts a program"), ("embedded", "File inside"),
                  ("form", "Sends a form"), ("open_action", "Acts when opened (very common in normal files)"))),)),
    _advanced("hidden_program", "Program hidden in another file", "A Windows program is hidden inside a file of another "
              "type.", FILES, "High", tag="masquerading"),
    _advanced("filename_trick", "File name with a trick", "Reversed text direction, many spaces or invisible letters "
              "hide the real ending.", FILES, "High", tag="masquerading_double_extension"),

    # ------------------------------------------------------------------ indicators
    _existing("homoglyph_domain", "Look-alike characters in a domain",
              "Letters swapped for similar ones to copy a protected brand, e.g. paypa1.com.", INDICATOR, "High"),
    _existing("typosquat_domain", "Misspelled brand domain",
              "One or two letters away from a protected brand, e.g. paypall.com.", INDICATOR, "High",
              (Option("distance", "Letters that may differ", "number", low=1, high=3,
                      from_file="lookalike.levenshtein_threshold"),)),
    _existing("ioc_frequency", "Seen in many mails", "The indicator is in more than one mail. The points grow with the "
              "number of mails.", INDICATOR, "Low", (_fixed("least", "Mails needed", 2, 2, 1000),)),
    _existing("virustotal", "VirusTotal detections", "Antivirus engines flag the indicator.", INDICATOR, "High",
              (_fixed("least", "Engines needed", 0, 0, 100),), _LOOKUP),
    _existing("abuseipdb", "AbuseIPDB reports", "The IP was reported for abuse.", INDICATOR, "High",
              (_fixed("least", "Confidence needed", 0, 0, 100, "%"),), _LOOKUP),
    _existing("domain_age", "New domain", "The domain was registered a short time ago.", INDICATOR, "Medium",
              (Option("days", "Younger than", "number", low=1, high=365, unit="days",
                      from_file="domain_age.young_domain_days"),), _LOOKUP),
    _existing("abusech", "Known malware (abuse.ch)", "Listed by URLhaus, ThreatFox or MalwareBazaar.", INDICATOR, "High",
              needs=_LOOKUP),
    _existing("otx", "AlienVault OTX threat reports", "Community reports mention the indicator.", INDICATOR, "Medium",
              needs=_LOOKUP),
    _existing("shodan", "Risky server (Shodan)", "The IP has malicious or suspicious tags, or known weaknesses.",
              INDICATOR, "Medium", needs=_LOOKUP),
    _existing("hidden_sender", "Tor, VPN or proxy address", "The IP hides who is really behind it.", INDICATOR, "Medium",
              needs=_LOOKUP),

    # ------------------------------------------------------------------ headers
    _existing("message_id_missing", "No Message-ID", "Every normal mail program adds one.", HEADERS, "Low"),
    _existing("message_id_mismatch", "Message-ID from another domain",
              "The Message-ID was created by a different domain than the sender's.", HEADERS, "Low"),
    _existing("no_received", "No Received headers", "The delivery path is unknown.", HEADERS, "Low"),
    _existing("hop_forged", "Server name may be forged", "A receiving server could not confirm the name the sender gave.",
              HEADERS, "Medium"),
    _existing("hop_time_reversed", "Delivery times run backwards",
              "A server has a time before the previous one: a wrong clock or a forged line.", HEADERS, "Low"),
    _existing("date_far_off", "Date far from the first delivery",
              "The Date header is more than a day away from the first server's time.", HEADERS, "Low"),

    # ------------------------------------------------------------------ content
    Rule("crypto_wallet", "Crypto wallet address", "A Bitcoin or Ethereum address in the text, typical for blackmail "
         "mails. Bitcoin addresses are checked, so random text does not match.", CONTENT, "Medium"),
    Rule("content_words", "Words in the mail text", "Finds your own words or patterns in the text of the mail.", CONTENT,
         "Low", options=(Option("patterns", "Words to look for", "items", (
             ("blackmail", "Blackmail (recorded you, webcam, pay in bitcoin)"),
             ("gift_cards", "Buy gift cards and send the codes"),
             ("bank_change", "Changed bank details"),
             ("secret", "Keep this secret / do not call me")), other="pattern", example="own word or phrase"), OTHER_MATCH)),
    _advanced("paste_and_run", "\"Paste this command\" trick (ClickFix)",
              "The mail tells the reader to open Windows + R or a terminal and paste something.", CONTENT, "High",
              _patterns("paste_and_run"), tag="user_execution_link"),

    # ------------------------------------------------------------------ commands
    _advanced("powershell_activity", "Suspicious PowerShell", "PowerShell commands that hide, download or run code.",
              COMMANDS, "High", _patterns("powershell_activity"), tag="powershell_execution"),
    _advanced("lolbin_command", "Windows tools used for attacks",
              "Normal Windows programs are used to download or start something (living off the land).", COMMANDS, "High",
              _patterns("lolbin_command"), tag="script_execution"),
    _advanced("fileless_memory", "Code that runs only in memory", "Signs of fileless malware in a script or command.",
              COMMANDS, "High", _patterns("fileless_memory"), tag="powershell_execution"),
    _advanced("persistence_command", "Command that stays after a restart",
              "Adds a task, service or start-up entry.", COMMANDS, "High", _patterns("persistence_command")),
    _advanced("process_injection", "Code for process injection", "Functions that put code into another program.",
              COMMANDS, "High", _patterns("process_injection")),
    _advanced("credential_theft", "Password theft command", "Commands that copy saved passwords.", COMMANDS, "High",
              _patterns("credential_theft")),
    _advanced("lateral_movement", "Command for other computers", "Commands that start programs on other computers.",
              COMMANDS, "High", _patterns("lateral_movement")),

    # ------------------------------------------------------------------ hiding
    _advanced("base64_payload", "Hidden base64 content", "A long base64 text is unpacked and contains something active.",
              EVASION, "High", (Option("kinds", "Contents that count", "items", tuple(BASE64_KINDS.items())),)),
    _advanced("script_obfuscation", "Scrambled script", "Code written so that nobody can read it.", EVASION, "Medium",
              _patterns("script_obfuscation"), tag="script_execution"),
    _advanced("html_smuggling", "File built by a web page (HTML smuggling)",
              "The page puts a hidden file together on the computer.", EVASION, "High", _patterns("html_smuggling"),
              tag="html_smuggling"),
    _advanced("hidden_text", "Invisible text", "Text in the mail that the reader cannot see, often used to fool filters.",
              EVASION, "Low", (_number("least", "Hidden characters needed", 600, 300, 100, 1, 100000),)),
    _advanced("invisible_chars", "Words split by invisible characters",
              "Characters without width inside words, so that filters do not find them.", EVASION, "Medium",
              (_number("least", "Places needed", 10, 4, 1, 1, 10000),)),

    # ------------------------------------------------------------------ web attacks
    _advanced("web_sqli", "SQL injection", "Database commands in a link.", WEB, "High", _patterns("web_sqli", True)),
    _advanced("web_xss", "Cross-site scripting (XSS)", "Script code in a link.", WEB, "High", _patterns("web_xss", True)),
    _advanced("web_command_injection", "Command injection", "System commands in a link.", WEB, "High",
              _patterns("web_command_injection", True)),
    _advanced("web_ssrf", "Server-side request forgery (SSRF)", "The link makes a server open an internal address.", WEB,
              "High", _patterns("web_ssrf", True)),
    _advanced("web_path_traversal", "Path traversal", "The link climbs out of the web folder with ../", WEB, "Medium",
              _patterns("web_path_traversal", True)),
    _advanced("web_lfi", "Local file inclusion (LFI)", "The link asks for a system file of the server.", WEB, "High",
              _patterns("web_lfi", True)),
    _advanced("web_rfi", "Remote file inclusion (RFI)", "The link makes a server load a script from another site.", WEB,
              "High", _patterns("web_rfi", True)),
    _advanced("web_xxe", "XML external entity (XXE)", "XML that reads files or addresses. Attached XML and SVG files are "
              "checked too.", WEB, "High", _patterns("web_xxe", True)),
    _advanced("web_ssti", "Template injection (SSTI, Log4Shell)", "Template code in a link.", WEB, "High",
              _patterns("web_ssti", True)),
    _advanced("web_deserialization", "Unsafe object data", "Packed program objects (Java, PHP, .NET, Node.js).", WEB,
              "High", _patterns("web_deserialization", True)),
    _advanced("web_auth_bypass", "Login bypass", "Values that try to skip a login.", WEB, "Medium",
              _patterns("web_auth_bypass", True)),
)

RULE_BY_KEY: dict[str, Rule] = {r.key: r for r in RULES}


@dataclass(frozen=True)
class Unavailable:
    name: str
    needs: str
    instead: str = ""            # the nearest rule that works


#: techniques that leave no trace in a mail file
UNAVAILABLE: tuple[Unavailable, ...] = (
    Unavailable("Malicious landing page, real redirect target",
                "The page must be opened in a sandbox browser. MailIntel never opens a link of a mail.",
                "Link rules, VirusTotal and URLhaus lookups"),
    Unavailable("Malware signature database", "A maintained signature set with an engine such as ClamAV or YARA.",
                "File hash lookups (VirusTotal, abuse.ch) and file rules"),
    Unavailable("Polymorphic malware", "Running the file in a sandbox, or many samples of one family.",
                "Hidden program, scrambled script"),
    Unavailable("DNS tunnelling and unusual DNS answers", "DNS query logs of the network."),
    Unavailable("Beaconing and unusual network traffic", "Firewall, proxy or NetFlow logs over time.",
                "Service abused by malware"),
    Unavailable("Fileless malware, process injection or persistence while it runs",
                "Process and registry events of the computer (EDR or Sysmon).",
                "The same techniques are found in commands and scripts inside a mail"),
    Unavailable("Lateral movement on the network", "Windows logon events and network logs.",
                "Command for other computers"),
    Unavailable("Suspicious browser behaviour", "Events of the browser or a browser extension."),
    Unavailable("Suspicious API requests", "Logs of the web server or API gateway.", "Web attack code in links"),
)
