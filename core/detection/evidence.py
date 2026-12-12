"""
core/detection/evidence.py
Facts taken from a mail while it is read, for the detection rules.

The content of attachments and the HTML code are not kept after reading (only the
text of the mail is), so everything a rule may need to know about them is written
down here once as small facts: the real file type, the names inside an archive,
links whose text names another site, the text of QR codes, ...

The facts do not depend on the user's settings.  Switching a rule on later
therefore works for a scan that is already open or was saved before.

Files are only looked at in memory.  Nothing is run, unpacked to disk or downloaded.
"""
from __future__ import annotations

import base64
import binascii
import gzip
import io
import logging
import os
import re
import tarfile
import zipfile
from email.message import EmailMessage
from html.parser import HTMLParser
from typing import Any

from core.ioc.normalize import domain_from_url, normalize_domain

from .patterns import code_findings

logger = logging.getLogger(__name__)

MAX_NAMES = 200              # names kept of one archive
MAX_PART = 2_000_000         # bytes read of one file inside an Office file
MAX_UNPACKED = 20_000_000    # bytes unpacked of one .gz file
MAX_IMAGES = 25              # pictures of one mail that are searched for QR codes
MAX_LIST = 50

# ---------------------------------------------------------------------------
# Real file type
# ---------------------------------------------------------------------------

_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"\x7fELF", "linux program"),
    (b"\xca\xfe\xba\xbe", "java or mac program"),
    (b"\xcf\xfa\xed\xfe", "mac program"),
    (b"\xce\xfa\xed\xfe", "mac program"),
    (b"%PDF", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "old office"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b", "gzip"),
    (b"MSCF", "cab"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "shortcut"),
    (b"{\\rtf", "rtf"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
)
#: real types that are programs
PROGRAM_TYPES = frozenset({"windows program", "linux program", "mac program", "java or mac program", "script program"})

#: extension -> real types that fit it (other extensions are not judged)
EXPECTED_TYPES: dict[str, frozenset[str]] = {
    **dict.fromkeys((".pdf",), frozenset({"pdf"})),
    **dict.fromkeys((".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".zip", ".jar", ".odt", ".ods"),
                    frozenset({"zip", "old office"})),            # protected Office files are "old office"
    **dict.fromkeys((".doc", ".xls", ".ppt"), frozenset({"old office", "rtf", "zip", "html", "text"})),
    **dict.fromkeys((".rtf",), frozenset({"rtf"})),
    **dict.fromkeys((".png", ".jpg", ".jpeg", ".gif"), frozenset({"png", "jpeg", "gif", "picture"})),
    **dict.fromkeys((".txt", ".csv", ".ics", ".eml"), frozenset({"text", "html"})),
    **dict.fromkeys((".rar",), frozenset({"rar"})),
    **dict.fromkeys((".7z",), frozenset({"7z"})),
    **dict.fromkeys((".gz", ".tgz"), frozenset({"gzip"})),
}

_TEXT_EXTENSIONS = frozenset({
    ".html", ".htm", ".xhtml", ".shtml", ".svg", ".xml", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".ps1",
    ".bat", ".cmd", ".sh", ".py", ".txt", ".csv", ".json", ".ics", ".url", ".sct", ".rtf"})
_HTML_EXTENSIONS = frozenset({".html", ".htm", ".xhtml", ".shtml", ".svg", ".hta"})
_ARCHIVE_EXTENSIONS = frozenset({".zip", ".rar", ".7z", ".gz", ".tgz", ".tar", ".cab", ".iso", ".img", ".ace", ".arj"})
_EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR" + b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
_DOS_TEXT = b"This program cannot be run in DOS mode"


def real_type(data: bytes) -> str:
    """What the first bytes say the file is (``""`` = unknown)."""
    if data[:2] == b"MZ":
        return "windows program"
    for start, name in _MAGIC:
        if data.startswith(start):
            return name
    if len(data) > 32774 and data[32769:32774] == b"CD001":
        return "disk image"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP" or data[:2] == b"BM" or data[:4] in (b"II*\x00", b"MM\x00*"):
        return "picture"
    if b"%PDF-" in data[:1024]:
        return "pdf"
    head = data[:2048]
    if data[:2] == b"#!":
        return "script program"
    if head and b"\x00" not in head:
        low = head.lower()
        return "html" if b"<html" in low or b"<!doctype html" in low else "text"
    return ""


# ---------------------------------------------------------------------------
# Attachments
# ---------------------------------------------------------------------------

def attachment_facts(filename: str, data: bytes) -> dict[str, Any]:
    """Facts about one attachment; only what was found is in the result."""
    facts: dict[str, Any] = {}
    ext = os.path.splitext(filename.lower())[1]
    kind = real_type(data)
    if kind:
        facts["real_type"] = kind
    for step in (_archive_facts, _office_facts, _pdf_facts):
        try:
            facts.update(step(data, kind))
        except Exception as exc:  # noqa: BLE001 - a broken or hostile file costs only this step
            logger.debug("%s: %s failed: %s", filename, step.__name__, exc)
    if _EICAR in data[:MAX_PART]:
        facts["test_virus"] = True
    if kind not in PROGRAM_TYPES and kind not in ("zip", "gzip") and _DOS_TEXT in data:
        facts["hidden_program"] = True
    if ext in _TEXT_EXTENSIONS or kind in ("html", "text", "script program"):
        text = data[:MAX_PART].decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
        code = code_findings(text)
        if code:
            facts["code"] = code
        if ext in _HTML_EXTENSIONS or kind == "html":
            facts["html"] = True
            page = html_facts(text)
            if page.get("password_form"):
                facts["password_form"] = page["password_form"]
    return facts


def _archive_facts(data: bytes, kind: str) -> dict[str, Any]:
    names: list[str] = []
    facts: dict[str, Any] = {}
    if kind == "zip":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            files = archive.infolist()[:5000]
            if any(f.filename == "[Content_Types].xml" for f in files):
                return {}                                  # an Office file, not an archive
            names = [f.filename for f in files if not f.is_dir()]
            if any(f.flag_bits & 1 for f in files):
                facts["locked"] = True
            unpacked = sum(f.file_size for f in files)
            facts["grows"] = round(unpacked / max(1, len(data)))
    elif kind == "gzip":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as packed:
            start = packed.read(MAX_UNPACKED)              # never more: a small file can unpack to many GB
        try:
            with tarfile.open(fileobj=io.BytesIO(start), mode="r:") as tar:
                for member in tar:
                    if member.isfile():
                        names.append(member.name)
                    if len(names) >= MAX_NAMES:
                        break
        except (tarfile.TarError, EOFError, OSError):
            if not names and real_type(start) in PROGRAM_TYPES:
                facts["hidden_program"] = True
    elif kind in ("rar", "7z"):
        facts["not_opened"] = kind                         # Python cannot list these
    if names:
        facts["names"] = names[:MAX_NAMES]
        inner = [n for n in names if os.path.splitext(n.lower())[1] in _ARCHIVE_EXTENSIONS]
        if inner:
            facts["inner_archives"] = inner[:10]
    return facts


_EXTERNAL_RE = re.compile(rb"<Relationship\b[^>]{0,2000}>", re.IGNORECASE)


def _office_facts(data: bytes, kind: str) -> dict[str, Any]:
    tricks: list[str] = []
    facts: dict[str, Any] = {}
    if kind == "zip":
        with zipfile.ZipFile(io.BytesIO(data)) as office:
            files = {f.filename: f for f in office.infolist()[:5000]}
            if "[Content_Types].xml" not in files:
                return {}
            lowered = [n.lower() for n in files]
            if any(n.endswith("vbaproject.bin") for n in lowered):
                facts["macros"] = True
            if any("/embeddings/" in n and n.endswith(".bin") for n in lowered):
                tricks.append("embedded_object")
            if any(n.startswith("xl/macrosheets/") for n in lowered):
                tricks.append("excel4_macro")
            read = 0
            for name, info in files.items():
                if read > 4 * MAX_PART or info.flag_bits & 1:
                    break
                low = name.lower()
                if low.endswith(".rels"):
                    content = office.open(info).read(MAX_PART)
                    read += len(content)
                    for match in _EXTERNAL_RE.finditer(content):
                        tag = match.group(0).lower()
                        if b'targetmode="external"' in tag and (
                                b"/attachedtemplate" in tag or b"/oleobject" in tag or b"/frame" in tag):
                            tricks.append("remote_template")
                elif low in ("word/document.xml", "xl/workbook.xml"):
                    content = office.open(info).read(MAX_PART)
                    read += len(content)
                    if b"DDEAUTO" in content or re.search(rb"instrText[^<]{0,200}>\s{0,5}DDE\b", content):
                        tricks.append("dde")
    elif kind == "old office":
        wide = "_VBA_PROJECT".encode("utf-16-le")
        if wide in data:
            facts["macros"] = True
        if "Ole10Native".encode("utf-16-le") in data:
            tricks.append("embedded_object")
        if "EncryptedPackage".encode("utf-16-le") in data:
            facts["locked"] = True
    elif kind == "rtf" and re.search(rb"\\objdata|\\objupdate", data[:MAX_PART * 2]):
        tricks.append("embedded_object")
    if tricks:
        facts["office"] = list(dict.fromkeys(tricks))
    return facts


_PDF_MARKS = (("javascript", (b"/JavaScript", b"/JS ", b"/JS(", b"/JS<")), ("launch", (b"/Launch",)),
              ("embedded", (b"/EmbeddedFile",)), ("open_action", (b"/OpenAction",)), ("form", (b"/SubmitForm",)))


def _pdf_facts(data: bytes, kind: str) -> dict[str, Any]:
    if kind != "pdf":
        return {}
    # names can be written with #xx codes to hide them: /J#61vaScript
    plain = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), data) if b"#" in data else data
    found = [name for name, marks in _PDF_MARKS if any(mark in plain for mark in marks)]
    facts: dict[str, Any] = {"pdf": found} if found else {}
    if b"/Encrypt" in plain:
        facts["locked"] = True
    return facts


# ---------------------------------------------------------------------------
# HTML body
# ---------------------------------------------------------------------------

_HIDDEN_RE = re.compile(r"display\s{0,3}:\s{0,3}none|visibility\s{0,3}:\s{0,3}hidden|font-size\s{0,3}:\s{0,3}0(?:px|pt|em|%)?\s{0,3}(?:;|$)"
                        r"|opacity\s{0,3}:\s{0,3}0(?:\.0)?\s{0,3}(?:;|$)", re.IGNORECASE)
_VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"})
_SITE_RE = re.compile(r"(?:https?://)?((?:[a-z0-9\-]{1,63}\.){1,6}[a-z]{2,20})(?:[/?#:]\S{0,500})?", re.IGNORECASE)
#: text such as "report.pdf" looks like a site name but is a file
_FILE_ENDINGS = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".zip", ".txt", ".jpg", ".png", ".html", ".exe", ".csv")


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []             # address, text
        self.other_links: list[str] = []
        self.images: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.loose_password = False
        self.hidden_chars = 0
        self._href: str | None = None
        self._text: list[str] = []
        self._stack: list[tuple[str, bool]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {k: (v or "").strip() for k, v in attrs}
        for name in ("href", "src", "action"):
            address = values.get(name, "")
            scheme = address.split(":", 1)[0].lower() if ":" in address[:40] else ""
            if scheme and scheme not in ("http", "https", "ftp", "mailto", "tel", "cid") and scheme.isascii():
                if scheme == "data" and name == "src":
                    if address[:40].lower().startswith("data:image/") and len(self.images) < MAX_IMAGES:
                        self.images.append(address)
                else:
                    self.other_links.append(address[:200])
        if tag == "a":
            self._close_link()
            self._href, self._text = values.get("href", ""), []
        elif tag == "form":
            self.forms.append({"action": values.get("action", "")[:500], "password": False})
        elif tag == "input" and values.get("type", "").lower() == "password":
            if self.forms:
                self.forms[-1]["password"] = True
            else:
                self.loose_password = True
        if tag not in _VOID and len(self._stack) < 500:
            hidden = bool(self._stack and self._stack[-1][1]) or bool(_HIDDEN_RE.search(values.get("style", "")))
            self._stack.append((tag, hidden or tag in ("style", "script", "head", "title")))

    def handle_endtag(self, tag: str) -> None:
        if tag == "a":
            self._close_link()
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag:
                del self._stack[i:]
                break

    def _close_link(self) -> None:
        if self._href:
            self.links.append((self._href, " ".join("".join(self._text).split())))
        self._href = None

    def handle_data(self, data: str) -> None:
        if self._href is not None:
            self._text.append(data)
        if self._stack and self._stack[-1][1] and not any(t in ("style", "script", "head", "title")
                                                          for t, _ in self._stack):
            self.hidden_chars += len("".join(data.split()))


def _read_page(html: str) -> _Page:
    page = _Page()
    try:
        page.feed(html[:MAX_PART])
        page.close()
    except Exception as exc:  # noqa: BLE001 - keep what was read of broken HTML
        logger.debug("HTML not read completely: %s", exc)
    page._close_link()
    return page


def html_facts(html: str) -> dict[str, Any]:
    """Facts about a page: links that show another site, password forms, hidden text, unusual links."""
    if not html:
        return {}
    return _page_facts(_read_page(html))


def _page_facts(page: _Page) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    other_text = []
    for address, text in page.links:
        match = _SITE_RE.fullmatch(text)
        shown = normalize_domain(match.group(1)) if match and not text.lower().endswith(_FILE_ENDINGS) else None
        real = domain_from_url(address)
        if shown and real and shown != real and not real.endswith("." + shown) and not shown.endswith("." + real):
            other_text.append([shown, address[:500]])
    if other_text:
        facts["other_text"] = other_text[:MAX_LIST]
    forms = [f["action"] or "(no address)" for f in page.forms if f["password"]]
    if page.loose_password:
        forms.append("(no form)")
    if forms:
        facts["password_form"] = forms[:10]
    if page.other_links:
        facts["other_links"] = list(dict.fromkeys(page.other_links))[:MAX_LIST]
    if page.hidden_chars:
        facts["hidden_chars"] = page.hidden_chars
    return facts


# ---------------------------------------------------------------------------
# The whole mail
# ---------------------------------------------------------------------------

#: characters that take no space: zero-width space / joiners, word joiner, soft hyphen, BOM
_INVISIBLE_RE = re.compile("[​‌‍⁠­﻿]")


def mail_evidence(msg: EmailMessage, body_plain: str, body_html: str, urls: list[str],
                  read_qr: bool = True) -> dict[str, Any]:
    """Facts about a mail (see the top of this file)."""
    facts: dict[str, Any] = {}
    if urls:
        facts["urls"] = urls[:2000]
    page = _read_page(body_html) if body_html else None
    if page is not None:
        facts.update(_page_facts(page))
        code = code_findings(body_html)
        if code:
            facts["code"] = code
    # joiners are normal in some alphabets and emoji: count only those next to Latin letters
    invisible = len(re.findall(r"(?<=[A-Za-z])[​‌‍⁠­﻿]+(?=[A-Za-z])",
                               (body_html or body_plain)[:MAX_PART]))
    if invisible:
        facts["invisible_chars"] = invisible
    if read_qr:
        codes = _qr_codes(msg, page.images if page else [])
        if codes:
            facts["qr"] = codes
    return facts


def _qr_codes(msg: EmailMessage, data_images: list[str]) -> list[str]:
    from .qr import read_qr_codes

    pictures: list[bytes] = []
    for part in msg.walk():
        if part.get_content_maintype() == "image" or \
                str(part.get_filename() or "").lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp")):
            try:
                data = part.get_payload(decode=True)
            except Exception:  # noqa: BLE001 - malformed part
                continue
            if isinstance(data, bytes) and data:
                pictures.append(data)
    for address in data_images:
        head, _, content = address.partition(",")
        if "base64" in head.lower():
            try:
                pictures.append(base64.b64decode(content + "=" * (-len(content) % 4)))
            except (binascii.Error, ValueError):
                continue
    found: list[str] = []
    for picture in list(dict.fromkeys(pictures))[:MAX_IMAGES]:
        for text in read_qr_codes(picture):
            if text not in found:
                found.append(text[:3000])
    return found


def invisible_removed(text: str) -> str:
    """Text without characters that cannot be seen (they are used to split words)."""
    return _INVISIBLE_RE.sub("", text)
