"""Name normalisation shared by identification, planning and the gate."""
from __future__ import annotations

import re
import unicodedata

_TRAILING_PAREN = re.compile(r"\s*\([^()]*\)\s*$")
_VERSION = re.compile(r"(?<![\w.])v?\d+(?:\.\d+)+(?![\w.])")
_GUID = re.compile(r"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$")
_REQUEST_NOISE = re.compile(
    r"(?i)\b(please|pls|plz|can you|could you|would you|get rid of|uninstall|remove|delete|erase|the app|app|"
    r"application|program|from this pc|from my pc|for me)\b|"
    r"(앱을|앱|프로그램을|프로그램|삭제해\s*줘|삭제해줘|삭제|제거해\s*줘|제거해줘|제거|지워\s*줘|지워줘|없애\s*줘|좀)|[?!.,\"'`]")


# Characters a person cannot see or that reorder or break a line: control characters, bidirectional controls,
# zero-width and invisible fillers, line and paragraph separators, variation selectors, tag characters (which can carry
# text a model reads and a person does not), unpaired surrogates and private-use characters.
UNSAFE = re.compile(
    "[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f"
    "\u2028-\u202e\u2060-\u206f\u2800\u3164\ud800-\udfff\ue000-\uf8ff\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
    "\U0001d173-\U0001d17a\U000e0000-\U000e0fff\U000f0000-\U0010ffff]")


def escape_unsafe(text: str) -> str:
    """The text with every unsafe character written as a visible `\\uXXXX` escape."""
    def esc(m: re.Match) -> str:
        cp = ord(m.group(0))
        return f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}"
    return UNSAFE.sub(esc, text or "")


def first_line(text: str) -> str:
    return (text or "").splitlines()[0] if text else ""


def label(text: str) -> str:
    """Lowercase words of a name: NFKC, first line only, trailing '(x64)'-style suffix and version numbers removed,
    every non-word character treated as a space. `Orbit Studio 3.2 (x64)` -> `orbit studio`."""
    s = unicodedata.normalize("NFKC", first_line(text))
    while _TRAILING_PAREN.search(s):
        s = _TRAILING_PAREN.sub("", s)
    s = _VERSION.sub(" ", s)
    s = re.sub(r"[\W_]+", " ", s.casefold())
    return " ".join(s.split())


def compact(text: str) -> str:
    return label(text).replace(" ", "")


def tokens(text: str) -> set[str]:
    return set(label(text).split())


def is_guid(text: str) -> bool:
    return bool(_GUID.match(text or ""))


def request_name(request: str) -> str:
    return " ".join(_REQUEST_NOISE.sub(" ", request or "").split())


_COMMAND_HEAD = re.compile(r"(?i)^\s*(?:(?:please|pls|plz|kindly|can you|could you|would you)\s+)*"
                           r"(?:get rid of|uninstall|remove|delete|erase)\s+(?:the\s+)?")
_COMMAND_TAIL = re.compile(r"(?i)(?:\s+(?:from (?:this|my) (?:pc|computer)|for me|please|pls|plz)\s*[?!.]*"
                           r"|\s*(?:좀\s*)?(?:삭제|제거|지워|없애)\s*(?:해\s*)?(?:줘|주세요|줄래|줘요)?\s*[?!.]*|\s*[?!.]+)\s*$")


def request_literal(request: str) -> str:
    """The request with only the command around the name taken off: `remove Harbor Viewer App` ->
    `Harbor Viewer App`. `request_name` goes further and also drops words such as `app` and `program` wherever they
    stand, which turns that request into `Harbor Viewer`. The literal form is tried first, so that a program named
    `Harbor Viewer App` cannot send a request for itself to the installed `Harbor Viewer`."""
    s = _COMMAND_HEAD.sub("", first_line(request or ""), count=1)
    while True:
        cut = _COMMAND_TAIL.sub("", s, count=1)
        if cut == s:
            break
        s = cut
    return " ".join(s.split()).strip("\"'`")


def literal_key(text: str) -> str:
    """A name as written, for comparing with `request_literal`: only case and spacing are ignored."""
    return " ".join(unicodedata.normalize("NFKC", first_line(text or "")).casefold().split())


def product_folder(entry: str, names: set[str]) -> bool:
    """Match a whole product name, optionally followed by a known data role.

    Do not use label() here. It discards arbitrary trailing parentheticals.
    """
    if UNSAFE.search(entry):
        return False
    value = re.sub(r"[\s._-]+", "", unicodedata.normalize("NFKC", entry).casefold())
    roles = {"", "portable", "data", "cache", "log", "updatelog", "temp", "settings", "x64", "x86"}
    return any(len(n) >= 3 and value.startswith(n) and value[len(n):] in roles for n in names)


def related(entry_name: str, names: set[str]) -> bool:
    """True when a file or folder name evidently belongs to an app with the given (compact) names:
    equal, or the name followed by a separator-delimited suffix (`OrbitStudio-update.log`, `DemoMemoPortable`)."""
    c = compact(entry_name)
    if not c:
        return False
    for n in names:
        if len(n) < 3:
            continue
        if c == n or (c.startswith(n) and c[len(n):] in {"portable", "data", "cache", "log", "updatelog", "temp",
                                                         "settings", "x64", "x86"}):
            return True
        stem = entry_name.split(".", 1)[0]
        head = re.split(r"[-_]", stem, maxsplit=1)[0]
        if compact(stem) == n or (len(n) >= 5 and compact(head) == n):
            return True
    return False


# A distribution image may name the product and then add only packaging, version or platform details.  These
# suffixes are deliberately narrow: a file that merely discusses the product (a review, tutorial or backup) must
# not become deletion evidence just because its name starts with the product's name.
_DISTRIBUTION_EXTENSION = re.compile(
    r"(?i)\.(?:iso|img|dmg|vhd|vhdx|wim|esd|zip|7z|rar|exe|msi|msix|msixbundle|appx|appxbundle|cab)$")
_DISTRIBUTION_WORDS = tuple(sorted((
    "setup", "installer", "installation", "install", "portable", "bundle", "package", "media", "disc",
    "disk", "image", "offline", "windows", "win64", "win32", "x8664", "x64", "x86", "aarch64", "arm64",
    "amd64", "i386", "i686", "64bit", "32bit", "release",
), key=len, reverse=True))
_DISTRIBUTION_NUMBER_PREFIXES = ("version", "build", "ver", "v", "")
_DISTRIBUTION_SEPARATORS = frozenset("._-()+[] ")


def _distribution_suffix(suffix: str) -> bool:
    """Bounded suffix segmentation; numeric runs may precede an architecture such as ``64bit``."""
    reachable = bytearray(len(suffix) + 1)
    reachable[0] = 1
    for i in range(len(suffix)):
        if not reachable[i]:
            continue
        for word in _DISTRIBUTION_WORDS:
            if suffix.startswith(word, i):
                reachable[i + len(word)] = 1
        for prefix in _DISTRIBUTION_NUMBER_PREFIXES:
            if not suffix.startswith(prefix, i):
                continue
            j = i + len(prefix)
            while j < len(suffix) and "0" <= suffix[j] <= "9":
                j += 1
                reachable[j] = 1
    return bool(reachable[-1])


def distribution_name_match(text: str, names: set[str]) -> bool:
    """Whether a media basename or volume label names one of the given app aliases.

    Versions, installer words and platform suffixes may follow the alias.  The input is a basename or label, not a
    path; an unrelated trailing word is never discarded.  This is name evidence only, not proof that a file is safe
    to delete.
    """
    if not isinstance(text, str) or not 0 < len(text) <= 255 or UNSAFE.search(text):
        return False
    title = unicodedata.normalize("NFKC", text).strip()
    if not title or UNSAFE.search(title) or any(
        not (ch.isalnum() or ch in _DISTRIBUTION_SEPARATORS) for ch in title
    ):
        return False
    stem = _DISTRIBUTION_EXTENSION.sub("", title)
    candidate = re.sub(r"[\W_]+", "", stem.casefold())
    for name in names:
        if not isinstance(name, str) or UNSAFE.search(name):
            continue
        alias = compact(name)
        if len(alias) < 4 or not candidate.startswith(alias):
            continue
        suffix = candidate[len(alias):]
        if _distribution_suffix(suffix):
            return True
    return False


# Company-form words that publishers append but folder and key names usually drop (`Google LLC` -> `Google`).
LEGAL_FORMS = {"llc", "inc", "incorporated", "corp", "corporation", "ltd", "limited", "co", "company", "gmbh", "ag",
               "plc", "pty", "srl", "sro", "bv", "kk", "ab", "sa"}


def vendor_words(publisher: str) -> list[str]:
    return [w for w in label(publisher).split() if w not in LEGAL_FORMS]


def vendor_matches(folder_name: str, publisher: str) -> bool:
    """True when a folder or registry key name is the publisher's own name: equal after dropping company-form words,
    or the leading words of the publisher (`Zoom` for `Zoom Video Communications, Inc.`)."""
    pub = vendor_words(publisher)
    got = vendor_words(folder_name)
    if not pub or not got or len("".join(got)) < 3:
        return False
    return got == pub[:len(got)] or "".join(got) == "".join(pub)


def names_under_vendor(raw_names: tuple[str, ...], publisher: str, wanted: str | None = None) -> set[str]:
    """Compact product names valid directly below the publisher's folder: the usual names plus each name with the
    publisher's leading words removed (`Google Chrome` -> `chrome`, `Microsoft Teams` -> `teams`).

    The app writes both its publisher and its names. Publisher `Microsoft DemoMemo` with the name
    `Microsoft DemoMemo Outlook` would leave `outlook` and so claim `Microsoft\\Outlook`. When `wanted` (what the
    person asked for) is given, a shortened name counts only if it still holds every word of the request that is not
    one of the removed publisher words."""
    pub = vendor_words(publisher)
    want = label(wanted).split() if wanted else None
    out = set()
    for raw in raw_names:
        words = label(raw).split()
        out.add("".join(words))
        i = 0
        while i < len(pub) and i < len(words) and words[i] == pub[i]:
            i += 1
        if not 0 < i < len(words):
            continue
        rest = words[i:]
        if want is not None:
            j = 0
            while j < i and j < len(want) and want[j] == pub[j]:
                j += 1
            need = want[j:]
            if not need or not set(need) <= set(rest):
                continue
        out.add("".join(rest))
    return {n for n in out if len(n) >= 3}


def same_vendor(signer: str, publisher: str) -> bool:
    """True when a signer name and a publisher name are the same company: equal after dropping company-form words
    (`Microsoft` and `Microsoft Corporation`). A shared word such as `LLC` is not enough, and neither is a shared
    beginning: `Lakeside Tools Fan Club` is not `Lakeside Tools`."""
    a, b = vendor_words(signer or ""), vendor_words(publisher or "")
    if not a or not b or len("".join(a)) < 3:
        return False
    return a == b


def trusted_names(raw_names: tuple[str, ...], wanted: str, display: str) -> tuple[str, ...]:
    """The candidate's names that may be used to claim files, folders and registry keys.

    An app chooses every one of its names (display name, product name, file name, registry key name), so a name the
    person never typed proves nothing: a program called `DemoMemo` whose version resource says `Microsoft` must not
    get `AppData\\Microsoft`. Kept are names that contain every word of the request or begin with the requested
    name. When no name fits (the model matched the app), only the displayed name is kept, which is the name the
    person sees in the approval."""
    kept = request_tied(raw_names, wanted)
    return kept if kept else ((display,) if compact(display) else ())


def request_tied(raw_names: tuple[str, ...], wanted: str) -> tuple[str, ...]:
    """The names that hold every word of the request. A name written as one word (`ArborEditor`) also counts when
    it begins with the requested name, because its word boundaries cannot be seen."""
    w, tw = compact(wanted), tokens(wanted)
    kept = []
    for n in raw_names:
        cn, tn = compact(n), tokens(n)
        if not cn:
            continue
        if cn == w or (tw and tw <= tn) or (len(tn) == 1 and len(w) >= 3 and cn.startswith(w)):
            kept.append(n)
    return tuple(kept)


# Folder and key names that hold many products or the system itself. No app owns them, whatever it is called.
RESERVED = {compact(n) for n in (
    "Microsoft", "Windows", "Windows NT", "WindowsApps", "Windows Defender", "Packages", "Programs", "Temp", "Tmp",
    "Local", "LocalLow", "Roaming", "AppData", "Application Data", "Local Settings", "Common Files", "Package Cache",
    "Classes", "Policies", "Wow6432Node", "RegisteredApplications", "Clients", "ODBC", "Environment",
    "Users", "Public", "Default", "All Users", "Program Files", "ProgramData", "System32", "SysWOW64",
    "Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos", "OneDrive", "Start Menu", "Startup")}
# Directly below a `Microsoft` folder or key: credentials, keys and settings of Windows itself.
RESERVED_UNDER_MICROSOFT = {compact(n) for n in (
    "Windows", "Windows NT", "WindowsApps", "Windows Defender", "Protect", "Credentials", "Crypto",
    "SystemCertificates", "Vault", "Command Processor", "Internet Explorer", "Windows Script Host", "Active Setup",
    "IdentityCRL", "CLR")}


def reserved_entry(parts: list[str]) -> bool:
    """True when the first one or two names of a path below AppData, ProgramData or `HKCU\\Software` name a shared
    container instead of one app's data: `Microsoft`, `Policies\\Vendor`, `Microsoft\\Protect`. `Microsoft\\Teams`
    is one app's data."""
    if not parts:
        return False
    first = compact(parts[0])
    if len(parts) == 1:
        return first in RESERVED
    if first == "microsoft":
        return compact(parts[1]) in RESERVED_UNDER_MICROSOFT
    return first in RESERVED
