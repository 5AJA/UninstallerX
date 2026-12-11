"""Steps 2-3: collect candidates in code, identify the requested app (code first, model only when names differ)."""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from .hostapi import Host, UninstallRecord, is_within, name_of, norm_path, parent, path_key, split_command
from .names import UNSAFE, compact, escape_unsafe, first_line, is_guid, label, literal_key, request_literal, tokens

LEVELS = {"literal": -1, "exact": 0, "tokens": 1, "partial": 2, "none": 3}
NAMED = ("literal", "exact", "tokens")   # the request names this candidate
PORTABLE_AREAS = ("DESKTOP", "DESKTOP_DEFAULT", "DOWNLOADS", "DOWNLOADS_DEFAULT", "PROGRAMS")
SKIP_AREAS = ("WINDOWS", "PROGRAMFILES", "PROGRAMFILESX86", "PROGRAMDATA", "SELF")  # SELF: this program's own folder
RECOVERY_DIR = ".uninstallerx-recovery"
ROOT_SKIP_NAMES = {"system volume information", "recovery"}   # system folders directly below a drive root
MODEL_PAGE = 20
MODEL_PAGES = 5   # plus one deciding call when several pages each offer an answer
MODEL_REQUEST_CHARS = 500
_INSTALLER_SUFFIX = re.compile(r"(?i)(?:setup|install(?:er)?|uninstall(?:er)?|updat(?:e|er))(?:$|[._ -])")


def safe_text(text: str, limit: int = 80) -> str:
    """App-provided text for display or model input: first line, runs of spaces closed up, invisible, control and
    bidirectional characters written as visible escapes. A text over the limit keeps its beginning and its end, so
    that padding cannot push the part that matters out of sight."""
    s = escape_unsafe(" ".join(first_line(text or "").split()))
    if len(s) <= limit:
        return s
    tail = limit // 3
    return s[:limit - tail - 5] + " ... " + s[-tail:]


@dataclass(frozen=True)
class Candidate:
    cid: str
    kind: str                       # win32 | msi | portable | msix
    name: str
    publisher: str
    location: str | None
    exe: str | None
    record: UninstallRecord | None
    names: tuple[str, ...]
    match: str = "none"

    @property
    def actionable(self) -> bool:
        return self.kind != "msix"

    def view(self) -> dict:
        item = {"id": self.cid, "name": safe_text(self.name), "publisher": safe_text(self.publisher, 60),
                "type": self.kind}
        if self.kind == "portable" and self.exe:
            # The PE ProductName can be generic or shared by multiple portable copies. Keep the bounded path
            # visible to the identifying model so a request naming an enclosing folder can distinguish them.
            item["path"] = safe_text(self.exe, 180)
        return item

    def compact_names(self) -> set[str]:
        return {c for c in (compact(n) for n in self.names) if len(c) >= 3}


@dataclass
class ScanInfo:
    entries: int = 0
    limited: bool = False
    errors: int = 0
    areas: list[str] = field(default_factory=list)


def _match(wanted: str, names: tuple[str, ...], literal: str = "") -> str:
    """How well the request names a candidate. `literal` is the request as typed (see names.request_literal): a
    name equal to it, ignoring only case and spacing, ranks above every match found after normalisation."""
    w, tw = compact(wanted), tokens(wanted)
    lit = literal_key(literal)
    best = "none"
    for n in names:
        cn, tn = compact(n), tokens(n)
        if not cn:
            continue
        if lit and literal_key(n) == lit:
            level = "literal"
        elif cn == w:
            level = "exact"
        elif tw and tw <= tn:   # whole words only: "Chrome" must not match "ChromeSetup"
            level = "tokens"
        elif tw & tn:
            level = "partial"
        else:
            level = "none"
        if LEVELS[level] < LEVELS[best]:
            best = level
    return best


def _record_candidate(rec: UninstallRecord) -> tuple:
    v = rec.values
    command = v.get("UninstallString") if isinstance(v.get("UninstallString"), str) else ""
    kind = "msi" if v.get("WindowsInstaller") == 1 or command.strip().casefold().startswith("msiexec") else "win32"
    icon = v.get("DisplayIcon") if isinstance(v.get("DisplayIcon"), str) else None
    exe = None
    if icon:
        head = icon.split(",")[0].strip().strip('"')
        if head.casefold().endswith(".exe"):
            try:  # real records hold relative names, unexpanded variables and other junk here
                exe = norm_path(head)
            except ValueError:
                exe = None
    names = [first_line(rec.display_name)]
    if exe:
        names.append(name_of(exe).rsplit(".", 1)[0])
    if not is_guid(rec.key_name):
        names.append(rec.key_name)
    loc = v.get("InstallLocation") if isinstance(v.get("InstallLocation"), str) else None
    pub = v.get("Publisher") if isinstance(v.get("Publisher"), str) else ""
    return kind, first_line(rec.display_name), pub, loc, exe, tuple(n for n in names if n)


def record_files(rec: UninstallRecord) -> list[str]:
    """The executables an installation record names: its icon program and its uninstaller. Normalized; unusable
    values are left out."""
    out = []
    icon = rec.values.get("DisplayIcon")
    command = rec.values.get("UninstallString")
    heads = [icon.split(",")[0].strip().strip('"') if isinstance(icon, str) else None,
             split_command(command)[0] if isinstance(command, str) else None]
    for head in heads:
        if head and head.casefold().endswith(".exe"):
            try:
                out.append(norm_path(head))
            except ValueError:
                pass
    return out


def record_claims(rec: UninstallRecord) -> list[str]:
    """The folders an installation record points at: InstallLocation and the folders of its executables."""
    out = []
    loc = rec.values.get("InstallLocation")
    for claim in [loc.strip().strip('"') if isinstance(loc, str) and loc.strip() else None,
                  *(parent(f) for f in record_files(rec))]:
        try:
            if claim:
                out.append(norm_path(claim))
        except ValueError:
            pass
    return out


def _scan(host: Host, areas: list[str], depth: int, info: ScanInfo, limit: int, skip: list[str],
          fenced: list[str], open_areas: list[str], check_deadline: Callable[[], None] | None = None,
          on_path: Callable[[str], None] | None = None) -> list[str]:
    """Executables below the areas, level by level across all areas, so one large drive cannot use up the entry
    limit before the shallow levels of the others are read. Junctions are not entered. `skip` folders are never
    entered; `fenced` folders (the profiles root) are entered only below one of `open_areas`."""
    exes: list[str] = []
    seen: set[str] = set()
    frontier = list(areas)
    for _ in range(depth):
        nxt = []
        for d in frontier:
            if check_deadline is not None:
                check_deadline()
            if d.casefold() in seen:
                continue
            seen.add(d.casefold())
            try:
                items = host.list_dir(d)
            except OSError:
                info.errors += 1
                continue
            at_root = parent(d) == d
            for it in items:
                if check_deadline is not None:
                    check_deadline()
                if on_path is not None:
                    on_path(it.path)
                info.entries += 1
                if info.entries > limit:
                    info.limited = True
                    return exes
                name = name_of(it.path).casefold()
                if it.kind == "junction" or name.startswith(RECOVERY_DIR):
                    continue
                if at_root and (name in ROOT_SKIP_NAMES or name.startswith("$")):
                    continue   # only at a drive root: a folder called `Recovery` on the Desktop is searched
                if it.kind == "dir":
                    if any(is_within(it.path, s) for s in skip):
                        continue
                    if any(is_within(it.path, f) for f in fenced) and not any(is_within(it.path, a) for a in open_areas):
                        continue
                    nxt.append(it.path)
                elif name.endswith(".exe"):
                    exes.append(it.path)
        frontier = nxt
    return exes


def collect(host: Host, wanted: str, *, literal: str = "", max_entries: int = 100000,
            max_depth: int = 6, check_deadline: Callable[[], None] | None = None,
            on_path: Callable[[str], None] | None = None) -> tuple[list[Candidate], ScanInfo]:
    """Collect candidates, checking an optional job deadline during large enumerations.

    Individual Host calls are synchronous, so a call already in progress cannot be interrupted here.
    """
    if check_deadline is not None:
        check_deadline()
    info = ScanInfo()
    raw = []
    install_dirs = []
    own_files: set[str] = set()
    folders = host.known_folders()
    for rec in host.uninstall_records():
        if check_deadline is not None:
            check_deadline()
        kind, name, pub, loc, exe, names = _record_candidate(rec)
        raw.append((kind, name, pub, loc, exe, rec, names))
        own_files |= {f.casefold() for f in record_files(rec)}
        for d in (loc, parent(exe) if exe else None):
            try:
                d = norm_path(d.strip().strip('"')) if d and d.strip() else None
            except ValueError:
                d = None
            # A record is app-written. One that claims a drive root, the Desktop or the whole profile would hide
            # every program below it from the search, so such a claim is not used to skip anything.
            if d and parent(d) != d and not any(is_within(f, d) for f in folders.values()):
                install_dirs.append(d)
    skip = [folders[k] for k in SKIP_AREAS if k in folders] + install_dirs
    # A drive-root scan must not wander through user profiles; they are searched only through the areas below.
    fenced = [parent(folders["USERPROFILE"])] if "USERPROFILE" in folders else []
    areas = [folders[k] for k in PORTABLE_AREAS if k in folders]
    open_areas = list(areas)
    system_drive = folders.get("WINDOWS", "C:")[:2].casefold()
    drives = host.drives()
    areas += [d for d in drives if d.casefold().startswith(system_drive)]
    areas += [d for d in drives if not d.casefold().startswith(system_drive)]
    info.areas = list(areas)
    seen: set[str] = set()
    found = _scan(host, areas, max_depth, info, max_entries, skip, fenced, open_areas, check_deadline, on_path)
    # Second pass: the folders that records claim inside the searched places. They are left out above so that an
    # installed app's many files do not use up the entry limit, and read here with what is left of it. Without this
    # pass a record could hide a program from removal by naming the program's folder as its InstallLocation.
    system = [folders[k] for k in SKIP_AREAS if k in folders]
    reach = [d for d in install_dirs if not any(is_within(d, s) for s in system)
             and (not any(is_within(d, f) for f in fenced) or any(is_within(d, a) for a in open_areas))]
    if reach and not info.limited:
        found += _scan(host, reach, max_depth, info, max_entries, system, [], [], check_deadline, on_path)
    for exe in found:
        if check_deadline is not None:
            check_deadline()
        key = exe.casefold()
        if key in seen:
            continue
        seen.add(key)
        stem = name_of(exe).rsplit(".", 1)[0]
        claimed = any(is_within(exe, d) for d in install_dirs)
        # Programs inside an installed app's folder belong to that app and are not listed again. The exception is a
        # program the person asked for by name (file name or product name) that the record itself does not name:
        # otherwise any record could hide a program from removal by pointing its InstallLocation at it.
        if claimed and key in own_files:
            continue
        try:
            pe = host.pe_info(exe)
        except OSError:
            info.errors += 1
            pe = None
        names = tuple(n for n in ((pe.product_name if pe else None), stem) if n)
        if claimed and _match(wanted, names, literal) not in NAMED:
            continue
        raw.append(("portable", (pe.product_name if pe and pe.product_name else stem),
                    (pe.company if pe and pe.company else ""), parent(exe), exe, None, names))
    for p in host.packages():
        if check_deadline is not None:
            check_deadline()
        raw.append(("msix", p.display_name, "", None, None, None, (p.display_name,)))
    cands = []
    for k, n, pub, loc, exe, rec, names in raw:
        if check_deadline is not None:
            check_deadline()
        cands.append(Candidate("", k, n, pub, loc, exe, rec, names, _match(wanted, names, literal)))
    # Installed apps come before loose executables, so the model's first pages hold the likelier answers.
    if check_deadline is not None:
        check_deadline()
    cands.sort(key=lambda c: (LEVELS[c.match], c.kind == "msix", c.kind == "portable", label(c.name)))
    if check_deadline is not None:
        check_deadline()
    return [Candidate(f"c{i + 1}", *list(vars(c).values())[1:]) for i, c in enumerate(cands)], info


class Chooser(Protocol):
    def choose(self, request: str, options: list[dict]) -> str | None: ...


def _downloaded_installer(cand: Candidate) -> bool:
    """A setup executable in a portable scan area is a distribution file, not the installed app."""
    if cand.kind != "portable" or not cand.exe:
        return False
    stem = name_of(cand.exe).rsplit(".", 1)[0]
    return bool(_INSTALLER_SUFFIX.search(stem) or {"setup", "installer"} & tokens(cand.name))


def _installer_explicitly_requested(cand: Candidate, request: str) -> bool:
    if not cand.exe:
        return False
    asked = request_literal(request)
    filename = name_of(cand.exe)
    # PE ProductName often equals the installed app's display name. Matching
    # that field here would turn "remove App" into a second, unreviewed primary
    # deletion of a downloaded App Setup.exe. Explicit means the setup FILE
    # itself was named, irrespective of what its version resource claims.
    if literal_key(asked) == literal_key(filename):
        return True
    try:
        return path_key(asked) == path_key(cand.exe)
    except ValueError:
        return False


def identify(cands: list[Candidate], request: str, chooser: Chooser | None,
             on_model_call: Callable[[int, list[dict], str | None], None] | None = None,
             *, permit_model_call: Callable[[], bool] | None = None) -> tuple[list[Candidate], str]:
    usable = [c for c in cands if c.actionable and
              (not _downloaded_installer(c) or _installer_explicitly_requested(c, request))]
    if not usable and any(c.actionable and _downloaded_installer(c) for c in cands):
        return [], "installer_file_only"
    # A user-area EXE can be the installed app's saved installer without a
    # Setup/Install suffix. When an installation record matches the request at
    # least as strongly, that EXE is residual evidence, never a second primary
    # target. A more precise portable name can still win over a vague record.
    installed_levels = [LEVELS[c.match] for c in usable
                        if c.kind != "portable" and c.match in NAMED]
    if installed_levels:
        best_installed = min(installed_levels)
        usable = [c for c in usable if c.kind != "portable" or
                  LEVELS[c.match] < best_installed]
    # A name equal to the request as typed wins over names that only become equal after normalisation: a program
    # called `Harbor Viewer App` must not send a request for itself to the installed `Harbor Viewer`.
    for level in ("literal", "exact"):
        named = [c for c in usable if c.match == level]
        if named:
            return named, "exact_name"
    tok = [c for c in usable if c.match == "tokens"]
    if len(tok) == 1:
        return tok, "unique_name_match"
    if len(tok) >= 2:
        # Several apps contain every word of the request. In Phase 3 every candidate model guessed one of them
        # instead of answering "none" (idbench val, 3/3 ambiguous items, all 5 models), so the person decides.
        return [], "ambiguous"
    if chooser is None or not usable:
        return [], "no_model" if usable else "no_candidates"
    options = usable
    picks: list[Candidate] = []
    calls = 0
    budget_exhausted = False

    def ask(chunk: list[Candidate], page: int) -> Candidate | None:
        nonlocal budget_exhausted
        if permit_model_call is not None and not permit_model_call():
            budget_exhausted = True
            return None
        views = [c.view() for c in chunk]
        try:
            choice = chooser.choose(request[:MODEL_REQUEST_CHARS], views)
        except Exception as exc:  # recorded through on_model_call; the page counts as "none"
            if on_model_call:
                on_model_call(page, views, f"error: {type(exc).__name__}: {exc}"[:200])
            return None
        if on_model_call:
            on_model_call(page, views, choice)
        return next((c for c in chunk if c.cid == choice), None)

    for page in range(min(MODEL_PAGES, (len(options) + MODEL_PAGE - 1) // MODEL_PAGE)):
        if budget_exhausted:
            break
        calls += 1
        picked = ask(options[page * MODEL_PAGE:(page + 1) * MODEL_PAGE], page)
        if picked is not None:
            picks.append(picked)
    if budget_exhausted:
        return [], "model_none"
    if len(picks) == 1:
        return picks, "model"
    if len(picks) > 1:  # one pick per page: the model decides among them, or declines
        final = ask(picks, calls)
        if budget_exhausted:
            return [], "model_none"
        if final is not None:
            return [final], "model"
    return [], "model_none"
