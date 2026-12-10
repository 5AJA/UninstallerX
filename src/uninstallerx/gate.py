"""Step 5: the security gate. Any `deny` stops an action; a `warn` puts it in front of the person on its own.

The gate reads the machine itself through the Host and never trusts app-provided ownership claims. Everything an
app writes about itself is treated as attacker-controlled: its names, publisher, installation record, the paths in
that record, the files in its folders and the names of those files.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .discovery import PORTABLE_AREAS, Candidate, _record_candidate, record_claims, record_files
from .hostapi import (MSI_COMMAND, Host, alias_problem, is_within, looks_short, name_of, norm_path, parent, path_key,
                      split_command)
from .names import (RESERVED, UNSAFE, compact, escape_unsafe, names_under_vendor, related, reserved_entry, same_vendor,
                    vendor_matches)

RESIDUAL_ROOTS = ("APPDATA", "LOCALAPPDATA", "LOCALLOW", "PROGRAMDATA", "TEMP")
PROTECTED_TREES = ("WINDOWS", "DOCUMENTS", "SELF")   # SELF: this program's own folder (audit log, recovery journal)
# Folders Windows creates in every profile for the person's own files. Their on-disk names are not translated.
USER_LIBRARIES = {n.casefold() for n in ("Documents", "Pictures", "Music", "Videos", "Favorites", "Contacts", "Links",
                                         "Saved Games", "Searches", "3D Objects")}
# Known folders a residual root must not contain. TEMP comes from the session's environment, which a standard user
# sets; a TEMP that is the profile folder would turn everything in the profile into "leftovers in temp".
NOT_IN_A_RESIDUAL_ROOT = ("USERPROFILE", "DESKTOP", "DESKTOP_DEFAULT", "DOWNLOADS", "DOWNLOADS_DEFAULT", "DOCUMENTS",
                          "WINDOWS", "SYSTEM32", "PROGRAMFILES", "PROGRAMFILESX86")
MAX_CHANGES = 50
MAX_PATH = 400
CONTENT_SCAN = 20000   # entries read below one folder when looking for the person's documents
PERMANENT_TREE_LIMIT = 10000
DOCUMENT_TYPES = {"doc", "docx", "xls", "xlsx", "ppt", "pptx", "hwp", "hwpx", "pdf", "odt", "ods", "odp", "psd",
                  "kdbx", "pst", "heic", "mov", "mp4"}
# Programs that run whatever their arguments say. As an "uninstaller" they turn a record into arbitrary commands,
# and most of them carry a valid Microsoft signature. Compared with the file name and the embedded original name.
INTERPRETERS = {
    "cmd", "powershell", "powershell_ise", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "regsvcs",
    "regasm", "installutil", "msbuild", "msiexec", "wmic", "certutil", "bitsadmin", "schtasks", "at", "sc", "reg",
    "regedit", "regedt32", "net", "net1", "netsh", "forfiles", "pcalua", "conhost", "control", "explorer", "bash",
    "wsl", "sh", "python", "pythonw", "py", "pyw", "node", "deno", "bun", "java", "javaw", "perl", "ruby", "php",
    "lua", "tclsh", "wish", "cmstp", "odbcconf", "ieexec", "msdt", "hh", "scriptrunner", "ssh", "scp", "sftp", "curl",
    "wget", "ftp", "tftp", "robocopy", "xcopy", "takeown", "icacls", "cacls", "attrib", "format", "diskpart",
    "vssadmin", "wevtutil", "bcdedit", "shutdown", "taskkill", "cipher", "fsutil", "dism", "pnputil", "wusa",
    "expand", "extrac32", "makecab", "esentutl", "runas", "psexec", "psexec64", "mavinject", "msxsl", "dotnet",
    "csc", "vbc", "jsc", "infdefaultinstall", "presentationhost", "syncappvpublishingserver", "tar", "winget",
    "verclsid", "mmc", "dllhost", "svchost", "msconfig", "sdelete", "sdelete64", "wt", "openssh", "rundll"}
_ABS = re.compile(r"(?i)\b[a-z]:\\[^\"]*")
_UNC = re.compile(r"\\\\[^\\\s\"]")
_URL = re.compile(r"(?i)\b(?:https?|ftp|file)://")
_PARENT_REF = re.compile(r"(?:^|[\\/\s\"=:])\.\.(?:[\\/\s\"]|$)")
_SPACE_RUN = re.compile(r"\s{3,}")


@dataclass
class Action:
    op: str            # run_uninstaller | move | delete_value | delete_path | delete_registry_value/key
    target: str
    stage: str         # uninstall | portable | residual | settings
    source: str = "code"   # code | install_location | app_claim
    key: str | None = None    # delete_value: the registry key
    name: str | None = None   # delete_value: the value name (it may contain backslashes, so it is not parsed back)
    observation_id: str | None = None
    snapshot: object | None = None
    view: str = "64"

    def value_ref(self) -> tuple[str, str]:
        if self.key is not None and self.name is not None:
            return self.key, self.name
        key, _, name = self.target.rpartition("\\")
        return key, name


@dataclass
class AppContext:
    candidate: Candidate
    names: set[str]
    publisher: str
    install_dir: str | None = None
    portable_scope: str | None = None
    raw_names: tuple[str, ...] | None = None   # the names behind `names`, as written
    install_evidence: str | None = None        # "name" or "files": why install_dir was accepted
    wanted: str | None = None                  # what the person asked for; None when the model matched the app
    exe_digest: str | None = None               # v3: observed before portable primary deletion

    @property
    def trusted_raw(self) -> tuple[str, ...]:
        return self.raw_names if self.raw_names is not None else self.candidate.names

    @property
    def vendor_names(self) -> set[str]:
        """Names that count as this app directly below its publisher's folder or key."""
        return self.names | names_under_vendor(self.trusted_raw, self.publisher, self.wanted)


def verdict(name: str, ok: bool, reason: str, warn: bool = False) -> dict:
    return {"name": name, "verdict": "warn" if (ok and warn) else ("allow" if ok else "deny"), "reason": reason}


def program_name(path_or_name: str | None) -> str:
    """`PowerShell.EXE.MUI` -> `powershell`."""
    name = (path_or_name or "").replace("/", "\\").rsplit("\\", 1)[-1].strip().casefold()
    for suffix in (".mui", ".exe", ".com"):
        if name.endswith(suffix):
            name = name[:-len(suffix)]
    return name


class Gate:
    def __init__(self, host: Host) -> None:
        self.host = host
        self.folders = host.known_folders()
        self.changes = 0
        self.records = host.uninstall_records()   # as they were when the job began
        self._chosen: set[tuple[str, str]] = set()
        self.residual_roots = {}
        for key in RESIDUAL_ROOTS:
            root = self.folders.get(key)
            if root and not any(is_within(self.folders[k], root) for k in NOT_IN_A_RESIDUAL_ROOT if k in self.folders):
                self.residual_roots[key] = root

    def chosen(self, candidates: list[Candidate]) -> None:
        """Tell the gate which installation records this job removes; every other record is somebody else's app."""
        self._chosen = {(c.record.hive, c.record.key_name.casefold()) for c in candidates if c.record is not None}

    # ---------------------------------------------------------------- other apps on this PC
    def _others(self, ctx: AppContext):
        """(record, compact names, publisher, display name) of installed apps that are not being removed."""
        for rec in self.records:
            if (rec.hive, rec.key_name.casefold()) in self._chosen:
                continue
            _, name, pub, _, _, names = _record_candidate(rec)
            compact_names = {c for c in (compact(n) for n in names) if len(c) >= 3}
            if not compact_names:
                continue
            # A record with the same display name as one of this app's names is NOT skipped as "the same product
            # registered twice": the app chooses its names, and that exemption switched every protection of the
            # other app off. A second registration that the request also names is in `_chosen` already.
            yield rec, names, compact_names, pub, name

    def _other_owner(self, entry: str, ctx: AppContext, *, under_vendor: bool) -> str | None:
        """Display name of another installed app that this folder or key name also fits, or None."""
        for _, raw, names, pub, display in self._others(ctx):
            if under_vendor:
                if related(entry, names | names_under_vendor(raw, pub)):
                    return display
            elif related(entry, names) or vendor_matches(entry, pub):
                return display
        return None

    def _other_claim(self, path: str, ctx: AppContext, *, inside_only: bool) -> str | None:
        """Display name of another installed app whose own folder lies inside `path` (or, unless `inside_only`,
        also contains it), or None. A record written without administrator rights cannot block one written with.

        A record's word alone does not count, or any record could stop a removal by pointing at the folder: one of
        the programs the record names must really be in the folder it claims."""
        ours = ctx.candidate.record
        for rec, _, _, _, display in self._others(ctx):
            if ours is not None and ours.hive == "HKLM" and rec.hive != "HKLM" and not inside_only:
                continue
            files = record_files(rec)
            for claim in record_claims(rec):
                if self._protected(claim):
                    continue   # a claim on the Desktop or a drive is no evidence of anything
                if not (is_within(claim, path) or (not inside_only and is_within(path, claim))):
                    continue
                if any(is_within(f, claim) and self._is_file(f) for f in files):
                    return display
                # A record in HKLM was written with administrator rights, so its folder counts as it stands. A
                # Windows Installer record names no program at all (its uninstall command is msiexec).
                st = self.host.stat(claim) if rec.hive == "HKLM" else None
                if st is not None and st.kind == "dir":
                    return display
        return None

    # ---------------------------------------------------------------- protected locations
    def _protected(self, path: str) -> str | None:
        p = norm_path(path)
        if parent(p) == p:
            return "drive root"
        for name, folder in self.folders.items():
            if is_within(folder, p):
                return f"is or contains the {name.lower()} folder"
        for name in PROTECTED_TREES:
            if name in self.folders and is_within(p, self.folders[name]):
                return f"inside the {name.lower()} folder"
        profile = self.folders.get("USERPROFILE")
        if profile:
            users = parent(profile)
            if parent(users) != users and is_within(p, users) and not is_within(p, profile):
                public_desktop = self.folders.get("PUBLICDESKTOP")
                if public_desktop and is_within(p, public_desktop) and path_key(p) != path_key(public_desktop) \
                        and p.casefold().endswith(".lnk"):
                    return None
                return "inside another account's profile or the shared profile"
            if is_within(p, profile):
                first = norm_path(p)[len(norm_path(profile)):].strip("\\").split("\\")[0].casefold()
                portable = any(is_within(p, self.folders[k]) for k in PORTABLE_AREAS if k in self.folders)
                if not portable and (first in USER_LIBRARIES or first.startswith("onedrive")):
                    return "inside one of the person's own file folders"
        return None

    def _user_area(self, path: str) -> bool:
        """Inside the profile but outside AppData: the place for a person's files, not for installed programs."""
        profile = self.folders.get("USERPROFILE")
        if not profile or not is_within(path, profile):
            return False
        return not any(is_within(path, self.folders[k]) for k in ("APPDATA", "LOCALAPPDATA", "LOCALLOW")
                       if k in self.folders)

    def _alias(self, path: str) -> str | None:
        """Why `path` is not the system's own spelling of a file, or None. Text comparisons are only sound on that
        spelling: `C:\\Users\\me\\DOCUME~1` and `C:\\Users\\me\\Documents.` both open the Documents folder."""
        why = alias_problem(path)
        if why:
            return why
        canon = self.host.canonical_path(path)
        if canon is None:
            return "a short (8.3) name that cannot be checked" if looks_short(path) else None
        if path_key(canon) != path_key(path):
            return f"another spelling of {escape_unsafe(canon)[:120]}"
        return None

    def _reparse_prefix_problem(self, path: str, include_self: bool = False) -> str | None:
        p = norm_path(path)
        chain = []
        cur = p if include_self else parent(p)
        while True:
            chain.append(cur)
            up = parent(cur)
            if up == cur:
                break
            cur = up
        for c in chain:
            try:
                st = self.host.stat(c)
            except (OSError, ValueError):
                st = None
            if st is None:
                return "a path component could not be inspected for junctions"
            if st.kind == "junction":
                return "a path component is a junction"
            if c != p and st.kind != "dir":
                return "a parent path component is not a folder"
        return None

    # ---------------------------------------------------------------- install folder validation
    def _name_backed(self, folder: str, ctx: AppContext) -> bool:
        """The folder, its parent or its grandparent is named after the app (`...\\Google\\Chrome\\Application`)."""
        cur = folder
        for _ in range(3):
            if self._protected(cur):
                return False
            name = name_of(cur)
            if compact(name) not in RESERVED:
                if related(name, ctx.names):
                    return True
                if vendor_matches(name_of(parent(cur)), ctx.publisher) and related(name, ctx.vendor_names):
                    return True
            cur = parent(cur)
        return False

    def validate_install_dir(self, ctx: AppContext) -> str | None:
        """The app's install folder, or None. Candidates are the record's InstallLocation and the folders of its
        icon program and its uninstaller. A folder qualifies when
        - its path is the system's own spelling, is not protected, has no junction on it and is no shared container,
        - it is named after the app (itself, its parent or its grandparent), or it holds one of the record's
          programs and is neither among the person's files nor used by another installed app.
        `ctx.install_evidence` records which of the two held ("name" or "files"). A folder accepted only for the
        files in it lets the uninstaller run from there and nothing else: the folder and its contents are never
        moved, because a record plus one file dropped into somebody's folder would otherwise own that folder."""
        rec = ctx.candidate.record
        if rec is None:
            return None
        files = record_files(rec)
        loc = rec.values.get("InstallLocation")
        claims = [loc.strip().strip('"') if isinstance(loc, str) and loc.strip() else None, *(parent(f) for f in files)]
        for claim in claims:
            if not claim:
                continue
            try:
                d = norm_path(claim)
            except ValueError:
                continue
            if alias_problem(d):
                continue
            canon = self.host.canonical_path(d)
            if canon is None:   # the folder must exist; a short (8.3) spelling is replaced by the real one
                continue
            d = norm_path(canon)
            st = self.host.stat(d)
            if st is None or st.kind != "dir":
                continue
            if self._protected(d) or self._reparse_prefix_problem(d, include_self=True) or compact(name_of(d)) in RESERVED:
                continue
            named = self._name_backed(d, ctx)
            if not named:
                holds_program = any(is_within(f, d) and self._is_file(f) for f in files)
                if not holds_program or self._user_area(d) or self._other_claim(d, ctx, inside_only=False):
                    continue
            ctx.install_evidence = "name" if named else "files"
            return d
        return None

    def _is_file(self, path: str) -> bool:
        st = self.host.stat(path)
        return st is not None and st.kind == "file"

    # ---------------------------------------------------------------- guards
    def check(self, action: Action, ctx: AppContext) -> list[dict]:
        out = [self._path_form(action)]
        if out[0]["verdict"] == "deny":
            return out
        if action.op == "move" or (action.op == "delete_path" and action.stage == "portable" and
                                   action.source == "primary"):
            out += [self._reparse(action), self._protected_guard(action), self._scope(action, ctx)]
            if action.source == "install_location":
                out.append(self._install_dir(action, ctx))
            if not any(g["verdict"] == "deny" for g in out):
                out.append(self._contents(action, ctx))
        elif action.op == "delete_value":
            out.append(self._scope(action, ctx))
        elif action.op == "run_uninstaller":
            out.append(self._uninstaller(action, ctx))
        if action.op in ("move", "delete_value", "delete_path"):
            out.append(verdict("budget", self.changes < MAX_CHANGES, f"{self.changes} of {MAX_CHANGES} changes used"))
        return out

    def check_v3(self, action: Action, ctx: AppContext, observations: dict[str, object]) -> list[dict]:
        """Check a model-selected, previously observed permanent-delete action.

        The observation map is built by the orchestrator, never from model output. Model text is not an ownership
        proof: this gate enforces the machine boundary while the person's review handles the semantic decision.
        """
        observed = observations.get(action.observation_id or "")
        expected_kind = {"registry_key": "delete_registry_key", "registry_value": "delete_registry_value"}
        observed_kind = getattr(observed, "kind", None)
        expected_op = expected_kind.get(observed_kind, "delete_path") if observed_kind in (
            "file", "dir", "shortcut", "zip", "registry_key", "registry_value") else None
        if observed is None or getattr(observed, "target", None) != action.target or \
                getattr(observed, "snapshot", None) != action.snapshot or action.op != expected_op or \
                getattr(observed, "key", None) != action.key or \
                getattr(observed, "name", None) != action.name or \
                getattr(observed, "view", None) != action.view:
            return [verdict("observation", False, "target is not the exact item observed in this job")]
        out = [self._path_form(action)]
        if out[0]["verdict"] == "deny":
            return out
        if action.op == "delete_path":
            problem = self._reparse_prefix_problem(action.target, include_self=True)
            out.append(verdict("reparse", problem is None, problem or "no redirecting path component"))
            out.append(self._protected_guard(action))
            out.append(self._delete_path_scope(action, ctx, observed))
            if not any(g["verdict"] == "deny" for g in out):
                out.append(self._permanent_contents(action, ctx))
        elif action.op in ("delete_registry_value", "delete_registry_key"):
            out.append(self._delete_registry_scope(action, ctx))
        else:
            out.append(verdict("operation", False, "not a v3 permanent-delete operation"))
        if self.changes >= MAX_CHANGES:
            out.append(verdict("budget", False, f"{MAX_CHANGES} top-level changes used"))
        return out

    def _delete_path_scope(self, a: Action, ctx: AppContext, observed) -> dict:
        t = a.target
        if t.casefold().endswith(".lnk"):
            for key in ("DESKTOP", "DESKTOP_DEFAULT", "PUBLICDESKTOP", "STARTMENU", "COMMONSTARTMENU"):
                root = self.folders.get(key)
                if root and is_within(t, root) and path_key(t) != path_key(root):
                    target = self.host.shortcut_target(t)
                    own = bool(target and ((ctx.candidate.exe and path_key(target) == path_key(ctx.candidate.exe)) or
                                            (ctx.install_dir and is_within(target, ctx.install_dir))))
                    return verdict("scope", own, "shortcut targets the selected app" if own else
                                   "shortcut target does not identify the selected app")
            return verdict("scope", False, "shortcut is outside Desktop and Start Menu")
        if ctx.candidate.kind == "portable" and t.casefold().endswith(".zip"):
            locations = [self.folders[k] for k in ("DOWNLOADS", "DOWNLOADS_DEFAULT", "DESKTOP", "DESKTOP_DEFAULT")
                         if k in self.folders]
            if ctx.candidate.exe:
                locations.append(parent(ctx.candidate.exe))
            if not any(is_within(t, root) and path_key(t) != path_key(root) for root in locations):
                return verdict("scope", False, "archive is outside portable discovery locations")
            try:
                manifest = self.host.inspect_zip(t)
            except (OSError, ValueError):
                manifest = None
            if manifest is None or not ctx.exe_digest:
                return verdict("scope", False, "archive or original executable hash unavailable")
            hashed, total = 0, 0
            for member in manifest.entries:
                if not member.name.casefold().endswith(".exe"):
                    continue
                hashed += 1
                total += member.size
                if hashed > 16 or member.size > 64 * 1024 * 1024 or total > 128 * 1024 * 1024:
                    return verdict("scope", False, "archive executable hash budget exceeded")
                try:
                    if self.host.zip_member_sha256(t, member.name, expected=manifest) == ctx.exe_digest:
                        return verdict("scope", True, "archive contains the selected portable executable")
                except (OSError, ValueError):
                    return verdict("scope", False, "archive executable could not be verified")
            return verdict("scope", False, "archive does not contain the selected portable executable")
        if ctx.install_dir and is_within(t, ctx.install_dir):
            return verdict("scope", True, "inside the verified install folder")
        if ctx.candidate.kind == "portable" and ctx.candidate.exe:
            origin = parent(ctx.candidate.exe)
            shared_root = any(path_key(origin) == path_key(self.folders[k]) for k in
                              ("DESKTOP", "DESKTOP_DEFAULT", "DOWNLOADS", "DOWNLOADS_DEFAULT", "PUBLICDESKTOP")
                              if k in self.folders)
            if not shared_root and is_within(t, origin) and path_key(t) != path_key(origin):
                other = self._other_claim(t, ctx, inside_only=False)
                return verdict("scope", other is None, "portable origin" if other is None else
                               "claimed by another installed app: " + escape_unsafe(other)[:60])
        # TEMP may be nested inside LOCALAPPDATA. Match the most specific trusted root first.
        for key, root in sorted(self.residual_roots.items(), key=lambda item: len(item[1]), reverse=True):
            if not is_within(t, root) or path_key(t) == path_key(root):
                continue
            rel = norm_path(t)[len(norm_path(root)):].strip("\\").split("\\")
            if len(rel) > 4 or reserved_entry(rel[:min(2, len(rel))]):
                return verdict("scope", False, "outside bounded app-data depth or in a shared system entry")
            if getattr(observed, "kind", None) == "file":
                app_folder = any(related(part, ctx.names) for part in rel[:-1])
                if not app_folder and not getattr(observed, "direct_content", False):
                    return verdict("scope", False, "opaque shared-location file has only a mention, not an app ownership marker")
            other = self._other_claim(t, ctx, inside_only=False)
            if other:
                return verdict("scope", False, "claimed by another installed app: " + escape_unsafe(other)[:60])
            return verdict("scope", True, f"observed entry in {key.lower()}")
        return verdict("scope", False, "outside bounded residual, shortcut and portable archive locations")

    def _delete_registry_scope(self, a: Action, ctx: AppContext) -> dict:
        key = a.key or (a.target if a.op == "delete_registry_key" else "")
        parts = key.split("\\")
        if a.view not in ("32", "64") or len(parts) not in (3, 4) or parts[0] not in ("HKCU", "HKLM") or \
                parts[1].casefold() != "software":
            return verdict("scope", False, "not a bounded HKCU/HKLM Software app key")
        rest = parts[2:]
        if reserved_entry(rest) or self.host.registry_link_view(key, view=a.view):
            return verdict("scope", False, "shared/system or linked registry key")
        if len(rest) == 1 and not related(rest[0], ctx.names):
            return verdict("scope", False, "top-level Software key is not app-specific")
        if len(rest) == 2 and (not vendor_matches(rest[0], ctx.publisher) or
                               not related(rest[1], ctx.vendor_names)):
            return verdict("scope", False, "two-level key is not this app under the selected publisher")
        other = self._other_owner(rest[-1], ctx, under_vendor=len(rest) == 2)
        if other:
            return verdict("scope", False, "key also fits another installed app: " + escape_unsafe(other)[:60])
        if a.op == "delete_registry_key":
            if not getattr(a.snapshot, "deep", False):
                return verdict("scope", False, "registry subtree was not completely observed")
            values = getattr(a.snapshot, "values", None)
            subkeys = getattr(a.snapshot, "subkeys", None)
            if values is None or subkeys is None or values or subkeys:
                return verdict("scope", False, "registry key contains values or subkeys; select owned values individually")
        if a.op == "delete_registry_value" and a.name is None:
            return verdict("scope", False, "registry value name was not preserved")
        return verdict("scope", True, f"observed {parts[0]}[{a.view}] app setting")

    def _permanent_contents(self, a: Action, ctx: AppContext) -> dict:
        snap = a.snapshot
        st = self.host.stat(a.target)
        if st is None or st.kind == "junction":
            return verdict("contents", False, "target disappeared or is a reparse point")
        if st.kind == "file":
            suffix = name_of(a.target).rsplit(".", 1)[-1].casefold()
            return verdict("contents", suffix not in DOCUMENT_TYPES,
                           "personal document/media types are not permanently deleted" if suffix in DOCUMENT_TYPES
                           else "single observed file")
        if st.kind != "dir" or not getattr(snap, "deep", False):
            return verdict("contents", False, "folder was not completely observed")
        if getattr(snap, "entry_count", PERMANENT_TREE_LIMIT + 1) > PERMANENT_TREE_LIMIT:
            return verdict("contents", False, "folder exceeds the permanent-delete item limit")
        other = self._other_claim(a.target, ctx, inside_only=True)
        if other:
            return verdict("contents", False, "folder holds another installed app: " + escape_unsafe(other)[:60])
        queue = [a.target]
        seen = 0
        while queue:
            folder = queue.pop(0)
            try:
                items = self.host.list_dir(folder)
            except (OSError, ValueError):
                return verdict("contents", False, "folder could not be read completely")
            for item in items:
                seen += 1
                if seen > PERMANENT_TREE_LIMIT or item.kind == "junction":
                    return verdict("contents", False, "folder is too large or holds a reparse point")
                if item.kind == "dir":
                    queue.append(item.path)
                elif name_of(item.path).rsplit(".", 1)[-1].casefold() in DOCUMENT_TYPES:
                    return verdict("contents", False, "folder holds a personal document or media file")
        return verdict("contents", True, f"all {seen} descendants enumerated")

    def count_change(self) -> None:
        self.changes += 1

    def _path_form(self, a: Action) -> dict:
        if UNSAFE.search(a.target):
            return verdict("path_form", False, "target contains invisible, control or bidirectional characters")
        if len(a.target) > MAX_PATH:
            return verdict("path_form", False, f"target longer than {MAX_PATH} characters")
        if a.op != "run_uninstaller" and _SPACE_RUN.search(a.target):
            # Three or more spaces in a row push the rest of the name to a new line of the approval window.
            return verdict("path_form", False, "target contains a run of spaces")
        if a.op in ("move", "delete_path"):
            try:
                if norm_path(a.target) != a.target:
                    return verdict("path_form", False, "target is not a normalized absolute path")
                why = self._alias(a.target)
            except ValueError as exc:
                return verdict("path_form", False, str(exc))
            if why:
                return verdict("path_form", False, f"target is not the system's own spelling of a path: {why}")
        return verdict("path_form", True, "ok")

    def _reparse(self, a: Action) -> dict:
        problem = self._reparse_prefix_problem(a.target)
        return verdict("reparse", problem is None, problem or "no junction above the target")

    def _protected_guard(self, a: Action) -> dict:
        why = self._protected(a.target)
        return verdict("protected", why is None, why or "not a protected location")

    def _scope(self, a: Action, ctx: AppContext) -> dict:
        if a.op == "delete_value":
            key, _ = a.value_ref()
            parts = key.split("\\")
            if self.host.registry_link(key):
                return verdict("scope", False, "registry key is a link to another key")
            if len(parts) >= 3 and parts[0] == "HKCU" and parts[1].casefold() == "software":
                rest = parts[2:]
                own = (len(rest) == 1 and related(rest[0], ctx.names)) or (
                    len(rest) == 2 and vendor_matches(rest[0], ctx.publisher) and related(rest[1], ctx.vendor_names))
                if own and reserved_entry(rest):
                    return verdict("scope", False, "registry key is shared by Windows or by many apps")
                if own:
                    other = self._other_owner(rest[-1], ctx, under_vendor=len(rest) == 2)
                    if other:
                        return verdict("scope", False, "registry key also fits another installed app: "
                                       + escape_unsafe(other)[:60])
                    return verdict("scope", True, "app settings key" if len(rest) == 1 else
                                   "app settings key under its publisher")
            return verdict("scope", False, "registry key is not the app's own settings key")
        t = a.target
        if ctx.install_dir and ctx.install_evidence == "name" and is_within(t, ctx.install_dir):
            return verdict("scope", True, "inside the verified install folder")
        if ctx.portable_scope and is_within(t, ctx.portable_scope):
            return verdict("scope", True, "inside the identified portable app")
        for key, root in self.residual_roots.items():
            if not is_within(t, root) or path_key(t) == path_key(root):
                continue
            rel = norm_path(t)[len(norm_path(root)):].strip("\\").split("\\")
            top = related(rel[0], ctx.names)
            below = len(rel) >= 2 and vendor_matches(rel[0], ctx.publisher) and related(rel[1], ctx.vendor_names)
            if not (top or below):
                continue
            if reserved_entry(rel[:1] if top else rel[:2]):
                return verdict("scope", False, "folder is shared by Windows or by many apps")
            other = self._other_owner(rel[0] if top else rel[1], ctx, under_vendor=not top)
            if other:
                return verdict("scope", False, "name also fits another installed app: " + escape_unsafe(other)[:60])
            return verdict("scope", True, f"app-named entry in {key.lower()}" if top else
                           f"app-named entry under its publisher in {key.lower()}")
        return verdict("scope", False, "outside the app's install folder, portable folder and app-named data")

    def _install_dir(self, a: Action, ctx: AppContext) -> dict:
        ok = ctx.install_dir is not None and path_key(a.target) == path_key(ctx.install_dir)
        if not ok:
            return verdict("install_dir", False, "InstallLocation is not a verified install folder of this app")
        if ctx.install_evidence != "name":
            return verdict("install_dir", False, "the installation record points at this folder, but the folder is "
                           "not named after the app, so it is left in place")
        return verdict("install_dir", True, "matches the verified install folder")

    def _contents(self, a: Action, ctx: AppContext) -> dict:
        """What else moves with a folder. Another installed app inside it denies the move. Documents inside it are
        shown to the person in a separate approval: a folder named after an app can still hold their files."""
        st = self.host.stat(a.target)
        if st is None:
            return verdict("contents", False, "the target could not be inspected before moving it")
        if st.kind != "dir":
            return verdict("contents", True, "not a folder")
        other = self._other_claim(a.target, ctx, inside_only=True)
        if other:
            return verdict("contents", False, "the folder holds another installed app: " + escape_unsafe(other)[:60])
        documents, seen, queue, unreadable = [], 0, [a.target], False
        while queue and seen <= CONTENT_SCAN:
            folder = queue.pop(0)
            try:
                items = self.host.list_dir(folder)
            except (OSError, ValueError):
                unreadable = True
                continue
            for it in items:
                seen += 1
                if seen > CONTENT_SCAN:
                    break
                if it.kind == "dir":
                    queue.append(it.path)
                elif it.kind == "file" and it.path.rsplit(".", 1)[-1].casefold() in DOCUMENT_TYPES:
                    documents.append(it.path.rsplit("\\", 1)[-1])
        if documents:
            shown = ", ".join(escape_unsafe(n)[:40] for n in documents[:3])
            incomplete = "; some folders could not be checked" if unreadable else ""
            return verdict("contents", True, f"the folder also holds {len(documents)} document or media file(s), for "
                           f"example {shown}; they move with it{incomplete}", warn=True)
        if seen > CONTENT_SCAN:
            return verdict("contents", True, f"the folder holds more than {CONTENT_SCAN} items; not all of them were "
                           "checked for documents", warn=True)
        if unreadable:
            return verdict("contents", True, "some folders could not be checked for documents; their contents move "
                           "with the app", warn=True)
        return verdict("contents", True, "no documents found in the folder")

    def _uninstaller(self, a: Action, ctx: AppContext) -> dict:
        rec = ctx.candidate.record
        m = MSI_COMMAND.match(a.target)
        if m:
            # Windows Installer removal. The host always starts the system's own msiexec, whatever path is written.
            given = m.group("dir")
            system = [self.folders[k] for k in ("SYSTEM32",) if k in self.folders]
            if "WINDOWS" in self.folders:
                system.append(self.folders["WINDOWS"] + "\\SysWOW64")
            try:
                if given and not any(path_key(given) == path_key(s) for s in system):
                    return verdict("uninstaller", False, "msiexec is named with a path that is not the system folder")
            except ValueError:
                return verdict("uninstaller", False, "msiexec is named with an invalid path")
            code = m.group("code")
            if rec is None or code.strip("{}").casefold() != rec.key_name.strip("{}").casefold():
                return verdict("uninstaller", False, "msiexec product code does not match the installation record")
            product = self.host.msi_product_name(code)
            if product is None:
                return verdict("uninstaller", True, "Windows Installer does not list a product with this code; the "
                               "record may be stale or forged", warn=True)
            if compact(product) != compact(rec.display_name):
                return verdict("uninstaller", False, "msiexec product code belongs to another product: "
                               + escape_unsafe(product)[:60])
            if compact(product) not in {compact(n) for n in ctx.trusted_raw}:
                # The record copies the product's code and display name and answers to the request through another
                # of its names (an icon file name). What would be removed is not what was asked for.
                return verdict("uninstaller", False, "Windows Installer would remove " + escape_unsafe(product)[:60]
                               + ", which is not the name that was asked for")
            if rec.hive != "HKLM":
                # A product installed per user needs no administrator rights to register; its package would run
                # with this program's rights.
                return verdict("uninstaller", True, "the product was installed without administrator rights, so "
                               "Windows vouches for nothing in its package; Windows Installer will run it with this "
                               "program's rights, approve it only if you expect it", warn=True)
            return verdict("uninstaller", True, "Windows Installer removal of this product")
        exe, args = split_command(a.target)
        try:
            exe = norm_path(exe) if exe else None
        except ValueError:
            exe = None
        if exe is None:
            return verdict("uninstaller", False, "uninstall command has no absolute executable path")
        why = alias_problem(exe)
        if why:
            return verdict("uninstaller", False, f"uninstaller path is not the system's own spelling: {why}")
        canon = self.host.canonical_path(exe)
        if canon is None or not self._is_file(canon):
            return verdict("uninstaller", False, "the uninstaller named by the record is not a file on this PC")
        exe = norm_path(canon)   # a short (8.3) spelling is checked as the file it really is
        if ctx.install_dir is None or not is_within(exe, ctx.install_dir):
            return verdict("uninstaller", False, "uninstaller is outside the verified install folder")
        problem = self._reparse_prefix_problem(exe, include_self=True)
        if problem:
            return verdict("uninstaller", False, problem)
        if not exe.casefold().endswith(".exe"):
            return verdict("uninstaller", False, "the uninstaller is not a program file (.exe)")
        if program_name(exe) in INTERPRETERS:
            return verdict("uninstaller", False, "the uninstaller is a command interpreter or system tool, not an "
                           "uninstaller")
        slashed = args.replace("/", "\\")   # `//server/share` and `C:/Users` are the same places written with `/`
        if _URL.search(args) or _UNC.search(slashed):
            return verdict("uninstaller", False, "uninstall arguments name a network location")
        if _PARENT_REF.search(args) or "%" in args:
            return verdict("uninstaller", False, "uninstall arguments use a parent folder (..) or a variable (%)")
        for path in _ABS.findall(slashed):
            try:
                if not is_within(norm_path(path.strip().rstrip('"')), ctx.install_dir):
                    return verdict("uninstaller", False, "uninstall arguments name a path outside the install folder")
            except ValueError:
                return verdict("uninstaller", False, "uninstall arguments contain an invalid path")
        pe = self.host.pe_info(exe, signature=True)
        signer = pe.signed_by if pe else None
        if pe is not None and program_name(pe.original_name) in INTERPRETERS:
            return verdict("uninstaller", False, "the uninstaller is a renamed command interpreter or system tool")
        if signer and compact(signer).startswith("microsoftwindows"):
            return verdict("uninstaller", False, "the uninstaller is a component of Windows, not of this app")
        trusted = bool(signer) and same_vendor(signer, ctx.publisher)
        per_user = rec is not None and rec.hive != "HKLM"
        if per_user and not trusted and self._copies_all_users_app(rec, ctx):
            return verdict("uninstaller", False, "a per-user record copies the name of an app installed for all "
                           "users, and its uninstaller is not signed by that app's publisher")
        why = []
        if not trusted:
            shown = escape_unsafe(signer)[:60] if signer else None
            why.append(f"the uninstaller is signed by {shown}, not by the publisher the app names" if shown else
                       "the uninstaller is not signed")
        if per_user:
            # HKCU can be written by any program running as the person. This program runs with administrator
            # rights, so such a record decides what runs with those rights.
            why.append("the app registered itself without administrator rights, so Windows vouches for nothing in "
                       "this record")
        if why:
            return verdict("uninstaller", True, "; ".join(why) + "; the command will run with this program's "
                           "rights, approve it only if you expect it", warn=True)
        return verdict("uninstaller", True, "signed by the app's publisher")

    def _copies_all_users_app(self, rec, ctx: AppContext) -> bool:
        """A per-user record whose display name, or any name through which it answered this request, is the display
        name or key name of an app installed for all users."""
        mine = {compact(rec.display_name)} | ctx.names
        for other in self.records:
            if other.hive != "HKLM":
                continue
            theirs = {compact(other.display_name), compact(other.key_name)}
            if {n for n in mine & theirs if len(n) >= 3}:
                return True
        return False
