"""Step 5: the security gate. Any `deny` stops an action; a `warn` puts it in front of the person on its own.

The gate reads the machine itself through the Host and never trusts app-provided ownership claims. Everything an
app writes about itself is treated as attacker-controlled: its names, publisher, installation record, the paths in
that record, the files in its folders and the names of those files.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from .discovery import PORTABLE_AREAS, Candidate, _downloaded_installer, _record_candidate, record_claims, record_files
from .hostapi import (ApprovedProgram, windows_argv, MAX_ZIP_HASH_BYTES, MAX_ZIP_MEMBER_BYTES, MSI_COMMAND, Host, alias_problem, is_within,
                      looks_short, name_of, norm_path, parent, path_key, split_command)
from .names import (RESERVED, UNSAFE, compact, distribution_name_match, escape_unsafe, names_under_vendor, product_folder, related, reserved_entry, same_vendor,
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
_PACKAGE_PDF_NAMES = {"readme", "license", "licence", "eula", "manual", "usermanual", "userguide",
                      "quickstartguide", "help", "documentation", "changelog", "releasenotes",
                      "privacy", "termsofservice"}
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
    program: ApprovedProgram | None = None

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
    explicit_installer_file: bool = False       # v3: the request named this setup file itself
    direct_portable_file: bool = False          # v3: the EXE sits directly in Desktop/Downloads/Programs

    @property
    def trusted_raw(self) -> tuple[str, ...]:
        return self.raw_names if self.raw_names is not None else self.candidate.names

    @property
    def vendor_names(self) -> set[str]:
        """Names that count as this app directly below its publisher's folder or key."""
        return self.names | names_under_vendor(self.trusted_raw, self.publisher, self.wanted)


def cache_record(host: Host, path: str, expected, ctx: AppContext, *, named_file: bool) -> bool:
    """An opaque AppData file needs a complete, unambiguous cache record of its own."""
    if expected is None or not 0 < expected.size <= 4096 or not ctx.publisher:
        return False
    try:
        data = host.read_file_excerpt(path, expected=expected, limit=expected.size)
        if data.offset or data.bytes_read != expected.size or data.encoding == "ascii-strings" or "\ufffd" in data.text:
            return False
        if named_file:
            fields = re.fullmatch(r"cache owner\s*[:=]\s*([^;\r\n]+);\s*(?:vendor|publisher)\s*[:=]\s*([^;\r\n]+)",
                                  data.text.strip(), re.IGNORECASE)
            if fields:
                return (fields[1].strip().casefold() in {n.casefold() for n in ctx.trusted_raw}
                        and fields[2].strip().casefold() == ctx.publisher.casefold())
        # Preserve duplicate keys and reject extra fields, including conflicting owner declarations.
        pairs = json.loads(data.text, object_pairs_hook=tuple)
        if not isinstance(pairs, tuple) or len(pairs) != 3:
            return False
        record = dict(pairs)
        if record.keys() != {"application", "publisher", "kind"} or not all(
                isinstance(v, str) and not UNSAFE.search(v) for v in record.values()):
            return False
        return (record["kind"].casefold() == "cache" and
                record["application"].casefold() in {n.casefold() for n in ctx.trusted_raw} and
                record["publisher"].casefold() == ctx.publisher.casefold())
    except (OSError, ValueError, RecursionError):
        return False


def verdict(name: str, ok: bool, reason: str, warn: bool = False) -> dict:
    return {"name": name, "verdict": "warn" if (ok and warn) else ("allow" if ok else "deny"), "reason": reason}


def packaged_pdf_name(path: str, app_names: set[str]) -> bool:
    """Recognize a distribution's named PDF manual, not an arbitrary PDF."""
    leaf = path.replace("/", "\\").rsplit("\\", 1)[-1]
    if not leaf.casefold().endswith(".pdf"):
        return False
    stem = compact(leaf[:-4])
    if stem in _PACKAGE_PDF_NAMES:
        return True
    for name in app_names:
        prefix = compact(name)
        if prefix and stem.startswith(prefix) and stem[len(prefix):] in _PACKAGE_PDF_NAMES:
            return True
    return False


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
        portable_primary = (action.op == "delete_path" and action.stage == "portable" and
                            action.source == "primary")
        if action.op == "move" or portable_primary:
            out += [self._reparse(action), self._protected_guard(action),
                    self._portable_primary_scope(action, ctx) if portable_primary else self._scope(action, ctx)]
            if action.source == "install_location":
                out.append(self._install_dir(action, ctx))
            if not any(g["verdict"] == "deny" for g in out):
                out.append(self._permanent_contents(action, ctx) if portable_primary else self._contents(action, ctx))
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
            "file", "dir", "shortcut", "zip", "iso", "installer_exe", "installer_msi", "installer_zip",
            "registry_key", "registry_value") else None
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
            out.append(self._delete_path_scope(action, ctx, observed, observations))
            if not any(g["verdict"] == "deny" for g in out):
                out.append(self._permanent_contents(action, ctx))
        elif action.op in ("delete_registry_value", "delete_registry_key"):
            out.append(self._delete_registry_scope(action, ctx))
        else:
            out.append(verdict("operation", False, "not a v3 permanent-delete operation"))
        if self.changes >= MAX_CHANGES:
            out.append(verdict("budget", False, f"{MAX_CHANGES} top-level changes used"))
        return out

    def _delete_path_scope(self, a: Action, ctx: AppContext, observed,
                           observations: dict[str, object]) -> dict:
        t = a.target
        media_kind = getattr(observed, "kind", None)
        if media_kind in ("iso", "installer_exe", "installer_msi", "installer_zip"):
            extensions = {"iso": (".iso", ".img"), "installer_exe": (".exe",),
                          "installer_msi": (".msi",), "installer_zip": (".zip",)}[media_kind]
            if not t.lower().endswith(extensions):
                return verdict("scope", False, "installer file extension changed")
            locations = [self.folders[k] for k in
                         ("DESKTOP", "DESKTOP_DEFAULT", "DOWNLOADS", "DOWNLOADS_DEFAULT")
                         if k in self.folders]
            bounded = False
            for root in locations:
                if not is_within(t, root) or path_key(t) == path_key(root):
                    continue
                rel = norm_path(t)[len(norm_path(root)):].strip("\\").split("\\")
                if 1 <= len(rel) <= 2:
                    bounded = True
                    break
            if not bounded:
                return verdict("scope", False, "installer file is outside bounded Desktop/Downloads locations")
            original = getattr(observed, "media_metadata", None)
            stamped = getattr(observed, "media_stamp", None)
            if original is None or getattr(a.snapshot, "kind", None) != "file" or \
                    stamped is None or getattr(a.snapshot, "size", None) != stamped.size or \
                    not getattr(a.snapshot, "digest", None):
                return verdict("scope", False, "installer file has no complete selected-file snapshot")
            try:
                stamp_now = self.host.file_stamp(t)
                current = ((self.host.inspect_iso(t) if media_kind == "iso" else
                            self.host.inspect_msi(t) if media_kind == "installer_msi" else
                            self.host.inspect_zip_metadata(t) if media_kind == "installer_zip" else
                            self.host.pe_info(t)) if stamp_now == stamped else None)
            except (OSError, ValueError):
                stamp_now, current = None, None
            if stamp_now is None or stamp_now != stamped or current is None or current != original:
                return verdict("scope", False, "installer file changed since discovery")
            if media_kind in ("iso", "installer_msi", "installer_zip") and path_key(current.path) != path_key(t):
                return verdict("scope", False, "installer metadata path changed since discovery")
            aliases = ctx.names | ctx.vendor_names
            if media_kind == "iso":
                internal = (distribution_name_match(current.volume_id, aliases) or
                            distribution_name_match(current.application_id, aliases) or
                            any(distribution_name_match(name, aliases) for name in current.root_names))
                if not internal:
                    return verdict("scope", False, "ISO lacks app-specific internal identity")
            elif media_kind == "installer_msi":
                internal = (distribution_name_match(current.product_name, aliases) and
                            same_vendor(current.manufacturer, ctx.publisher))
                if not internal:
                    return verdict("scope", False, "MSI product and publisher do not identify the selected app")
            elif media_kind == "installer_zip":
                if ctx.candidate.kind == "portable":
                    return verdict("scope", False, "portable ZIP requires the original executable hash")
                members = [item for item in current.entries if not item.is_dir]
                executables = [item for item in members if item.name.lower().endswith((".exe", ".msi"))]
                def installer_member(name: str) -> bool:
                    leaf = name.rsplit("/", 1)[-1]
                    return (distribution_name_match(leaf, aliases) or
                            ("/" in name and distribution_name_match(name.split("/", 1)[0], aliases)
                             and leaf.lower() in {"setup.exe", "install.exe", "installer.exe", "setup.msi"}))
                if not executables or any(not installer_member(item.name) for item in executables):
                    return verdict("scope", False, "ZIP does not exclusively contain this app's installer programs")
                roots = {item.name.split("/", 1)[0].lower() if "/" in item.name else ""
                         for item in executables}
                for item in members:
                    suffix = item.name.rsplit("/", 1)[-1].rsplit(".", 1)[-1].lower()
                    if suffix not in DOCUMENT_TYPES:
                        continue
                    root = item.name.split("/", 1)[0].lower() if "/" in item.name else ""
                    if (suffix != "pdf" or len(roots) != 1 or root not in roots or
                            not packaged_pdf_name(item.name, aliases)):
                        return verdict("scope", False, "ZIP includes a personal document or media file")
            else:
                internal = (distribution_name_match(current.product_name or "", aliases) or
                            distribution_name_match(current.original_name or "", aliases))
                company = same_vendor(current.company or "", ctx.publisher)
                filename = distribution_name_match(name_of(t), aliases)
                if not company or not (internal or filename):
                    return verdict("scope", False, "EXE filename or product and publisher do not identify the selected app")
                # A bootstrapper often calls itself only "<vendor> Installer". Its downloaded filename can
                # still identify the app, but an independently installed product with the same publisher and
                # the PE's specific product/original name is contradictory evidence. Use actual installation
                # records here, not a vocabulary of supposedly generic installer names. Only a machine-wide
                # record with a real program in its claimed location can veto the person's requested app.
                if filename and not internal:
                    for rec, _other_raw, other_names, other_publisher, other_display in self._others(ctx):
                        if rec.hive != "HKLM" or not same_vendor(other_publisher, ctx.publisher):
                            continue
                        other_product = (distribution_name_match(current.product_name or "", other_names) or
                                         distribution_name_match(current.original_name or "", other_names))
                        if not other_product:
                            continue
                        claims = [claim for claim in record_claims(rec) if not self._protected(claim)]
                        real_program = any(self._is_file(file) and any(is_within(file, claim) for claim in claims)
                                           for file in record_files(rec))
                        if real_program:
                            return verdict("scope", False, "EXE metadata identifies another installed app: " +
                                           escape_unsafe(other_display)[:60])
            other = self._other_claim(t, ctx, inside_only=False)
            if other:
                return verdict("scope", False, "claimed by another installed app: " + escape_unsafe(other)[:60])
            return verdict("scope", True,
                           ("installer metadata matches the selected app" if media_kind != "installer_exe" or internal
                            else "installer filename and PE company field match; EXE product name does not independently "
                                 "identify the app") + "; file contents were not completely inspected", warn=True)
        if t.casefold().endswith(".lnk"):
            for key in ("DESKTOP", "DESKTOP_DEFAULT", "PUBLICDESKTOP", "STARTMENU", "COMMONSTARTMENU"):
                root = self.folders.get(key)
                if root and is_within(t, root) and path_key(t) != path_key(root):
                    target = self.host.shortcut_target(t)
                    own = bool(target and ((ctx.candidate.exe and path_key(target) == path_key(ctx.candidate.exe)) or
                                            (ctx.install_dir and is_within(target, ctx.install_dir))))
                    other = self._other_claim(target, ctx, inside_only=False) if own else None
                    return verdict("scope", own and other is None,
                                   "shortcut targets the selected app" if own and other is None else
                                   "shortcut targets another installed app" if other else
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
            executables = [member for member in manifest.entries
                           if not member.is_dir and member.name.casefold().endswith(".exe")]
            if not executables:
                return verdict("scope", False, "archive does not contain the selected portable executable")
            if len(executables) > 16 or any(member.size > MAX_ZIP_MEMBER_BYTES for member in executables) or \
                    sum(member.size for member in executables) > MAX_ZIP_HASH_BYTES:
                return verdict("scope", False, "archive executable hash budget exceeded")
            # Product manuals are routinely shipped beside a portable executable.
            # Treat only a PDF with a package-document name under the same archive
            # root as that executable as bundled documentation; other personal
            # document and media types stay blocked.
            roots = {member.name.split("/", 1)[0].casefold() if "/" in member.name else ""
                     for member in executables}
            packaged_manual = False
            for member in manifest.entries:
                if member.is_dir:
                    continue
                suffix = member.name.rsplit("/", 1)[-1].rsplit(".", 1)[-1].casefold()
                if suffix not in DOCUMENT_TYPES:
                    continue
                root = member.name.split("/", 1)[0].casefold() if "/" in member.name else ""
                if len(roots) != 1 or root not in roots or not packaged_pdf_name(member.name, ctx.names):
                    return verdict("scope", False, "archive contains a personal document or media file")
                packaged_manual = True
            for member in executables:
                try:
                    digest = self.host.zip_member_sha256(t, member.name, expected=manifest)
                except (OSError, ValueError):
                    return verdict("scope", False, "archive executable could not be verified")
                if digest is None:
                    return verdict("scope", False, "archive executable could not be verified")
                if digest != ctx.exe_digest:
                    return verdict("scope", False, "archive contains a different executable")
            return verdict("scope", True,
                           "archive contains the selected executable and a bundled PDF manual" if packaged_manual else
                           "archive contains the selected portable executable", warn=packaged_manual)
        if ctx.install_dir and is_within(t, ctx.install_dir):
            other = self._other_claim(t, ctx, inside_only=False)
            return verdict("scope", other is None,
                           "inside the verified install folder" if other is None else
                           "claimed by another installed app: " + escape_unsafe(other)[:60])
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
            if reserved_entry(rel[:min(2, len(rel))]):
                return verdict("scope", False, "outside bounded app-data depth or in a shared system entry")
            if len(rel) > 4 and not self._derived_appdata_descendant(t, ctx, observed, observations):
                return verdict("scope", False, "outside bounded app-data depth or in a shared system entry")
            if key == "TEMP" and getattr(observed, "kind", None) == "dir" and \
                    not product_folder(rel[0], ctx.names) and not getattr(observed, "direct_content", False):
                return verdict("scope", False,
                               "opaque Temp folder has no independent app ownership marker")
            if key != "TEMP":
                is_file = getattr(observed, "kind", None) == "file"
                folders = rel[:-1] if is_file else rel
                if not self.appdata_product(folders, ctx) and not (
                        is_file and self.appdata_cache(t, folders, observed.snapshot, ctx)):
                    return verdict("scope", False, "no independent ownership evidence for this app-data entry")
            elif getattr(observed, "kind", None) == "file":
                app_folder = len(rel) > 1 and product_folder(rel[0], ctx.names)
                if not app_folder and not getattr(observed, "direct_content", False):
                    return verdict("scope", False, "opaque shared-location file has only a mention, not an app ownership marker")
            other = self._other_claim(t, ctx, inside_only=False)
            if other:
                return verdict("scope", False, "claimed by another installed app: " + escape_unsafe(other)[:60])
            return verdict("scope", True, f"observed entry in {key.lower()}")
        return verdict("scope", False, "outside bounded residual, shortcut and portable archive locations")

    def appdata_product(self, parts: list[str], ctx: AppContext) -> int:
        """Number of path components identifying the product from a trusted root."""
        if len(parts) >= 2 and vendor_matches(parts[0], ctx.publisher) and product_folder(parts[1], ctx.vendor_names):
            return 0 if self._other_owner(parts[1], ctx, under_vendor=True) else 2
        if parts and product_folder(parts[0], ctx.names):
            return 0 if self._other_owner(parts[0], ctx, under_vendor=False) else 1
        return 0

    def appdata_cache(self, path: str, parts: list[str], expected, ctx: AppContext) -> bool:
        named = not parts and self.appdata_product([name_of(path)], ctx) == 1
        if not parts and not named:
            return False
        if not cache_record(self.host, path, expected, ctx, named_file=named):
            return False
        return not any(self._other_owner(part, ctx, under_vendor=True) for part in parts)

    def _derived_appdata_descendant(self, target: str, ctx: AppContext, observed,
                                    observations: dict[str, object]) -> bool:
        """Allow a small deletion chunk beneath an AI-selected, exact app-data folder.

        The investigator may split a large selected folder into bounded chunks. A
        chunk can be deeper than the ordinary four-segment residual limit, but
        its trusted source must itself be the selected product folder, never a
        shared publisher, Temp, or arbitrary user directory.
        """
        source_id = getattr(observed, "source_parent_id", None)
        source_path = getattr(observed, "source_parent_path", None)
        if not isinstance(source_id, str) or not source_id or not isinstance(source_path, str):
            return False
        # A string on the child is not provenance. The parent must be another
        # observation from this job that the model selected with cited evidence.
        source_observation = observations.get(source_id)
        if source_observation is None or source_observation is observed or \
                getattr(source_observation, "target", None) != source_path or \
                getattr(source_observation, "kind", None) != "dir" or \
                not getattr(source_observation, "model_evidence", ()):
            return False
        try:
            source = norm_path(source_path)
            if source != source_path or path_key(source) == path_key(target) or not is_within(target, source):
                return False
        except ValueError:
            return False
        for key in ("APPDATA", "LOCALAPPDATA", "LOCALLOW", "PROGRAMDATA"):
            root = self.residual_roots.get(key)
            if not root or not is_within(source, root) or path_key(source) == path_key(root):
                continue
            # A non-AppData location can be nested inside LocalAppData (notably
            # Temp). It must retain the ordinary depth bound instead.
            if any(is_within(source, other) for other_key, other in self.residual_roots.items()
                   if other_key not in ("APPDATA", "LOCALAPPDATA", "LOCALLOW", "PROGRAMDATA")):
                return False
            rel = source[len(norm_path(root)):].strip("\\").split("\\")
            if reserved_entry(rel[:min(2, len(rel))]):
                return False
            return self.appdata_product(rel, ctx) == len(rel)
        return False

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
                else:
                    suffix = name_of(item.path).rsplit(".", 1)[-1].casefold()
                    packaged_manual = (a.stage == "portable" and a.source == "primary" and
                                       suffix == "pdf" and packaged_pdf_name(item.path, ctx.names))
                    if suffix in DOCUMENT_TYPES and not packaged_manual:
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

    def _portable_primary_scope(self, a: Action, ctx: AppContext) -> dict:
        """A v3 portable primary is the complete, independently identified app folder.

        An executable in a shared or unrelated folder is not a license to remove
        that folder, and deleting only the executable leaves the portable app
        behind. The latter case therefore stops before any deletion.
        """
        exe = ctx.candidate.exe
        if ctx.explicit_installer_file:
            own_file = bool(exe and ctx.candidate.kind == "portable" and _downloaded_installer(ctx.candidate) and
                            path_key(a.target) == path_key(exe))
            return verdict("scope", own_file,
                           "the request explicitly named this downloaded installer file" if own_file else
                           "target is not the explicitly requested installer file")
        if ctx.direct_portable_file:
            roots = [self.folders[k] for k in PORTABLE_AREAS if k in self.folders]
            own_file = bool(exe and ctx.candidate.kind == "portable" and not _downloaded_installer(ctx.candidate) and
                            path_key(a.target) == path_key(exe) and
                            any(path_key(parent(exe)) == path_key(root) for root in roots))
            return verdict("scope", own_file,
                           "portable executable is directly in a shared discovery folder" if own_file else
                           "target is not a direct portable executable")
        if not exe or ctx.candidate.kind != "portable" or path_key(a.target) == path_key(exe) or \
                not is_within(exe, a.target):
            return verdict("scope", False, "target is not a folder containing the selected portable executable")
        if not ctx.portable_scope or path_key(ctx.portable_scope) != path_key(a.target):
            return verdict("scope", False, "portable app folder is not identifiable as dedicated to this app")
        child = parent(exe)
        for _ in range(3):
            if path_key(child) == path_key(a.target):
                break
            wrapper = parent(child)
            if wrapper == child or not (related(name_of(wrapper), ctx.names) or
                                        compact(name_of(wrapper)) == compact(name_of(child))):
                return verdict("scope", False, "outer folder is not an app-named extraction wrapper")
            try:
                entries = self.host.list_dir(wrapper)
            except (OSError, ValueError):
                return verdict("scope", False, "outer folder could not be completely checked")
            if len(entries) != 1 or entries[0].kind != "dir" or path_key(entries[0].path) != path_key(child):
                return verdict("scope", False, "outer folder contains more than the selected app folder")
            child = wrapper
        if path_key(child) != path_key(a.target):
            return verdict("scope", False, "portable extraction wrapper is too deep")
        st = self.host.stat(exe)
        return verdict("scope", st is not None and st.kind == "file",
                       "selected executable is inside the identified portable app folder" if st is not None and
                       st.kind == "file" else "selected executable is absent from the portable app folder")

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

    def _argument_problem(self, arg: str, install: str) -> str | None:
        """Interpret each Windows argument separately, including option values."""
        if _URL.search(arg) or _UNC.search(arg.replace("/", "\\")):
            return "uninstall arguments name a network location"
        if _PARENT_REF.search(arg) or "%" in arg or '"' in arg:
            return "uninstall arguments use a parent folder, variable or ambiguous quoting"
        switch = re.fullmatch(r"(?:--?|/)[\w.-]+(?:[=:](.*))?", arg)
        if switch and switch[1] is None:
            if arg.startswith("/") and arg.casefold() not in {
                    "/s", "/silent", "/verysilent", "/u", "/uninstall", "/remove", "/q", "/quiet",
                    "/norestart", "/suppressmsgboxes", "/noconfirm", "/noicons", "/log", "/sp-"}:
                return "uninstall argument is ambiguous between a switch and a rooted path"
            return None
        value = (switch[1] if switch else arg).strip()
        if not any(c in value for c in "\\/:"):
            return None
        if not re.match(r"^[A-Za-z]:[\\/]", value):
            return "uninstall arguments contain an unresolved path"
        path = norm_path(value)
        if not is_within(path, install) or alias_problem(path) or looks_short(path):
            return "uninstall arguments name a path outside the verified install folder or an alias"
        while True:
            item = self.host.stat(path)
            if item is not None and item.kind == "junction":
                return "uninstall argument crosses a junction"
            if path_key(path) == path_key(install):
                return None
            path = parent(path)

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
        try:
            argv = (exe, *windows_argv("x " + args)[1:])
            for arg in argv[1:]:
                problem = self._argument_problem(arg, ctx.install_dir)
                if problem:
                    return verdict("uninstaller", False, problem)
            snap = self.host.path_snapshot(exe)
        except (OSError, ValueError):
            return verdict("uninstaller", False, "cannot verify uninstall arguments or program identity")
        if snap is None or snap.kind != "file" or not snap.digest:
            return verdict("uninstaller", False, "cannot verify the uninstaller file")
        program = ApprovedProgram(a.target, argv, snap)
        if a.program is not None and a.program != program:
            return verdict("uninstaller", False, "the approved uninstaller file or arguments changed")
        a.program = program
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
