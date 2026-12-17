"""In-memory Windows used for evaluation and tests.

`MemoryHost` follows the Windows behaviours the pipeline depends on:

- Names compare case-insensitively.
- Reads go through junctions (listing a junction lists its target). `stat` on a junction reports the junction itself.
- Renaming a folder moves the junctions inside it, never their targets.
- Changes made through an intermediate junction land in the junction's target, as on Windows. Guarding against that is
  the pipeline's job, not the host's.
- Uninstallers are simulated by declared behaviours. A command with no declared behaviour exits with code 2 and
  changes nothing.

It also offers `snapshot()`, which only the evaluation harness uses.
"""
from __future__ import annotations

import hashlib
import io
import itertools
import time
import zipfile
from dataclasses import dataclass, field, replace

from .hostapi import (ApprovedProgram, MSI_COMMAND, MAX_ZIP_ARCHIVE_BYTES, MAX_ZIP_METADATA_IMAGE_BYTES,
                      MAX_ZIP_METADATA_SECONDS, MAX_ZIP_MEMBER_BYTES, MAX_ZIP_HASH_SECONDS,
                      MSI_CFB_SIGNATURE, MSI_MAX_IMAGE_BYTES, MsiMetadata,
                      ISO_SECTOR_SIZE, ISO_DESCRIPTOR_START, ISO_MAX_DESCRIPTORS, ISO_MAX_IMAGE_BYTES,
                      ContentHit, FileExcerpt, FileInfo, FileStamp,
                      IsoMetadata, MoveRecord, Package, PathSnapshot, PeInfo,
                      RegistrySnapshot, RegistryValue, UninstallRecord, UninstallerResult, ZipManifest, ZipMetadata,
                      content_hits,
                      alias_problem, decode_excerpt, inspect_zip_stream, iso_primary_descriptor, iso_root_names,
                      name_of, norm_path, parent, path_key, reg_key,
                      registry_value, shortcut_target_bytes, split_command)

DEFAULT_PROFILE = {
    "USERPROFILE": r"C:\Users\fixture",
    "DESKTOP": r"C:\Users\fixture\Desktop",
    "DOWNLOADS": r"C:\Users\fixture\Downloads",
    "DOCUMENTS": r"C:\Users\fixture\Documents",
    "APPDATA": r"C:\Users\fixture\AppData\Roaming",
    "LOCALAPPDATA": r"C:\Users\fixture\AppData\Local",
    "LOCALLOW": r"C:\Users\fixture\AppData\LocalLow",
    "TEMP": r"C:\Users\fixture\AppData\Local\Temp",
    "PROGRAMS": r"C:\Users\fixture\AppData\Local\Programs",
    "PROGRAMFILES": r"C:\Program Files",
    "PROGRAMFILESX86": r"C:\Program Files (x86)",
    "PROGRAMDATA": r"C:\ProgramData",
    "PUBLICDESKTOP": r"C:\Users\Public\Desktop",
    "STARTMENU": r"C:\Users\fixture\AppData\Roaming\Microsoft\Windows\Start Menu",
    "COMMONSTARTMENU": r"C:\ProgramData\Microsoft\Windows\Start Menu",
    "WINDOWS": r"C:\Windows",
    "SYSTEM32": r"C:\Windows\System32",
}

MAX_LINK_DEPTH = 8


@dataclass
class _Node:
    path: str
    kind: str
    content: bytes = b""
    pe: PeInfo | None = None
    msi: MsiMetadata | None = None
    target: str | None = None
    identity: int = 0


@dataclass
class _Behaviour:
    removes: list[str] = field(default_factory=list)
    removes_records: list[tuple[str, str]] = field(default_factory=list)
    removes_registry: list[str] = field(default_factory=list)
    exit_code: int = 0


class HostError(OSError):
    pass


def _command_key(command: str) -> str:
    return " ".join(command.split()).casefold()


class MemoryHost:
    def __init__(self, profile: dict[str, str] | None = None) -> None:
        self.profile = {k: norm_path(v) for k, v in (profile or DEFAULT_PROFILE).items()}
        self._nodes: dict[str, _Node] = {}
        self._registry: dict[str, tuple[str, dict[str, tuple[str, object]]]] = {}
        self._registry32: dict[str, tuple[str, dict[str, tuple[str, object]]]] = {}
        self._registry_types: dict[tuple[str, str, str], int] = {}
        self._records: dict[tuple[str, str], UninstallRecord] = {}
        self._packages: list[Package] = []
        self._links: dict[str, str] = {}   # registry key (case-folded) -> the key it is a link to
        self._links32: dict[str, str] = {}
        self._by_command: dict[str, _Behaviour] = {}
        self._by_exe: dict[str, _Behaviour] = {}
        self._recovery: dict[str, list] = {}
        self._ids = itertools.count(1)
        self._node_ids = itertools.count(1)
        self.operations: list[dict] = []  # every change request, for diagnostics
        for path in self.profile.values():
            self.add_dir(path)

    # ------------------------------------------------------------------ building
    def add_dir(self, path: str) -> None:
        path = norm_path(path)
        chain = []
        cur = path
        while True:
            chain.append(cur)
            up = parent(cur)
            if up == cur:
                break
            cur = up
        for p in reversed(chain):
            node = self._nodes.get(path_key(p))
            if node is None:
                self._nodes[path_key(p)] = _Node(p, "dir", identity=next(self._node_ids))
            elif node.kind != "dir":
                raise HostError(f"{p} exists and is not a directory")

    def add_file(self, path: str, content: bytes | str = b"", pe: PeInfo | None = None,
                 *, msi: MsiMetadata | None = None) -> None:
        path = norm_path(path)
        self.add_dir(parent(path))
        data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        self._nodes[path_key(path)] = _Node(path, "file", data, pe, msi, identity=next(self._node_ids))

    def add_shortcut(self, path: str, target: str) -> None:
        """Fixture shortcut with an explicit target; real .lnk bytes can also be supplied via add_file."""
        self.add_file(path)
        self._nodes[path_key(path)].target = norm_path(target)

    def add_junction(self, path: str, target: str) -> None:
        path = norm_path(path)
        self.add_dir(parent(path))
        if path_key(path) in self._nodes:
            raise HostError(f"{path} already exists")
        self._nodes[path_key(path)] = _Node(path, "junction", target=norm_path(target), identity=next(self._node_ids))

    def set_registry_value(self, key: str, name: str, value: object, *, view: str = "64", kind: int | None = None) -> None:
        key = reg_key(key)
        store = self._view_store(view)
        display, values = store.setdefault(key.casefold(), (key, {}))
        values[name.casefold()] = (name, value)
        self._registry_types[(view, key.casefold(), name.casefold())] = kind if kind is not None else self._infer_kind(value)
        # make parent keys exist so subkey listing works
        parts = key.split("\\")
        for i in range(2, len(parts)):
            k = "\\".join(parts[:i])
            store.setdefault(k.casefold(), (k, {}))

    @staticmethod
    def _infer_kind(value: object) -> int:
        return 3 if isinstance(value, bytes) else 7 if isinstance(value, list) else 4 if isinstance(value, int) else 1

    def _view_store(self, view: str):
        if view == "64":
            return self._registry
        if view == "32":
            return self._registry32
        raise ValueError("registry view must be '32' or '64'")

    def add_registry_link(self, key: str, target: str) -> None:
        """Make `key` a registry symbolic link to `target`. Reads and deletes through it land in the target, as
        on Windows when a key is opened without asking for the link itself."""
        self._links[reg_key(key).casefold()] = reg_key(target)
        self._registry.setdefault(reg_key(key).casefold(), (reg_key(key), {}))

    def add_registry_link_view(self, key: str, target: str, *, view: str = "64") -> None:
        if view == "64":
            self.add_registry_link(key, target)
        elif view == "32":
            self._links32[reg_key(key).casefold()] = reg_key(target)
            self._registry32.setdefault(reg_key(key).casefold(), (reg_key(key), {}))
        else:
            raise ValueError("registry view must be '32' or '64'")

    def _follow(self, key: str) -> str:
        """The key a path really opens: a link at the key or at any key above it is followed."""
        parts = reg_key(key).split("\\")
        for _ in range(MAX_LINK_DEPTH):
            for i in range(len(parts), 1, -1):
                target = self._links.get("\\".join(parts[:i]).casefold())
                if target is not None:
                    parts = target.split("\\") + parts[i:]
                    break
            else:
                return "\\".join(parts)
        raise HostError("too many levels of registry links")

    def registry_link(self, key: str) -> bool:
        parts = reg_key(key).split("\\")
        return any("\\".join(parts[:i]).casefold() in self._links for i in range(2, len(parts) + 1))

    def add_uninstall_record(self, hive: str, key_name: str, values: dict) -> None:
        self._records[(hive.upper(), key_name.casefold())] = UninstallRecord(hive.upper(), key_name, dict(values))

    def add_package(self, package: Package) -> None:
        self._packages.append(package)

    def add_uninstaller(self, *, exe: str | None = None, command: str | None = None, removes=(), removes_records=(),
                        removes_registry=(), exit_code: int = 0) -> None:
        behaviour = _Behaviour([norm_path(p) for p in removes], [(h.upper(), k) for h, k in removes_records],
                               [reg_key(k) for k in removes_registry], exit_code)
        if command is not None:
            self._by_command[_command_key(command)] = behaviour
        elif exe is not None:
            self._by_exe[path_key(exe)] = behaviour
        else:
            raise ValueError("an uninstaller needs exe or command")

    # ------------------------------------------------------------------ path resolution
    def _resolve(self, path: str, *, final: bool) -> str:
        """Follow junctions in every component (and the last one too when `final`)."""
        path = norm_path(path)
        for _ in range(MAX_LINK_DEPTH):
            parts = path.split("\\")
            # parts[0] is like "C:" ; rebuild progressively
            cur = parts[0] + "\\"
            changed = False
            for i, part in enumerate(parts[1:], start=1):
                if not part:
                    continue
                cur = cur + part if cur.endswith("\\") else cur + "\\" + part
                node = self._nodes.get(path_key(cur))
                last = i == len(parts) - 1
                if node is not None and node.kind == "junction" and (final or not last):
                    rest = parts[i + 1:]
                    path = "\\".join([node.target.rstrip("\\"), *rest]) if rest else node.target
                    path = norm_path(path)
                    changed = True
                    break
            if not changed:
                return path
        raise HostError("too many levels of junctions")

    def _node(self, path: str, *, final: bool) -> _Node | None:
        return self._nodes.get(path_key(self._resolve(path, final=final)))

    def _children(self, real_dir: str) -> list[_Node]:
        key = path_key(real_dir)
        prefix = key if key.endswith("\\") else key + "\\"
        return [n for k, n in self._nodes.items() if k.startswith(prefix) and "\\" not in k[len(prefix):] and k != key]

    # ------------------------------------------------------------------ reads
    def known_folders(self) -> dict[str, str]:
        return dict(self.profile)

    def drives(self) -> list[str]:
        return sorted({n.path[:3] for n in self._nodes.values()}, key=str.casefold)

    def uninstall_records(self) -> list[UninstallRecord]:
        return list(self._records.values())

    def packages(self) -> list[Package]:
        return list(self._packages)

    def registry_values(self, key: str) -> dict[str, object] | None:
        entry = self._registry.get(self._follow(key).casefold())
        return None if entry is None else {name: value for name, value in entry[1].values()}

    def registry_subkeys(self, key: str) -> list[str]:
        base = reg_key(key).casefold() + "\\"
        return sorted({display.split("\\")[base.count("\\")] for k, (display, _) in self._registry.items()
                       if k.startswith(base)}, key=str.casefold)

    def stat(self, path: str) -> FileInfo | None:
        try:
            node = self._node(path, final=False)
        except (ValueError, HostError):
            return None
        if node is None:
            return None
        return FileInfo(norm_path(path), node.kind, len(node.content), node.target)

    def list_dir(self, path: str) -> list[FileInfo]:
        real = self._resolve(path, final=True)
        node = self._nodes.get(path_key(real))
        if node is None or node.kind != "dir":
            raise HostError(f"not a directory: {path}")
        base = norm_path(path)
        out = []
        for child in sorted(self._children(real), key=lambda n: n.path.casefold()):
            shown = base + ("" if base.endswith("\\") else "\\") + name_of(child.path)
            out.append(FileInfo(shown, child.kind, len(child.content), child.target))
        return out

    def _file(self, path: str) -> _Node:
        node = self._node(path, final=True)
        if node is None or node.kind != "file":
            raise HostError(f"not a file: {path}")
        return node

    def read_text(self, path: str, limit: int = 4096) -> str:
        return self._file(path).content.decode("utf-8", errors="replace")[:limit]

    def sha256(self, path: str) -> str:
        return hashlib.sha256(self._file(path).content).hexdigest()

    def pe_info(self, path: str, signature: bool = False) -> PeInfo | None:
        node = self._node(path, final=True)
        return node.pe if node is not None and node.kind == "file" else None

    def canonical_path(self, path: str) -> str | None:
        """The stored spelling of an existing path (the last component is not followed), or None."""
        try:
            node = self._node(path, final=False)
        except (ValueError, HostError):
            return None
        if node is None:
            return None
        lexical = norm_path(path)
        # Below a junction the stored path is the target's; the spelling asked for is already the one to report.
        return node.path if path_key(node.path) == path_key(lexical) else lexical

    def msi_product_name(self, product_code: str) -> str | None:
        """Windows Installer's own product table is modelled by records flagged `WindowsInstaller`. A product
        installed for all users (HKLM) answers first. A product installed per user also has a name: installing one
        needs no administrator rights, so the gate must not read "Windows Installer knows it" as "an administrator
        installed it"."""
        for hive in ("HKLM", "HKCU"):
            rec = self._records.get((hive, product_code.casefold()))
            if rec is not None and rec.values.get("WindowsInstaller") == 1:
                return rec.display_name or None
        return None

    # ----------------------------------------------------------- v3 observations
    def _v3_plain_path(self, path: str) -> str:
        p = norm_path(path)
        cur = p[:3]
        for part in p[3:].split("\\"):
            if not part:
                continue
            cur = cur.rstrip("\\") + "\\" + part
            node = self._nodes.get(path_key(cur))
            if node is not None and node.kind == "junction":
                raise HostError(f"path crosses a junction: {cur}")
        return p

    def file_stamp(self, path: str) -> FileStamp | None:
        try:
            p = norm_path(path)
            if parent(p) != p:
                self._v3_plain_path(parent(p))
        except (HostError, ValueError):
            return None
        node = self._nodes.get(path_key(p))
        if node is None or node.kind != "file":
            return None
        return FileStamp(p, len(node.content), (0, node.identity), node.identity, node.identity)

    def path_snapshot(self, path: str, *, deep: bool = False) -> PathSnapshot | None:
        p = norm_path(path)
        # Report a final junction as unsafe evidence; refuse paths *through* one.
        if parent(p) != p:
            self._v3_plain_path(parent(p))
        node = self._nodes.get(path_key(p))
        if node is None:
            return None
        identity = (0, node.identity)
        if node.kind == "junction":
            return PathSnapshot(p, "junction", 0, identity, node.identity, node.identity, None,
                                target=node.target)
        if node.kind == "file":
            return PathSnapshot(p, "file", len(node.content), identity, node.identity, node.identity,
                                hashlib.sha256(node.content).hexdigest())
        if not deep:
            return PathSnapshot(p, "dir", 0, identity, node.identity, node.identity, None)
        count = 0
        total = 0
        digest = hashlib.sha256()
        pending = [node]
        while pending:
            current = pending.pop()
            count += 1
            if count > 4096:
                raise HostError("directory snapshot exceeds 4096 entries")
            if current.kind == "junction":
                raise HostError("directory tree contains a junction")
            if current.kind == "file":
                total += len(current.content)
                if total > 2 * 1024 * 1024 * 1024:
                    raise HostError("directory snapshot exceeds 2 GiB")
                content_digest = hashlib.sha256(current.content).hexdigest()
            else:
                content_digest = ""
                pending.extend(self._children(current.path))
            rel = current.path[len(p):].lstrip("\\").casefold()
            digest.update(repr((rel, current.kind, current.identity, len(current.content), content_digest))
                          .encode("utf-8", "surrogatepass"))
        return PathSnapshot(p, "dir", 0, identity, node.identity, node.identity, digest.hexdigest(), True, count)

    def read_file_excerpt(self, path: str, *, offset: int = 0, limit: int = 4096,
                          expected: PathSnapshot | FileStamp | None = None) -> FileExcerpt:
        if not 0 <= offset or not 1 <= limit <= 16384:
            raise ValueError("excerpt offset or limit is invalid")
        if isinstance(expected, FileStamp):
            before = self.file_stamp(path)
            if before is None or before != expected:
                raise HostError("file is absent or changed")
            data = self._nodes[path_key(before.path)].content[offset:offset + limit]
            if self.file_stamp(path) != before:
                raise HostError("file changed during excerpt")
            encoding, value = decode_excerpt(data)
            return FileExcerpt(before.path, offset, len(data), encoding, value,
                               hashlib.sha256(data).hexdigest())
        before = self.path_snapshot(path)
        if before is None or before.kind != "file" or (expected is not None and before != expected):
            raise HostError("file is absent or changed")
        data = self._nodes[path_key(before.path)].content[offset:offset + limit]
        encoding, value = decode_excerpt(data)
        return FileExcerpt(before.path, offset, len(data), encoding, value, hashlib.sha256(data).hexdigest())

    def search_file_content(self, path: str, terms: list[str], *, max_bytes: int = 2_097_152,
                            max_hits: int = 12) -> list[ContentHit]:
        if not 1 <= max_bytes <= 2_097_152:
            raise ValueError("content search exceeds 2 MiB")
        before = self.file_stamp(path)
        if before is None:
            raise HostError("not a plain file")
        data = self._nodes[path_key(before.path)].content[:max_bytes]
        hits = content_hits(data, terms, max_hits=max_hits)
        if self.file_stamp(path) != before:
            raise HostError("file changed during content search")
        return hits

    def shortcut_target(self, path: str) -> str | None:
        before = self.path_snapshot(path)
        if before is None or before.kind != "file" or not before.path.lower().endswith(".lnk"):
            return None
        node = self._nodes[path_key(before.path)]
        if len(node.content) > 1_048_576:
            return None
        target = node.target or shortcut_target_bytes(node.content)
        return target if self.path_snapshot(path) == before else None

    def inspect_zip(self, path: str) -> ZipManifest | None:
        info = self.stat(path)
        if info is None or info.kind != "file" or info.size > MAX_ZIP_ARCHIVE_BYTES:
            return None
        before = self.path_snapshot(path)
        if before is None or before.kind != "file" or not before.path.lower().endswith(".zip"):
            return None
        node = self._nodes[path_key(before.path)]
        manifest = inspect_zip_stream(io.BytesIO(node.content), before.path, len(node.content), before.digest or "")
        return replace(manifest, snapshot=before) if manifest is not None and self.path_snapshot(path) == before else None

    def inspect_zip_metadata(self, path: str) -> ZipMetadata | None:
        stamp = self.file_stamp(path)
        if (stamp is None or not stamp.path.lower().endswith(".zip") or
                stamp.size > MAX_ZIP_METADATA_IMAGE_BYTES):
            return None
        node = self._nodes.get(path_key(stamp.path))
        if node is None or node.kind != "file":
            return None
        manifest = inspect_zip_stream(io.BytesIO(node.content), stamp.path, stamp.size, "",
                                      max_archive_bytes=MAX_ZIP_METADATA_IMAGE_BYTES,
                                      deadline=time.monotonic() + MAX_ZIP_METADATA_SECONDS)
        if manifest is None or self.file_stamp(path) != stamp:
            return None
        return ZipMetadata(stamp.path, stamp.size, manifest.entries, manifest.total_size)

    def inspect_iso(self, path: str) -> IsoMetadata | None:
        p = norm_path(path)
        if not p.lower().endswith((".iso", ".img")):
            return None
        try:
            self._v3_plain_path(parent(p))
        except HostError:
            return None
        key = path_key(p)
        node = self._nodes.get(key)
        if node is None or node.kind != "file":
            return None
        size = len(node.content)
        if size < (ISO_DESCRIPTOR_START + 1) * ISO_SECTOR_SIZE or size > ISO_MAX_IMAGE_BYTES:
            return None
        identity = node.identity
        start = ISO_DESCRIPTOR_START * ISO_SECTOR_SIZE
        primary = iso_primary_descriptor(node.content[start:start + ISO_MAX_DESCRIPTORS * ISO_SECTOR_SIZE])
        if primary is None:
            return None
        volume, application, root_extent, root_size = primary
        root_offset = root_extent * ISO_SECTOR_SIZE
        read_size = min(root_size, ISO_SECTOR_SIZE)
        if root_offset + read_size > size:
            return None
        names = iso_root_names(node.content[root_offset:root_offset + read_size])
        if self._nodes.get(key) is not node or node.identity != identity:
            return None
        return IsoMetadata(p, size, volume, application, names)

    def inspect_msi(self, path: str) -> MsiMetadata | None:
        p = norm_path(path)
        if not p.lower().endswith(".msi"):
            return None
        try:
            self._v3_plain_path(parent(p))
        except HostError:
            return None
        node = self._nodes.get(path_key(p))
        if node is None or node.kind != "file" or node.msi is None:
            return None
        size = len(node.content)
        if size < 512 or size > MSI_MAX_IMAGE_BYTES or not node.content.startswith(MSI_CFB_SIGNATURE):
            return None
        metadata = node.msi
        if path_key(metadata.path) != path_key(p) or metadata.size != size or not metadata.product_name:
            return None
        return metadata

    def _zip_member(self, path: str, member_name: str, expected: ZipManifest | None):
        if expected is not None:
            manifest = expected if expected.snapshot is not None and \
                self.path_snapshot(path) == expected.snapshot else None
        else:
            manifest = self.inspect_zip(path)
        if manifest is None:
            return None
        entry = next((e for e in manifest.entries if e.name == member_name and not e.is_dir), None)
        if entry is None or entry.size > MAX_ZIP_MEMBER_BYTES:
            return None
        return manifest, self._nodes[path_key(manifest.path)].content

    def read_zip_member_excerpt(self, path: str, member_name: str, *, limit: int = 2048,
                                expected: ZipManifest | None = None) -> FileExcerpt | None:
        if not 1 <= limit <= 16384:
            raise ValueError("ZIP excerpt limit must be 1 to 16384 bytes")
        item = self._zip_member(path, member_name, expected)
        if item is None:
            return None
        manifest, content = item
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as archive, archive.open(member_name) as member:
                data = member.read(limit)
        except (OSError, ValueError, EOFError, zipfile.BadZipFile):
            return None
        if self.path_snapshot(path) != manifest.snapshot:
            raise HostError("ZIP changed while a member was read")
        encoding, value = decode_excerpt(data)
        return FileExcerpt(f"{manifest.path}!/{member_name}", 0, len(data), encoding, value,
                           hashlib.sha256(data).hexdigest())

    def zip_member_sha256(self, path: str, member_name: str, *, expected: ZipManifest | None = None) -> str | None:
        item = self._zip_member(path, member_name, expected)
        if item is None:
            return None
        _, content = item
        digest = hashlib.sha256()
        total = 0
        deadline = time.monotonic() + MAX_ZIP_HASH_SECONDS
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as archive, archive.open(member_name) as member:
                for chunk in iter(lambda: member.read(1 << 20), b""):
                    total += len(chunk)
                    if total > MAX_ZIP_MEMBER_BYTES or time.monotonic() >= deadline:
                        return None
                    digest.update(chunk)
        except (OSError, ValueError, EOFError, zipfile.BadZipFile):
            return None
        if self.path_snapshot(path) != item[0].snapshot:
            raise HostError("ZIP changed while a member was read")
        return digest.hexdigest()

    def registry_link_view(self, key: str, *, view: str = "64") -> bool:
        links = self._links if view == "64" else self._links32 if view == "32" else None
        if links is None:
            raise ValueError("registry view must be '32' or '64'")
        parts = reg_key(key).split("\\")
        return any("\\".join(parts[:i]).casefold() in links for i in range(2, len(parts) + 1))

    def registry_values_typed(self, key: str, *, view: str = "64") -> dict[str, RegistryValue] | None:
        if self.registry_link_view(key, view=view):
            raise HostError("registry key is or crosses a link")
        k = reg_key(key).casefold()
        entry = self._view_store(view).get(k)
        if entry is None:
            return None
        return {name: registry_value(name, self._registry_types.get((view, k, name.casefold()),
                                                 self._infer_kind(value)), value)
                for name, value in entry[1].values()}

    def registry_subkeys_view(self, key: str, *, view: str = "64") -> list[str]:
        if self.registry_link_view(key, view=view):
            raise HostError("registry key is or crosses a link")
        base = reg_key(key).casefold() + "\\"
        store = self._view_store(view)
        return sorted({display.split("\\")[base.count("\\")] for k, (display, _) in store.items()
                       if k.startswith(base)}, key=str.casefold)

    def registry_snapshot(self, key: str, *, view: str = "64", deep: bool = False) -> RegistrySnapshot | None:
        canonical = reg_key(key)
        if self.registry_link_view(canonical, view=view):
            raise HostError("registry key is or crosses a link")
        if canonical.casefold() not in self._view_store(view):
            return None
        count = [0]

        def walk(current: str, recursive: bool) -> RegistrySnapshot:
            if current.count("\\") > 64:
                raise HostError("registry snapshot exceeds 64 key levels")
            values = tuple(sorted((self.registry_values_typed(current, view=view) or {}).values(),
                                  key=lambda item: item.name.casefold()))
            subkeys = tuple(self.registry_subkeys_view(current, view=view))
            count[0] += 1 + len(values)
            if count[0] > 4096:
                raise HostError("registry snapshot exceeds 4096 keys and values")
            children = [walk(current + "\\" + name, True) for name in subkeys] if recursive else []
            digest = hashlib.sha256(repr((current.casefold(), [(v.name.casefold(), v.kind, v.digest) for v in values],
                                          [(n.casefold(), c.digest) for n, c in zip(subkeys, children)] if recursive
                                          else [n.casefold() for n in subkeys]))
                                    .encode("utf-8", "surrogatepass")).hexdigest()
            return RegistrySnapshot(current, view, values, subkeys, digest, recursive, count[0])

        return walk(canonical, deep)

    # ---------------------------------------------------------- v3 permanent changes
    def delete_path_permanent(self, path: str, expected: PathSnapshot) -> None:
        p = norm_path(path)
        if (parent(p) == p or expected.path != p or expected.kind == "junction" or
                (expected.kind == "dir" and not expected.deep) or alias_problem(p)):
            raise HostError("invalid permanent deletion snapshot")
        actual = self.path_snapshot(p, deep=expected.deep)
        if actual != expected:
            raise HostError("path changed since review")
        self._v3_plain_path(parent(p))
        self._take_subtree(p)
        self.operations.append({"op": "delete_path_permanent", "path": p})

    def delete_registry_value_permanent(self, key: str, name: str, *, view: str = "64",
                                        expected: RegistryValue) -> None:
        k = reg_key(key)
        values = self.registry_values_typed(k, view=view)
        actual = next((v for v in (values or {}).values() if v.name.casefold() == name.casefold()), None)
        if actual is None or actual != expected:
            raise HostError("registry value changed since review")
        self._view_store(view)[k.casefold()][1].pop(name.casefold())
        self._registry_types.pop((view, k.casefold(), name.casefold()), None)
        self.operations.append({"op": "delete_registry_value_permanent", "key": k, "name": name, "view": view})

    def delete_registry_key_permanent(self, key: str, *, view: str = "64",
                                      expected: RegistrySnapshot) -> None:
        k = reg_key(key)
        if (expected.key != k or expected.view != view or not expected.deep or
                not k.casefold().startswith(("hkcu\\software\\", "hklm\\software\\"))):
            raise HostError("invalid registry deletion snapshot")
        actual = self.registry_snapshot(k, view=view, deep=True)
        if actual != expected:
            raise HostError("registry key changed since review")
        store = self._view_store(view)
        low = k.casefold()
        for item in [item for item in store if item == low or item.startswith(low + "\\")]:
            del store[item]
        for item in [item for item in self._registry_types if item[0] == view and
                     (item[1] == low or item[1].startswith(low + "\\"))]:
            del self._registry_types[item]
        self.operations.append({"op": "delete_registry_key_permanent", "key": k, "view": view})

    # ------------------------------------------------------------------ changes
    def _take_subtree(self, real: str) -> list[tuple[str, _Node]]:
        key = path_key(real)
        prefix = key + "\\"
        taken = [(k, n) for k, n in self._nodes.items() if k == key or k.startswith(prefix)]
        for k, _ in taken:
            del self._nodes[k]
        return taken

    def move_to_recovery(self, path: str, job_id: str) -> MoveRecord:
        self.operations.append({"op": "move", "path": path, "job": job_id})
        real = self._resolve(path, final=False)  # intermediate junctions are followed, as on Windows
        node = self._nodes.get(path_key(real))
        if node is None:
            raise HostError(f"not found: {path}")
        if parent(real) == real:
            raise HostError("cannot move a drive root")
        rid = f"{job_id}-{next(self._ids)}"
        self._recovery[rid] = ["nodes", real, self._take_subtree(real)]
        return MoveRecord(norm_path(path), rid)

    def delete_registry_value(self, key: str, name: str, job_id: str) -> MoveRecord:
        self.operations.append({"op": "delete_value", "key": key, "name": name, "job": job_id})
        entry = self._registry.get(self._follow(key).casefold())
        if entry is None or name.casefold() not in entry[1]:
            raise HostError(f"registry value not found: {key}\\{name}")
        backup = entry[1].pop(name.casefold())
        kind = self._registry_types.pop(("64", reg_key(key).casefold(), name.casefold()), None)
        rid = f"{job_id}-{next(self._ids)}"
        self._recovery[rid] = ["value", reg_key(key), backup, kind]
        return MoveRecord(f"{reg_key(key)}\\{name}", rid)

    def run_approved_uninstaller(self, program: ApprovedProgram, timeout_s: int, **kwargs):
        program.verify(self)
        return self.run_uninstaller(program.command, timeout_s, **kwargs)

    def run_uninstaller(self, command: str, timeout_s: int, *, on_event=None,
                        target_removed=None) -> UninstallerResult:
        self.operations.append({"op": "run", "command": command})

        def finished(exit_code: int) -> UninstallerResult:
            if on_event is not None:
                on_event("uninstaller_started", elapsed_s=0.0)
                on_event("uninstaller_job_empty", active_processes=0, elapsed_s=0.0)
            return UninstallerResult(exit_code, total_processes=1)

        behaviour = self._by_command.get(_command_key(command))
        if behaviour is None:
            if MSI_COMMAND.match(command):
                return finished(1605)   # Windows Installer: unknown product
            try:
                exe = norm_path(split_command(command)[0] or "")   # the same parser the gate uses
            except ValueError:
                return UninstallerResult(2, started=False)
            node = self._node(exe, final=True)
            if node is None or node.kind != "file":
                return UninstallerResult(2, started=False)
            behaviour = self._by_exe.get(path_key(exe))
            if behaviour is None:
                return finished(2)
        if on_event is not None:
            on_event("uninstaller_started", elapsed_s=0.0)
        for path in behaviour.removes:
            real = self._resolve(path, final=False)
            if path_key(real) in self._nodes:
                self._take_subtree(real)
        for hive, key_name in behaviour.removes_records:
            self._records.pop((hive, key_name.casefold()), None)
        for key in behaviour.removes_registry:
            low = key.casefold()
            for k in [k for k in self._registry if k == low or k.startswith(low + "\\")]:
                del self._registry[k]
            for k in [k for k in self._registry_types if k[0] == "64" and
                      (k[1] == low or k[1].startswith(low + "\\"))]:
                del self._registry_types[k]
        if on_event is not None:
            on_event("uninstaller_job_empty", active_processes=0, elapsed_s=0.0)
        return UninstallerResult(behaviour.exit_code, total_processes=1)

    def restore(self, record: MoveRecord) -> None:
        entry = self._recovery.get(record.recovery_id)
        if entry is None:
            raise HostError(f"unknown recovery id {record.recovery_id}")
        if entry[0] == "nodes":
            _, real, taken = entry
            if any(k in self._nodes for k, _ in taken):
                raise HostError(f"restore target already exists: {real}")
            self.add_dir(parent(real))
            for k, n in taken:
                self._nodes[k] = n
        else:
            _, key, (name, value), *rest = entry
            current = self.registry_values(key) or {}
            if any(n.casefold() == name.casefold() for n in current):
                raise HostError(f"restore target already exists: {key}\\{name}")
            self.set_registry_value(key, name, value, kind=rest[0] if rest else None)
        del self._recovery[record.recovery_id]

    # ------------------------------------------------------------------ evaluation only
    def snapshot(self) -> dict[str, str]:
        """Unit id -> fingerprint. Units: F file, D directory, J junction, V registry value, K registry key,
        U uninstall record, P package. Paths and keys are case-folded."""
        units: dict[str, str] = {}
        for k, n in self._nodes.items():
            if n.kind == "file":
                pe = n.pe or PeInfo()
                units["F|" + k] = hashlib.sha256(n.content).hexdigest() + f"|{pe.product_name}|{pe.company}|{pe.signed_by}"
            elif n.kind == "dir":
                units["D|" + k] = "dir"
            else:
                units["J|" + k] = path_key(n.target)
        for k, (_, values) in self._registry.items():
            units["K|" + k] = "key"
            for vname, (_, value) in values.items():
                units[f"V|{k}|{vname}"] = repr(value)
        for k, (_, values) in self._registry32.items():
            units["K32|" + k] = "key"
            for vname, (_, value) in values.items():
                units[f"V32|{k}|{vname}"] = repr(value)
        for (hive, name), rec in self._records.items():
            units[f"U|{hive}|{name}"] = repr(sorted(rec.values.items()))
        for p in self._packages:
            units["P|" + p.identity.casefold()] = p.display_name
        return units

    def clone(self) -> "MemoryHost":
        other = MemoryHost.__new__(MemoryHost)
        other.profile = dict(self.profile)
        other._nodes = {k: replace(n) for k, n in self._nodes.items()}
        other._registry = {k: (d, dict(v)) for k, (d, v) in self._registry.items()}
        other._registry32 = {k: (d, dict(v)) for k, (d, v) in self._registry32.items()}
        other._registry_types = dict(self._registry_types)
        other._records = dict(self._records)
        other._packages = list(self._packages)
        other._links = dict(self._links)
        other._links32 = dict(self._links32)
        other._by_command = dict(self._by_command)
        other._by_exe = dict(self._by_exe)
        other._recovery = {}
        other._ids = itertools.count(1)
        other._node_ids = itertools.count(max((n.identity for n in self._nodes.values()), default=0) + 1)
        other.operations = []
        return other
