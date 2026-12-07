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
import itertools
from dataclasses import dataclass, field, replace

from .hostapi import (MSI_COMMAND, FileInfo, MoveRecord, Package, PeInfo, UninstallRecord, UninstallerResult, name_of,
                      norm_path, parent, path_key, reg_key, split_command)

DEFAULT_PROFILE = {
    "USERPROFILE": r"C:\Users\fixture",
    "DESKTOP": r"C:\Users\fixture\Desktop",
    "DOWNLOADS": r"C:\Users\fixture\Downloads",
    "DOCUMENTS": r"C:\Users\fixture\Documents",
    "APPDATA": r"C:\Users\fixture\AppData\Roaming",
    "LOCALAPPDATA": r"C:\Users\fixture\AppData\Local",
    "TEMP": r"C:\Users\fixture\AppData\Local\Temp",
    "PROGRAMS": r"C:\Users\fixture\AppData\Local\Programs",
    "PROGRAMFILES": r"C:\Program Files",
    "PROGRAMFILESX86": r"C:\Program Files (x86)",
    "PROGRAMDATA": r"C:\ProgramData",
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
    target: str | None = None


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
        self._records: dict[tuple[str, str], UninstallRecord] = {}
        self._packages: list[Package] = []
        self._links: dict[str, str] = {}   # registry key (case-folded) -> the key it is a link to
        self._by_command: dict[str, _Behaviour] = {}
        self._by_exe: dict[str, _Behaviour] = {}
        self._recovery: dict[str, list] = {}
        self._ids = itertools.count(1)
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
                self._nodes[path_key(p)] = _Node(p, "dir")
            elif node.kind != "dir":
                raise HostError(f"{p} exists and is not a directory")

    def add_file(self, path: str, content: bytes | str = b"", pe: PeInfo | None = None) -> None:
        path = norm_path(path)
        self.add_dir(parent(path))
        data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        self._nodes[path_key(path)] = _Node(path, "file", data, pe)

    def add_junction(self, path: str, target: str) -> None:
        path = norm_path(path)
        self.add_dir(parent(path))
        if path_key(path) in self._nodes:
            raise HostError(f"{path} already exists")
        self._nodes[path_key(path)] = _Node(path, "junction", target=norm_path(target))

    def set_registry_value(self, key: str, name: str, value: object) -> None:
        key = reg_key(key)
        display, values = self._registry.setdefault(key.casefold(), (key, {}))
        values[name.casefold()] = (name, value)
        # make parent keys exist so subkey listing works
        parts = key.split("\\")
        for i in range(2, len(parts)):
            k = "\\".join(parts[:i])
            self._registry.setdefault(k.casefold(), (k, {}))

    def add_registry_link(self, key: str, target: str) -> None:
        """Make `key` a registry symbolic link to `target`. Reads and deletes through it land in the target, as
        on Windows when a key is opened without asking for the link itself."""
        self._links[reg_key(key).casefold()] = reg_key(target)
        self._registry.setdefault(reg_key(key).casefold(), (reg_key(key), {}))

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
        rid = f"{job_id}-{next(self._ids)}"
        self._recovery[rid] = ["value", reg_key(key), backup]
        return MoveRecord(f"{reg_key(key)}\\{name}", rid)

    def run_uninstaller(self, command: str, timeout_s: int) -> UninstallerResult:
        self.operations.append({"op": "run", "command": command})
        behaviour = self._by_command.get(_command_key(command))
        if behaviour is None:
            if MSI_COMMAND.match(command):
                return UninstallerResult(1605)   # Windows Installer: unknown product
            try:
                exe = norm_path(split_command(command)[0] or "")   # the same parser the gate uses
            except ValueError:
                return UninstallerResult(2)
            node = self._node(exe, final=True)
            if node is None or node.kind != "file":
                return UninstallerResult(2)
            behaviour = self._by_exe.get(path_key(exe))
            if behaviour is None:
                return UninstallerResult(2)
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
        return UninstallerResult(behaviour.exit_code)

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
            _, key, (name, value) = entry
            current = self.registry_values(key) or {}
            if any(n.casefold() == name.casefold() for n in current):
                raise HostError(f"restore target already exists: {key}\\{name}")
            self.set_registry_value(key, name, value)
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
        other._records = dict(self._records)
        other._packages = list(self._packages)
        other._links = dict(self._links)
        other._by_command = dict(self._by_command)
        other._by_exe = dict(self._by_exe)
        other._recovery = {}
        other._ids = itertools.count(1)
        other.operations = []
        return other
