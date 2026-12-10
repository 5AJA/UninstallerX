"""Static checks with the standard library only, run as a unit test.

Windows-only modules cannot be executed in WSL, so mistakes there stay hidden until the first run on Windows. This
test caught one: a method appended after a function's `return` instead of inside its class. It checks
1. unreachable code and nested functions that are never used,
2. undefined names,
3. `self.method()` calls with no such method,
4. that every host method the pipeline, the app and win_verify.py call exists on WindowsHost (and, for the pipeline,
   on MemoryHost too).
"""
import ast
import builtins
import symtable
import unittest
from pathlib import Path

# Python 3.14 exposes this compiler-generated name for conditional annotation scopes in symtable.
BUILTINS = set(dir(builtins)) | {"__file__", "__name__", "__doc__", "WindowsError",
                                   "__conditional_annotations__"}


def classes_of(tree):
    return {n.name: n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)}


def methods(cls):
    out = set()
    for n in cls.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.add(n.name)
        elif isinstance(n, ast.Assign):
            out |= {t.id for t in n.targets if isinstance(t, ast.Name)}
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            out.add(n.target.id)
    return out


def check(root: Path) -> list[str]:
    problems = []
    files = sorted(list((root / "src").rglob("*.py")) + list((root / "scripts").glob("*.py")))

    for f in files:
        src = f.read_text(encoding="utf-8")
        tree = ast.parse(src)
        rel = f.relative_to(root)
        # 1. unreachable statements (a block "exits" when its last statement always returns/raises/continues/breaks)
        def exits(stmt):
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
                return True
            if isinstance(stmt, ast.If):
                return bool(stmt.orelse) and block_exits(stmt.body) and block_exits(stmt.orelse)
            if isinstance(stmt, (ast.With, ast.AsyncWith)):
                return block_exits(stmt.body)
            if isinstance(stmt, ast.Try):
                if stmt.finalbody and block_exits(stmt.finalbody):
                    return True
                return block_exits(stmt.body) and all(block_exits(h.body) for h in stmt.handlers)
            return False
        def block_exits(block):
            return bool(block) and exits(block[-1])
        for node in ast.walk(tree):
            for field in ("body", "orelse", "finalbody"):
                block = getattr(node, field, None)
                if not isinstance(block, list): continue
                for i, stmt in enumerate(block[:-1]):
                    if exits(stmt):
                        problems.append(f"{rel}:{block[i + 1].lineno}: unreachable code after line {stmt.lineno}")
                        break
        # 1b. nested functions that the enclosing function never uses
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                inner = [n for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
                loaded = {t.id for t in ast.walk(node) if isinstance(t, ast.Name) and isinstance(t.ctx, ast.Load)}
                for n in inner:
                    if n.name not in loaded and not n.decorator_list:
                        problems.append(f"{rel}:{n.lineno}: nested function {n.name}() is never used in {node.name}()")
        # 2. undefined names via symtable
        module_names = set()
        for n in tree.body:
            if isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)): module_names.add(n.name)
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                module_names |= {(a.asname or a.name).split(".")[0] for a in n.names}
            else:
                for t in ast.walk(n):
                    if isinstance(t, ast.Name) and isinstance(t.ctx, ast.Store): module_names.add(t.id)
                    elif isinstance(t, (ast.Import, ast.ImportFrom)):
                        module_names |= {(a.asname or a.name).split(".")[0] for a in t.names}
        def walk(tab):
            for sym in tab.get_symbols():
                if sym.is_referenced() and sym.is_global() and not sym.is_assigned() and not sym.is_imported():
                    name = sym.get_name()
                    if name not in module_names and name not in BUILTINS:
                        problems.append(f"{rel}: undefined name '{name}' in {tab.get_name()}()")
            for child in tab.get_children(): walk(child)
        top = symtable.symtable(src, str(f), "exec")
        for child in top.get_children(): walk(child)
        for sym in top.get_symbols():
            if sym.is_referenced() and not sym.is_assigned() and not sym.is_imported() and not sym.is_namespace():
                if sym.get_name() not in BUILTINS and sym.get_name() not in module_names:
                    problems.append(f"{rel}: undefined module-level name '{sym.get_name()}'")
        # 3. self.<method>() must exist in the class
        for cname, cls in classes_of(tree).items():
            if cls.bases and any(not (isinstance(b, ast.Name) and b.id in ("Exception", "RuntimeError", "OSError", "Protocol")) for b in cls.bases):
                continue
            have = methods(cls)
            attrs = {t.attr for n in ast.walk(cls) for t in ast.walk(n) if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self" and isinstance(t.ctx, ast.Store)}
            for n in ast.walk(cls):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and n.func.value.id == "self":
                    if n.func.attr not in have and n.func.attr not in attrs:
                        problems.append(f"{rel}:{n.lineno}: self.{n.func.attr}() is not defined in class {cname}")

    # 4. host API coverage: every method the pipeline calls on a host must exist on WindowsHost and MemoryHost
    def class_methods(path, name):
        return methods(classes_of(ast.parse(path.read_text(encoding="utf-8")))[name])
    win = class_methods(root / "src/uninstallerx/winhost.py", "WindowsHost")
    mem = class_methods(root / "src/uninstallerx/memhost.py", "MemoryHost")
    proto = class_methods(root / "src/uninstallerx/hostapi.py", "Host")
    used = {}
    for f in [root / "src/uninstallerx" / n for n in ("pipeline.py", "gate.py", "discovery.py", "app.py")] + [root / "scripts/win_verify.py"]:
        if not f.exists(): continue
        for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if not isinstance(n, ast.Attribute): continue
            v = n.value
            base = v.id if isinstance(v, ast.Name) else v.attr if isinstance(v, ast.Attribute) else None
            made = isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id == "WindowsHost"
            if base == "host" or made:
                used.setdefault(n.attr, (f.name, made or f.name in ("app.py", "win_verify.py")))
    for name, (where, windows_only) in sorted(used.items()):
        if name not in win: problems.append(f"{where}: host.{name} is not implemented by WindowsHost")
        if name not in mem and not windows_only: problems.append(f"{where}: host.{name} is not implemented by MemoryHost")
    missing_proto = sorted(m for m in proto if m not in win)
    if missing_proto: problems.append(f"WindowsHost lacks Host protocol methods: {missing_proto}")
    return problems


class StaticChecks(unittest.TestCase):
    def test_no_static_problems(self):
        problems = check(Path(__file__).resolve().parents[1])
        self.assertEqual(problems, [], "\n".join(problems))


if __name__ == "__main__":
    unittest.main()
