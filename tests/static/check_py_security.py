#!/usr/bin/env python3
"""Deterministic AST security, mirror-parity, and native-C banned-API scanner for Echo."""

from __future__ import annotations

import ast
from pathlib import Path
import re
import sys
import warnings

ROOT = Path(__file__).resolve().parents[2]

SUBPROCESS_CALLS = frozenset({"run", "Popen", "call", "check_call", "check_output"})
BANNED_PY_CALLS = frozenset({
    "os.system",
    "os.popen",
    "commands.getoutput",
    "commands.getstatusoutput",
    "pickle.load",
    "pickle.loads",
    "marshal.load",
    "marshal.loads",
    "shelve.open",
    "tempfile.mktemp",
})

BANNED_C_APIS = frozenset({
    "gets",
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "scanf",
    "fscanf",
    "sscanf",
    "atoi",
    "atol",
    "atoll",
    "system",
    "popen",
    "mktemp",
})

MIRROR_PAIRS = (
    ("app/monitor/review.py", "tools/monitor/review.py"),
    ("app/monitor/worker.py", "tools/monitor/worker.py"),
    ("app/monitor/monitor_prompt.txt", "tools/monitor/monitor_prompt.txt"),
    ("tools/operations/echo_owner_admin.py", "tools/setup/echo-admin.py"),
)


def call_dotted_name(node: ast.AST) -> str:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def scan_python_files() -> list[str]:
    errors: list[str] = []
    py_dirs = [ROOT / "app", ROOT / "tools", ROOT / "tests"]
    py_files = sorted(
        p for d in py_dirs if d.exists() for p in d.rglob("*.py")
        if "__pycache__" not in p.parts
    )

    for py in py_files:
        rel = py.relative_to(ROOT)
        src = py.read_text(encoding="utf-8")
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", SyntaxWarning)
                tree = ast.parse(src, filename=str(rel))
        except (SyntaxError, SyntaxWarning) as exc:
            lineno = getattr(exc, "lineno", 1) or 1
            msg = getattr(exc, "msg", str(exc))
            errors.append(f"{rel}:{lineno}: [PY_SYNTAX_ERROR] {msg}")
            continue

        is_prod = rel.parts[0] in ("app", "tools") and not rel.name.startswith("test_")
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                dotted = call_dotted_name(node.func)
                if is_prod and dotted in BANNED_PY_CALLS:
                    errors.append(f"{rel}:{node.lineno}: [BANNED_PY_API] `{dotted}` is prohibited")
                if is_prod and dotted in ("eval", "exec"):
                    errors.append(f"{rel}:{node.lineno}: [BANNED_EVAL_EXEC] `{dotted}()` is prohibited in app/tools")
                if dotted == "yaml.load":
                    has_loader = any(kw.arg == "Loader" for kw in node.keywords)
                    if not has_loader:
                        errors.append(f"{rel}:{node.lineno}: [UNSAFE_YAML_LOAD] `yaml.load` without SafeLoader")
                if is_prod and (
                    dotted.startswith("subprocess.") and dotted.split(".", 1)[1] in SUBPROCESS_CALLS
                ):
                    for kw in node.keywords:
                        if kw.arg == "shell" and not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                            errors.append(f"{rel}:{node.lineno}: [NO_SHELL_TRUE] `{dotted}(..., shell=...)` prohibited")

        # Check sandbox-exec `--` option terminator in app/ Python runners
        if rel.parts[0] == "app" and "sandbox-exec" in src:
            if '"--"' not in src and "'--'" not in src:
                errors.append(f"{rel}:1: [SEATBELT_OPTION_TERMINATOR_PY] `sandbox-exec` invocation missing `--`")

    # Check mirror parity pairs
    for left_rel, right_rel in MIRROR_PAIRS:
        left = ROOT / left_rel
        right = ROOT / right_rel
        if not left.exists() or not right.exists():
            errors.append(f"{left_rel}:1: [MIRROR_MISSING] expected mirror pair `{left_rel}` <-> `{right_rel}`")
            continue
        if left.read_bytes() != right.read_bytes():
            errors.append(f"{left_rel}:1: [MIRROR_DRIFT] `{left_rel}` and `{right_rel}` have drifted out of sync")

    return errors


def strip_c_comments_and_strings(src: str) -> str:
    """Strip C /* ... */, // ..., and string/char literals while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(src)
    state = "code"
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                state = "line_comment"
                out.append("  ")
                i += 2
                continue
            if ch == "/" and nxt == "*":
                state = "block_comment"
                out.append("  ")
                i += 2
                continue
            if ch == '"':
                state = "string"
                out.append('"')
                i += 1
                continue
            if ch == "'":
                state = "char"
                out.append("'")
                i += 1
                continue
            out.append(ch)
            i += 1
        elif state == "line_comment":
            if ch == "\n":
                state = "code"
                out.append("\n")
            else:
                out.append(" ")
            i += 1
        elif state == "block_comment":
            if ch == "*" and nxt == "/":
                state = "code"
                out.append("  ")
                i += 2
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
        elif state == "string":
            if ch == "\\" and i + 1 < n:
                out.append("\n" if nxt == "\n" else "  ")
                i += 2
                continue
            if ch == '"':
                state = "code"
                out.append('"')
            else:
                out.append("\n" if ch == "\n" else " ")
            i += 1
        elif state == "char":
            if ch == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if ch == "'":
                state = "code"
                out.append("'")
            else:
                out.append(" ")
            i += 1
    return "".join(out)


def scan_native_c_files() -> list[str]:
    errors: list[str] = []
    c_roots = [ROOT / "engine/discord_voice", ROOT / "tools/power"]
    c_files = sorted(
        p for d in c_roots if d.exists() for p in d.rglob("*")
        if p.suffix in (".c", ".h")
    )
    ident_re = re.compile(r"\b(" + "|".join(sorted(BANNED_C_APIS)) + r")\s*\(")
    for cf in c_files:
        rel = cf.relative_to(ROOT)
        stripped = strip_c_comments_and_strings(cf.read_text(encoding="utf-8"))
        for lineno, line in enumerate(stripped.splitlines(), 1):
            m = ident_re.search(line)
            if m:
                errors.append(f"{rel}:{lineno}: [BANNED_C_API] `{m.group(1)}(...)` is prohibited in native C")
    return errors


def main() -> int:
    errors = scan_python_files() + scan_native_c_files()
    if errors:
        print(f"check_py_security: FAILED ({len(errors)} violation(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print("check_py_security: OK (0 Python AST, mirror-parity, or native-C banned-API violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
