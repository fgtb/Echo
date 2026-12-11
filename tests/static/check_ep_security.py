#!/usr/bin/env python3
"""Deterministic static security & structural guard for Echo Ernos (.ep) sources."""

from __future__ import annotations

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]

# Exact C_KEYWORDS from Ernos src/codegen.rs whose unmangled return-move assignment (`kw = 0;`)
# collides with C keywords or POSIX headers (<unistd.h>, <stdio.h>, <stdlib.h>, <time.h>, <sys/select.h>).
ERNOS_C_KEYWORDS = frozenset({
    "auto", "break", "case", "char", "const", "continue", "default",
    "do", "double", "else", "enum", "extern", "float", "for", "goto",
    "if", "int", "long", "register", "return", "short", "signed",
    "sizeof", "static", "struct", "switch", "typedef", "union",
    "unsigned", "void", "volatile", "while",
    "inline", "restrict", "_Bool", "_Complex", "_Imaginary",
    "_Alignas", "_Alignof", "_Atomic", "_Generic", "_Noreturn",
    "_Static_assert", "_Thread_local",
    "main", "printf", "scanf", "malloc", "free", "exit",
    "read", "write", "open", "close", "send", "recv",
    "select", "remove", "rename", "time", "sleep",
})

# 32-bit int-returning C functions that MUST NOT be declared via raw `external define`
# on Darwin arm64 (where Ernos prototypes `external define` as 64-bit `long long` without sign extension).
BANNED_EXTERNAL_DEFINES = frozenset({
    "system",
    "popen",
    "gets",
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "sqlite3_extended_errcode",
    "sqlite3_errcode",
    "sqlite3_column_bytes",
    "sqlite3_get_autocommit",
    "sqlite3_bind_blob",
    "sqlite3_open",
    "sqlite3_open_v2",
    "sqlite3_exec",
    "sqlite3_step",
    "sqlite3_finalize",
    "sqlite3_close",
    "sqlite3_close_v2",
})


def strip_ep_line(line: str) -> str:
    """Replace string literal contents with spaces and strip # line comments."""
    out: list[str] = []
    i = 0
    n = len(line)
    in_str = False
    while i < n:
        ch = line[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if ch == '"':
                in_str = False
                out.append('"')
            else:
                out.append(" ")
            i += 1
        else:
            if ch == "#":
                break
            if ch == '"':
                in_str = True
                out.append('"')
            else:
                out.append(ch)
            i += 1
    return "".join(out)


def split_functions(lines: list[str]) -> list[tuple[int, str, list[tuple[int, str, str]]]]:
    """Split an .ep file into (start_line, header, [(lineno, raw, stripped), ...]) blocks."""
    blocks: list[tuple[int, str, list[tuple[int, str, str]]]] = []
    cur_start = 1
    cur_hdr = "<module>"
    cur_lines: list[tuple[int, str, str]] = []
    fn_re = re.compile(r"^(To\s+\w+|define\s+\w+)")
    for idx, raw in enumerate(lines, 1):
        stripped = strip_ep_line(raw)
        if fn_re.match(stripped.strip()):
            if cur_lines:
                blocks.append((cur_start, cur_hdr, cur_lines))
            cur_start = idx
            cur_hdr = stripped.strip()
            cur_lines = [(idx, raw, stripped)]
        else:
            cur_lines.append((idx, raw, stripped))
    if cur_lines:
        blocks.append((cur_start, cur_hdr, cur_lines))
    return blocks


def scan_app_ep_files() -> list[str]:
    errors: list[str] = []
    app_files = sorted((ROOT / "app").rglob("*.ep"))
    test_files = sorted((ROOT / "tests").rglob("*.ep"))

    # 1. Check ERNOS_C_KEYWORDS return-move collision across both app/ and tests/
    give_back_re = re.compile(r"\b[Gg]ive\s+back\s+([A-Za-z_][A-Za-z0-9_]*)\s*\.")
    self_assign_re = re.compile(r"\bChange\s+([A-Za-z_][A-Za-z0-9_]*)\s+to\s+\1\s*\.\s*$")

    for ep in app_files + test_files:
        rel = ep.relative_to(ROOT)
        raw_lines = ep.read_text(encoding="utf-8").splitlines()
        for lineno, raw in enumerate(raw_lines, 1):
            code = strip_ep_line(raw)
            m_gb = give_back_re.search(code)
            if m_gb and m_gb.group(1) in ERNOS_C_KEYWORDS:
                errors.append(
                    f"{rel}:{lineno}: [NO_POSIX_RETURN_COLLISION] `Give back {m_gb.group(1)}.` "
                    f"emits unmangled `{m_gb.group(1)} = 0;` in C, colliding with C/POSIX `{m_gb.group(1)}`"
                )
            if ep.is_relative_to(ROOT / "app"):
                m_sa = self_assign_re.search(code)
                if m_sa:
                    errors.append(
                        f"{rel}:{lineno}: [NO_SELF_ASSIGN] redundant `Change {m_sa.group(1)} to {m_sa.group(1)}.` "
                        f"triggers `-Wself-assign` under `-Werror`"
                    )

    # 2. Deep security checks across all app/**/*.ep
    inline_dlsym_re = re.compile(r"\b(?:ep_dlcall\d*|ffi_call)\s*\(\s*ep_dlsym\s*\(")
    assign_dlsym_re = re.compile(r"\b(?:Let|Change|set)\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:be|to)\s+ep_dlsym\s*\(")
    assign_dlopen_re = re.compile(r"\b(?:Let|Change|set)\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:be|to)\s+ep_dlopen\s*\(")
    shell_exec_re = re.compile(r"\b(?:run_command|ep_run_command)\s*\(")
    dlsym_shell_re = re.compile(r'\b(?:ep_dlsym|echo_dlsym)\s*\([^,]+,\s*"(?:system|popen)"\s*\)')
    ext_def_re = re.compile(r"^\s*external\s+define\s+([A-Za-z_][A-Za-z0-9_]*)\b")

    for ep in app_files:
        rel = ep.relative_to(ROOT)
        text = ep.read_text(encoding="utf-8")
        raw_lines = text.splitlines()

        for lineno, raw in enumerate(raw_lines, 1):
            code = strip_ep_line(raw)
            if shell_exec_re.search(code) or dlsym_shell_re.search(raw):
                errors.append(f"{rel}:{lineno}: [NO_SHELL_EXEC] shell execution API is banned in app/")
            if inline_dlsym_re.search(code):
                errors.append(
                    f"{rel}:{lineno}: [NO_UNCHECKED_DLSYM] inline `ep_dlsym(...)` passed directly to `ep_dlcall*` "
                    f"(NULL symbol silently returns 0); use `echo_dlsym` or an explicit `is 0` check"
                )
            m_ext = ext_def_re.match(code)
            if m_ext and m_ext.group(1) in BANNED_EXTERNAL_DEFINES:
                errors.append(
                    f"{rel}:{lineno}: [BANNED_EXTERNAL_DEFINE] `external define {m_ext.group(1)}` has unsafe "
                    f"32-bit int return ABI or banned C symbol; use checked `ep_dlcall*` + `socket_signed_result`"
                )

        # Function-level checks for assigned ep_dlsym / ep_dlopen handles
        if rel != Path("app/retained_text.ep"):
            for fn_start, fn_hdr, fn_lines in split_functions(raw_lines):
                fn_code = "\n".join(c for _, _, c in fn_lines)
                for lineno, raw, code in fn_lines:
                    m_sym = assign_dlsym_re.search(code)
                    if m_sym:
                        var = m_sym.group(1)
                        # Must have a zero check on `var` inside the function if `ep_dlcall` or `ffi_call` is used
                        uses_call = re.search(rf"\b(?:ep_dlcall\d*|ffi_call)\s*\(\s*{re.escape(var)}\b", fn_code)
                        has_check = re.search(
                            rf"\b{re.escape(var)}\s+(?:is\s+(?:not\s+)?0|==\s*0|!=\s*0|is\s+less\s+than\s+1|is\s+at\s+least\s+1)\b",
                            fn_code,
                        )
                        if uses_call and not has_check:
                            errors.append(
                                f"{rel}:{lineno}: [NO_UNCHECKED_DLSYM] `{var}` from `ep_dlsym` passed to "
                                f"`ep_dlcall*`/`ffi_call` without null check in `{fn_hdr}`"
                            )
                    m_lib = assign_dlopen_re.search(code)
                    if m_lib:
                        lvar = m_lib.group(1)
                        # Safe if checked explicitly OR only used via `echo_dlsym(lvar, ...)` or helper that checks 0
                        uses_raw_dlsym = re.search(rf"\bep_dlsym\s*\(\s*{re.escape(lvar)}\b", fn_code)
                        has_lcheck = re.search(
                            rf"\b{re.escape(lvar)}\s+(?:is\s+(?:not\s+)?0|==\s*0|!=\s*0|is\s+less\s+than\s+1)\b",
                            fn_code,
                        )
                        if uses_raw_dlsym and not has_lcheck:
                            errors.append(
                                f"{rel}:{lineno}: [NO_UNCHECKED_DLOPEN] `{lvar}` from `ep_dlopen` passed to "
                                f"raw `ep_dlsym` without null check in `{fn_hdr}`"
                            )

        # Seatbelt `--` option terminator check on any file referencing /usr/bin/sandbox-exec
        if '"/usr/bin/sandbox-exec"' in text:
            if '"--"' not in text:
                errors.append(
                    f"{rel}:1: [SEATBELT_OPTION_TERMINATOR] `/usr/bin/sandbox-exec` launcher missing `\"--\"` "
                    f"option terminator before target executable"
                )

    # 3. Targeted architectural security invariants
    host_prof = (ROOT / "app/workspace/host_profile.ep").read_text(encoding="utf-8")
    if "file-map-executable" not in host_prof or "process-exec" not in host_prof.split("secret_roots")[-1]:
        errors.append(
            "app/workspace/host_profile.ep:1: [SEATBELT_SECRET_DENY] `secret_roots` deny rule must block "
            "`file-map-executable` and `process-exec`"
        )

    sb_prof = (ROOT / "app/workspace/sandbox_profile.ep").read_text(encoding="utf-8")
    if '(allow file-read-data (path-ancestors (param "ECHO_WORKSPACE")))' in sb_prof:
        errors.append(
            "app/workspace/sandbox_profile.ep:1: [SEATBELT_ANCESTOR_READ] `workspace_compiler_profile` must not "
            "grant `file-read-data` on `path-ancestors`"
        )

    emb = (ROOT / "app/tools/embodiment_tools.ep").read_text(encoding="utf-8")
    if "95" not in emb and '"_"' not in emb:
        errors.append(
            "app/tools/embodiment_tools.ep:1: [RESERVED_ENVELOPE_KEY_GUARD] `embodiment_envelope` must reject "
            "caller-supplied `_`-prefixed top-level keys"
        )

    sft = (ROOT / "app/tools/sft_tools.ep").read_text(encoding="utf-8")
    if "ESCAPE" not in sft:
        errors.append("app/tools/sft_tools.ep:1: [SQL_LIKE_ESCAPE] `claim_id LIKE` must specify `ESCAPE`")

    ctrl_http = (ROOT / "app/lifecycle/controller_http.ep").read_text(encoding="utf-8")
    if 'method is "POST"' not in ctrl_http and "web_origin_allowed(request, port, 1" not in ctrl_http:
        errors.append(
            "app/lifecycle/controller_http.ep:1: [CONTROLLER_POST_ORIGIN] `controller_http` must require `Origin` on POST"
        )

    diag = (ROOT / "app/transport/diagnostics.ep").read_text(encoding="utf-8")
    if "16777993" not in diag:
        errors.append(
            "app/transport/diagnostics.ep:1: [DIAGNOSTICS_OPEN_FLAGS] `diagnostics.ep` must open logs with "
            "`O_WRONLY | O_APPEND | O_NOFOLLOW | O_CREAT | O_CLOEXEC` (16777993)"
        )

    return errors


def main() -> int:
    errors = scan_app_ep_files()
    if errors:
        print(f"check_ep_security: FAILED ({len(errors)} violation(s)):", file=sys.stderr)
        for err in errors[:50]:
            print(f"  - {err}", file=sys.stderr)
        if len(errors) > 50:
            print(f"  ... and {len(errors) - 50} more", file=sys.stderr)
        return 1
    print("check_ep_security: OK (0 violations across app/ and tests/ .ep files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
