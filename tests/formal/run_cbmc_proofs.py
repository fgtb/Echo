#!/usr/bin/env python3
"""Phase 4A Bounded Model Checking Suite (CBMC 6.6.0).

Mechanically extracts live emitted C functions from hardened `ernos` in `$TMPDIR`
and runs strict CBMC proofs (`--bounds-check --pointer-check --signed-overflow-check
--unsigned-overflow-check --div-by-zero-check --unwinding-assertions`, zero
`--no-unwinding-assertions`) across Echo's native C and emitted-C security primitives.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ERNOS = Path.home() / "ernos-private-backup-2026-12-09/target/release/ernos"
ERNOS_BIN = os.environ.get("ERNOS_BIN") or (
    str(DEFAULT_ERNOS) if DEFAULT_ERNOS.exists() else (shutil.which("ernos") or "")
)
ERNOS_ROOT = Path(ERNOS_BIN).resolve().parents[2] if ERNOS_BIN else Path()

CBMC_BIN = os.environ.get("CBMC_BIN") or shutil.which("cbmc") or "cbmc"
CBMC_FLAGS = [
    "--bounds-check",
    "--pointer-check",
    "--signed-overflow-check",
    "--unsigned-overflow-check",
    "--div-by-zero-check",
    "--unwinding-assertions",
    "--slice-formula",
]

EXTRACTED_FN_NAMES = (
    "socket_signed_result",
    "network_prefix_matches",
    "http_decimal",
    "http_hexadecimal",
    "file_base64_group",
    "provider_valid_utf8",
)


def extract_c_function(c_src: str, fn_name: str) -> str:
    m = re.search(rf"(?m)^long long {re.escape(fn_name)}\s*\([^)]*\)\s*\{{", c_src)
    if not m:
        raise RuntimeError(f"Could not find emitted C definition for `{fn_name}`")
    start = m.start()
    depth = 0
    pos = m.end() - 1
    n = len(c_src)
    while pos < n:
        ch = c_src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return c_src[start : pos + 1]
        pos += 1
    raise RuntimeError(f"Unbalanced braces extracting `{fn_name}`")


def capture_extracted_functions(work: Path) -> Path:
    for sub in ("stdlib", "runtime"):
        src = ERNOS_ROOT / sub
        if src.exists():
            (work / sub).symlink_to(src)
    (work / "app").symlink_to(ROOT / "app")

    fake_bin = work / "fake_cc"
    fake_bin.mkdir()
    shim = fake_bin / "clang"
    shim.write_text(
        '#!/bin/sh\ncase "$1" in *_compiled.c) cp "$1" "$ECHO_CAPTURE_C" 2>/dev/null || true; exit 1;; *) exit 0;; esac\n',
        encoding="utf-8",
    )
    shim.chmod(0o755)
    for alias in ("gcc", "cc"):
        (fake_bin / alias).symlink_to(shim)

    ep_probe = work / "cbmc_capture.ep"
    ep_probe.write_text(
        textwrap.dedent(
            """
            Use "app/transport/local_socket".
            Use "app/network/public_address".
            Use "app/transport/http_head".
            Use "app/transport/http_body".
            Use "app/archive/file_base64".
            Use "app/providers/local_json".

            To start returning Number.
            Let a be socket_signed_result(0).
            Let b be network_prefix_matches(0, 0, 0).
            Let c be http_decimal("0").
            Let d be http_hexadecimal("0").
            Let e be file_base64_group(0, 0, 0, 1).
            Let f be provider_valid_utf8("").
            Give back a + b + c + d + e + f.
            Done.
            """
        ),
        encoding="utf-8",
    )

    captured_c = work / "captured_full.c"
    emit_env = os.environ.copy()
    emit_env["PATH"] = f"{fake_bin}:{emit_env.get('PATH', '')}"
    emit_env["ECHO_CAPTURE_C"] = str(captured_c)
    subprocess.run([ERNOS_BIN, str(ep_probe)], cwd=work, env=emit_env, capture_output=True, text=True)
    if not captured_c.exists():
        raise RuntimeError("Failed to capture emitted C from ernos")

    c_text = captured_c.read_text(encoding="utf-8")
    # Slice after runtime amalgamation so we extract definitions, not forward declarations
    marker = "/* Thread Spawn Wrappers */"
    pos = c_text.find(marker)
    user_c = c_text[pos:] if pos >= 0 else c_text

    extracted_file = work / "extracted_fns.c"
    pieces = [extract_c_function(user_c, fn) for fn in EXTRACTED_FN_NAMES]
    extracted_file.write_text("\n\n".join(pieces) + "\n", encoding="utf-8")
    return extracted_file


def write_harnesses(work: Path, extracted_file: Path) -> list[tuple[str, Path, str, list[str]]]:
    # Darwin stub headers for echo_awake.c on non-Darwin hosts
    stubs = work / "darwin_stubs"
    (stubs / "CoreFoundation").mkdir(parents=True)
    (stubs / "IOKit/pwr_mgt").mkdir(parents=True)
    (stubs / "CoreFoundation/CoreFoundation.h").write_text(
        "typedef const void *CFStringRef;\n#define CFSTR(x) ((CFStringRef)(x))\n",
        encoding="utf-8",
    )
    (stubs / "libproc.h").write_text(
        "#include <stdint.h>\n#include <sys/types.h>\n"
        "#define PROC_ALL_PIDS 1\n#define PROC_PIDPATHINFO_MAXSIZE 4096\n"
        "int proc_listpids(uint32_t type, uint32_t ti, void *buf, int sz);\n"
        "int proc_pidpath(int pid, void *buf, uint32_t sz);\n",
        encoding="utf-8",
    )
    (stubs / "IOKit/pwr_mgt/IOPMLib.h").write_text(
        "typedef unsigned int IOPMAssertionID;\ntypedef int IOReturn;\n"
        "#define kIOReturnSuccess 0\n#define kIOPMNullAssertionID 0\n#define kIOPMAssertionLevelOn 255\n"
        "#define kIOPMAssertionTypePreventUserIdleSystemSleep CFSTR(\"Prevent\")\n"
        "IOReturn IOPMAssertionCreateWithName(CFStringRef t, unsigned int l, CFStringRef n, IOPMAssertionID *id);\n"
        "IOReturn IOPMAssertionRelease(IOPMAssertionID id);\n",
        encoding="utf-8",
    )

    h1 = work / "harness1_echo_awake.c"
    h1.write_text(
        f"""
        #include <assert.h>
        #include <limits.h>
        #include <stdint.h>
        #include <string.h>
        #include <sys/types.h>

        extern int nondet_int(void);
        extern char nondet_char(void);

        static int g_mode = 0;
        static int g_calls = 0;

        int proc_listpids(uint32_t type, uint32_t ti, void *buffer, int buffersize) {{
            (void)type; (void)ti;
            int ret = nondet_int();
            if (g_calls == 0) {{
                g_calls++;
                assert(buffer == NULL && buffersize == 0);
                if (g_mode == 0) {{
                    __CPROVER_assume(ret <= 0 || ret > INT_MAX - 4096);
                }} else {{
                    __CPROVER_assume(ret > 0 && ret <= 32);
                }}
                return ret;
            }}
            g_calls++;
            assert(buffer != NULL && buffersize > 0);
            __CPROVER_assume(ret <= 8 * (int)sizeof(pid_t));
            if (ret > 0) {{
                int n = ret / (int)sizeof(pid_t);
                pid_t *p = (pid_t *)buffer;
                for (int i = 0; i < n; i++) p[i] = nondet_int();
            }}
            return ret;
        }}

        int proc_pidpath(int pid, void *buffer, uint32_t buffersize) {{
            (void)pid;
            assert(buffer != NULL && buffersize == 4095u);
            int ret = nondet_int();
            if (ret > 0) {{
                char *b = (char *)buffer;
                int fill = nondet_int();
                __CPROVER_assume(fill >= 0 && fill <= 8);
                for (int i = 0; i < fill; i++) b[i] = nondet_char();
                b[buffersize - 1] = nondet_char();
            }}
            return ret;
        }}

        #define ECHO_PRIMARY_EXECUTABLE "/Applications/Echo/bin/server"
        #define main echo_awake_unused_main
        #include "{ROOT / "tools/power/echo_awake.c"}"
        #undef main

        void proof_echo_awake_overflow_guards(void) {{
            g_mode = 0; g_calls = 0;
            assert(echo_running() == -1);
        }}

        void proof_echo_awake_bounded_scan(void) {{
            g_mode = 1; g_calls = 0;
            int r = echo_running();
            assert(r == -1 || r == 0 || r == 1);
        }}
        """,
        encoding="utf-8",
    )

    h2 = work / "harness2_voice_callbacks.c"
    h2.write_text(
        f"""
        #include <assert.h>
        #include <limits.h>
        #include <stdint.h>
        #include <stdlib.h>

        extern int nondet_int(void);

        static int g_lock_held = 0;
        #define pthread_mutex_t int
        #define PTHREAD_MUTEX_INITIALIZER 0
        static int mock_lock(int *m) {{ (void)m; assert(!g_lock_held); g_lock_held = 1; return 0; }}
        static int mock_unlock(int *m) {{ (void)m; assert(g_lock_held); g_lock_held = 0; return 0; }}
        #define pthread_mutex_lock mock_lock
        #define pthread_mutex_unlock mock_unlock
        #define _PTHREAD_H 1
        #define _SYS_PTHREAD_TYPES_H_ 1

        #include "{ROOT / "engine/discord_voice/voice_callbacks.c"}"

        static voice_sink g_last_A = NULL;
        static int g_calls_A = 0;
        static voice_sink g_last_B = NULL;
        static int g_calls_B = 0;
        static int g_reenter = 0;

        static void setter_A(voice_sink cb);
        static void setter_B(voice_sink cb);

        static void maybe_reenter(void) {{
            if (g_reenter <= 0) return;
            int do_it = nondet_int();
            if (!do_it) return;
            g_reenter--;
            int op = nondet_int();
            __CPROVER_assume(op >= 0 && op <= 2);
            if (op == 0) (void)echo_voice_logging_hold((void *)setter_A);
            else if (op == 1) (void)echo_voice_logging_hold((void *)setter_B);
            else echo_voice_logging_drop();
        }}

        static void setter_A(voice_sink cb) {{
            assert(!g_lock_held);
            if (cb != NULL) assert(g_calls_B == 0 || g_last_B == NULL);
            g_last_A = cb; g_calls_A++;
            maybe_reenter();
        }}

        static void setter_B(voice_sink cb) {{
            assert(!g_lock_held);
            if (cb != NULL) assert(g_calls_A == 0 || g_last_A == NULL);
            g_last_B = cb; g_calls_B++;
            maybe_reenter();
        }}

        static void check_inv(void) {{
            assert(sink_transitioning == 0 && !g_lock_held);
            assert((sink_users > 0) == (sink_active_setter != NULL));
            if (sink_users == 0) {{
                assert(sink_active_setter == NULL && sink_setter == NULL);
                if (g_calls_A > 0) assert(g_last_A == NULL);
                if (g_calls_B > 0) assert(g_last_B == NULL);
            }} else {{
                assert(sink_active_setter == sink_setter);
                if (sink_active_setter == setter_A) {{
                    assert(g_calls_A > 0 && g_last_A == echo_voice_log_sink);
                    if (g_calls_B > 0) assert(g_last_B == NULL);
                }} else {{
                    assert(sink_active_setter == setter_B);
                    assert(g_calls_B > 0 && g_last_B == echo_voice_log_sink);
                    if (g_calls_A > 0) assert(g_last_A == NULL);
                }}
            }}
        }}

        void proof_voice_callbacks_reentrant(void) {{
            sink_setter = NULL; sink_active_setter = NULL; sink_users = 0; sink_transitioning = 0;
            g_lock_held = 0; g_last_A = NULL; g_calls_A = 0; g_last_B = NULL; g_calls_B = 0;
            g_reenter = 2;
            for (int step = 0; step < 4; step++) {{
                int op = nondet_int();
                __CPROVER_assume(op >= 0 && op <= 3);
                if (op == 0) (void)echo_voice_logging_hold((void *)setter_A);
                else if (op == 1) (void)echo_voice_logging_hold((void *)setter_B);
                else if (op == 2) echo_voice_logging_drop();
                else assert(echo_voice_logging_hold(NULL) == 0);
                check_inv();
            }}
        }}

        void proof_voice_callbacks_uint_max(void) {{
            sink_setter = setter_A; sink_active_setter = setter_A;
            sink_users = UINT_MAX - 1u; sink_transitioning = 0;
            g_lock_held = 0; g_last_A = echo_voice_log_sink; g_calls_A = 1;
            g_last_B = NULL; g_calls_B = 0; g_reenter = 1;
            for (int step = 0; step < 3; step++) {{
                int op = nondet_int();
                __CPROVER_assume(op >= 0 && op <= 2);
                if (op == 0) {{
                    unsigned pre = sink_users;
                    int r = echo_voice_logging_hold((void *)setter_A);
                    if (pre == UINT_MAX) assert(r == 0 && sink_users == UINT_MAX);
                }} else if (op == 1) {{
                    assert(echo_voice_logging_hold((void *)setter_B) == 0);
                }} else {{
                    echo_voice_logging_drop();
                }}
                check_inv();
            }}
        }}
        """,
        encoding="utf-8",
    )

    h3 = work / "harness3_primitives.c"
    h3.write_text(
        f"""
        #include <assert.h>
        #include <limits.h>
        #include <stdint.h>
        #include <string.h>

        extern int nondet_int(void);
        extern unsigned int nondet_uint(void);
        extern long long nondet_long_long(void);
        extern uint8_t nondet_uint8(void);
        extern char nondet_char(void);

        static int ep_gc_root_sp = 0;
        static inline void ep_gc_push_root(void *p) {{ (void)p; }}
        static inline void ep_gc_pop_roots(int n) {{ (void)n; }}
        static inline void ep_gc_restore_root_sp(int sp) {{ (void)sp; }}
        static inline void ep_gc_maybe_collect(void) {{}}

        static inline long long ep_div(long long a, long long b) {{
            if (b == 0) return 0;
            if (a == (-9223372036854775807LL - 1LL) && b == -1LL) return (-9223372036854775807LL - 1LL);
            if (b == 10 && a >= 9223372036854775798LL && a <= 9223372036854775807LL) {{
                return (a >= 9223372036854775800LL) ? 922337203685477580LL : 922337203685477579LL;
            }}
            return a / b;
        }}
        static inline long long ep_mod(long long a, long long b) {{
            if (b == 0) return 0;
            if (a == (-9223372036854775807LL - 1LL) && b == -1LL) return 0;
            return a % b;
        }}
        static const char *g_cached_str = NULL;
        static long long g_cached_len = 0;
        static inline long long string_length(const char *s) {{
            if (!s) return 0;
            if (s == g_cached_str) return g_cached_len;
            return (long long)strlen(s);
        }}
        static inline long long get_character(const char *s, long long index) {{
            if (!s) return 0;
            long long len = (s == g_cached_str) ? g_cached_len : (long long)strlen(s);
            if (index < 0 || index >= len) return 0;
            return (unsigned char)s[index];
        }}
        static inline long long to_lower_char(long long ch) {{
            if (ch > 64 && ch < 91) return ch + 32;
            return ch;
        }}
        static inline long long peek_byte(long long ptr, long long offset) {{
            if (!ptr || offset < 0) return 0;
            return (long long)((unsigned char *)(uintptr_t)ptr)[offset];
        }}
        static inline long long poke_byte(long long ptr, long long offset, long long value) {{
            if (!ptr || offset < 0) return 0;
            ((unsigned char *)(uintptr_t)ptr)[offset] = (unsigned char)value;
            return 0;
        }}
        static inline long long str_to_ptr(long long s) {{ return s; }}

        #include "{extracted_file}"

        void proof_socket_signed_result(void) {{
            uint32_t u = nondet_uint();
            long long r = socket_signed_result((long long)u);
            assert(r == (long long)(int32_t)u);
        }}

        void proof_network_prefix_matches(void) {{
            uint8_t addr[16], pref[16];
            for (int i = 0; i < 16; i++) {{ addr[i] = nondet_uint8(); pref[i] = nondet_uint8(); }}
            long long bits = nondet_long_long();
            __CPROVER_assume(bits >= 0 && bits <= 128);
            long long res = network_prefix_matches((long long)(uintptr_t)addr, (long long)(uintptr_t)pref, bits);
            long long exp = 1;
            int full = (int)(bits / 8), partial = (int)(bits % 8);
            for (int i = 0; i < full; i++) {{ if (addr[i] != pref[i]) {{ exp = 0; break; }} }}
            if (exp && partial > 0) {{
                unsigned sh = (unsigned)(8 - partial);
                if ((addr[full] >> sh) != (pref[full] >> sh)) exp = 0;
            }}
            assert(res == exp);
        }}

        void proof_http_decimal_no_overflow(void) {{
            char buf[22];
            int len = nondet_int();
            __CPROVER_assume(len >= 0 && len <= 21);
            for (int i = 0; i < len; i++) {{ buf[i] = nondet_char(); __CPROVER_assume(buf[i] != '\\0'); }}
            buf[len] = '\\0';
            g_cached_str = buf; g_cached_len = len;
            long long r = http_decimal((long long)(uintptr_t)buf);
            g_cached_str = NULL;
            assert(r >= -1);
            if (len == 0) assert(r == -1);
        }}

        void proof_http_hexadecimal_no_overflow(void) {{
            char buf[20];
            int len = nondet_int();
            __CPROVER_assume(len >= 0 && len <= 19);
            for (int i = 0; i < len; i++) {{ buf[i] = nondet_char(); __CPROVER_assume(buf[i] != '\\0'); }}
            buf[len] = '\\0';
            long long r = http_hexadecimal((long long)(uintptr_t)buf);
            assert(r >= -1);
            if (len == 0) assert(r == -1);
        }}

        void proof_file_base64_group(void) {{
            uint8_t out[4] = {{0, 0, 0, 0}};
            long long value = nondet_long_long(), bytes = nondet_long_long();
            __CPROVER_assume(value >= 0 && value <= 16777215LL && bytes >= 1 && bytes <= 3);
            long long off = file_base64_group((long long)(uintptr_t)out, 0, value, bytes);
            assert(off == 4);
            for (int i = 0; i < 4; i++) {{
                uint8_t c = out[i];
                int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
                assert(ok);
            }}
        }}

        static int ref_rfc3629(const uint8_t *b, int len) {{
            int i = 0;
            while (i < len) {{
                uint8_t b0 = b[i];
                if (b0 <= 0x7Fu) {{ i += 1; }}
                else if (b0 >= 0xC2u && b0 <= 0xDFu) {{
                    if (i + 1 >= len || b[i+1] < 0x80u || b[i+1] > 0xBFu) return 0;
                    i += 2;
                }} else if (b0 == 0xE0u) {{
                    if (i + 2 >= len || b[i+1] < 0xA0u || b[i+1] > 0xBFu || b[i+2] < 0x80u || b[i+2] > 0xBFu) return 0;
                    i += 3;
                }} else if ((b0 >= 0xE1u && b0 <= 0xECu) || (b0 >= 0xEEu && b0 <= 0xEFu)) {{
                    if (i + 2 >= len || b[i+1] < 0x80u || b[i+1] > 0xBFu || b[i+2] < 0x80u || b[i+2] > 0xBFu) return 0;
                    i += 3;
                }} else if (b0 == 0xEDu) {{
                    if (i + 2 >= len || b[i+1] < 0x80u || b[i+1] > 0x9Fu || b[i+2] < 0x80u || b[i+2] > 0xBFu) return 0;
                    i += 3;
                }} else if (b0 == 0xF0u) {{
                    if (i + 3 >= len || b[i+1] < 0x90u || b[i+1] > 0xBFu || b[i+2] < 0x80u || b[i+2] > 0xBFu || b[i+3] < 0x80u || b[i+3] > 0xBFu) return 0;
                    i += 4;
                }} else if (b0 >= 0xF1u && b0 <= 0xF3u) {{
                    if (i + 3 >= len || b[i+1] < 0x80u || b[i+1] > 0xBFu || b[i+2] < 0x80u || b[i+2] > 0xBFu || b[i+3] < 0x80u || b[i+3] > 0xBFu) return 0;
                    i += 4;
                }} else if (b0 == 0xF4u) {{
                    if (i + 3 >= len || b[i+1] < 0x80u || b[i+1] > 0x8Fu || b[i+2] < 0x80u || b[i+2] > 0xBFu || b[i+3] < 0x80u || b[i+3] > 0xBFu) return 0;
                    i += 4;
                }} else return 0;
            }}
            return 1;
        }}

        void proof_provider_valid_utf8_rfc3629(void) {{
            uint8_t buf[6];
            int len = nondet_int();
            __CPROVER_assume(len >= 0 && len <= 5);
            for (int i = 0; i < len; i++) {{ buf[i] = nondet_uint8(); __CPROVER_assume(buf[i] != 0); }}
            buf[len] = 0;
            assert(provider_valid_utf8((long long)(uintptr_t)buf) == (long long)ref_rfc3629(buf, len));
        }}
        """,
        encoding="utf-8",
    )

    inc_arg = [] if sys.platform == "darwin" else [f"-I{stubs}"]
    return [
        ("echo_awake_overflow_guards", h1, "proof_echo_awake_overflow_guards", [*inc_arg, "--unwind", "4"]),
        ("echo_awake_bounded_scan", h1, "proof_echo_awake_bounded_scan", [*inc_arg, "--unwind", "12"]),
        ("voice_callbacks_reentrant", h2, "proof_voice_callbacks_reentrant", ["--unwind", "5"]),
        ("voice_callbacks_uint_max", h2, "proof_voice_callbacks_uint_max", ["--unwind", "4"]),
        ("socket_signed_result", h3, "proof_socket_signed_result", ["--unwind", "4"]),
        ("network_prefix_matches", h3, "proof_network_prefix_matches", ["--unwind", "20"]),
        ("http_decimal_no_overflow", h3, "proof_http_decimal_no_overflow", ["--unwind", "25"]),
        ("http_hexadecimal_no_overflow", h3, "proof_http_hexadecimal_no_overflow", ["--unwind", "23"]),
        ("file_base64_group", h3, "proof_file_base64_group", ["--unwind", "70"]),
        ("provider_valid_utf8_rfc3629", h3, "proof_provider_valid_utf8_rfc3629", ["--unwind", "10"]),
    ]


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="echo-cbmc-gate-") as tmp:
        work = Path(tmp)
        extracted = capture_extracted_functions(work)
        proofs = write_harnesses(work, extracted)
        for label, src, fn, extra in proofs:
            t0 = time.monotonic()
            cmd = [CBMC_BIN, str(src), "--function", fn, *CBMC_FLAGS, *extra]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            dt = time.monotonic() - t0
            if res.returncode != 0 or "VERIFICATION SUCCESSFUL" not in res.stdout:
                print(f"CBMC FAILED [{label}]:\n{res.stdout[-1500:]}\n{res.stderr[-1000:]}", file=sys.stderr)
                return 1
            print(f"  CBMC PASS [{label}] ({dt:.2f}s)")
    print(f"All {len(proofs)} CBMC 6.6.0 bounded model-checking proofs VERIFIED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
