#!/usr/bin/env python3
"""Phase 4 Hardened Assurance 1-to-1 Bounded Model Checking & SMT Regressions.

Each test method in `Phase4FormalRegressions` corresponds 1-to-1 with a formal
counterexample documented under `## Mechanical verification — Phase 4 (Bounded model checking & SMT)`
in root `SECURITY.md`.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]

DEFAULT_ERNOS = Path.home() / "ernos-private-backup-2026-12-09/target/release/ernos"
ERNOS_BIN = os.environ.get("ERNOS_BIN") or (
    str(DEFAULT_ERNOS) if DEFAULT_ERNOS.exists() else (shutil.which("ernos") or "")
)
ERNOS_ROOT = Path(ERNOS_BIN).resolve().parents[2] if ERNOS_BIN else Path()

LINUX_DARWIN_NET_SHIM_C = r"""
#if !defined(__APPLE__)
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <string.h>

static int echo_p4_inet_pton(int af, const char *src, void *dst) {
    if (af == 30) af = AF_INET6;
    return inet_pton(af, src, dst);
}

static void *echo_p4_dlopen(const char *p) {
    if (!p) return NULL;
    if (strcmp(p, "/usr/lib/libSystem.B.dylib") == 0) return dlopen(NULL, RTLD_LAZY);
    if (strcmp(p, "/usr/lib/libsqlite3.dylib") == 0) {
        void *h = dlopen("libsqlite3.so.0", RTLD_LAZY);
        return h ? h : dlopen("libsqlite3.so", RTLD_LAZY);
    }
    return dlopen(p, RTLD_LAZY);
}

static void *echo_p4_dlsym(void *handle, const char *sym) {
    if (!handle || !sym) return NULL;
    if (strcmp(sym, "inet_pton") == 0) return (void *)&echo_p4_inet_pton;
    return dlsym(handle, sym);
}
#endif
"""


def compile_and_run_ep(ep_source: str) -> subprocess.CompletedProcess[str]:
    if not ERNOS_BIN:
        raise RuntimeError("ERNOS_BIN not found")

    with tempfile.TemporaryDirectory(prefix="echo-p4-ep-") as tmp:
        work = Path(os.path.realpath(tmp))
        for sub in ("stdlib", "runtime"):
            src = ERNOS_ROOT / sub
            if src.exists():
                (work / sub).symlink_to(src)
        (work / "app").symlink_to(ROOT / "app")

        c_file = work / "captured_compiled.c"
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

        harness_ep = work / "harness_p4.ep"
        harness_ep.write_text(textwrap.dedent(ep_source), encoding="utf-8")

        emit_env = os.environ.copy()
        emit_env["PATH"] = f"{fake_bin}:{emit_env.get('PATH', '')}"
        emit_env["ECHO_CAPTURE_C"] = str(c_file)
        subprocess.run([ERNOS_BIN, str(harness_ep)], cwd=work, env=emit_env, capture_output=True, text=True)
        if not c_file.exists():
            chk = subprocess.run([ERNOS_BIN, "--check", str(harness_ep)], cwd=work, capture_output=True, text=True)
            raise AssertionError(f"Failed to emit C:\n{chk.stderr}\n{chk.stdout}")

        if sys.platform != "darwin":
            c_text = c_file.read_text(encoding="utf-8")
            c_text = LINUX_DARWIN_NET_SHIM_C + "\n" + c_text
            c_text = c_text.replace("void* handle = dlopen(p, RTLD_LAZY);", "void* handle = echo_p4_dlopen(p);", 1)
            c_text = c_text.replace(
                "void* sym = dlsym((void*)handle, (const char*)name);",
                "void* sym = echo_p4_dlsym((void*)handle, (const char*)name);",
                1,
            )
            c_file.write_text(c_text, encoding="utf-8")

        bin_path = work / "harness_p4_bin"
        link_sql = "-lsqlite3" if sys.platform == "darwin" else "-l:libsqlite3.so.0"
        comp = subprocess.run(
            [
                "clang", "-O0", "-g",
                "-fsanitize=address,undefined", "-fno-sanitize=function", "-fno-sanitize-recover=all",
                "-DEP_HAS_SQLITE", "-DEP_FUZZING", "-Wno-unused-command-line-argument",
                str(c_file), "-o", str(bin_path), "-lm", "-lpthread", "-ldl", link_sql,
            ],
            cwd=work,
            capture_output=True,
            text=True,
        )
        if comp.returncode != 0:
            raise AssertionError(f"clang compile failed:\n{comp.stderr}")

        run_env = os.environ.copy()
        run_env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
        run_env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        return subprocess.run([str(bin_path)], cwd=work, env=run_env, capture_output=True, text=True, timeout=60)


class Phase4FormalRegressions(unittest.TestCase):
    """2 strict 1-to-1 Phase 4 Z3 SMT counterexample regressions."""

    def test_provider_number_is_finite_rejects_exponent_saturation_cancellation(self) -> None:
        """Verify Z3 witness 0.<100,000 zeros>1e1000000 (1e+899999) is rejected as non-finite."""
        res = compile_and_run_ep(
            """
            Use "app/providers/json_access".

            To build_frac_exp with zeros (Number) and exp_str (Text) returning Text.
            Let b be create_builder().
            Let a be builder_append(b, "0.").
            Let i be 0.
            Repeat while i is less than zeros.
            Change a to builder_append(b, "0").
            Increase i by 1.
            Done.
            Change a to builder_append(b, "1e").
            Change a to builder_append(b, exp_str).
            Give back ptr_to_str(builder_to_string(b)).
            Done.

            To start returning Number.
            # 1. Z3 overflow counterexample: Z_true=100,000, E_exp=1,000,000 -> E_true=+899,999 (Inf)
            Let overflow_witness be build_frac_exp(100000, "1000000").
            If provider_number_is_finite(overflow_witness) is not 0, give back 1.

            # 2. Exact cancellation to 1.0: Z_true=100,000, E_exp=100,001 -> E_true=0 (1.0, finite)
            Let unit_witness be build_frac_exp(100000, "100001").
            If provider_number_is_finite(unit_witness) is not 1, give back 2.

            # 3. Boundary finite max: Z_true=100,000, E_exp=100,306 -> E_true=+305 (finite)
            Let max_witness be build_frac_exp(100000, "100306").
            If provider_number_is_finite(max_witness) is not 1, give back 3.

            # 4. One past boundary: Z_true=100,000, E_exp=100,307 -> E_true=+306 (rejected)
            Let over_witness be build_frac_exp(100000, "100307").
            If provider_number_is_finite(over_witness) is not 0, give back 4.

            # 5. Z3 integer-mantissa cancellation witness: 1<400 zeros>e-400 -> E_true=0 (1.0, finite)
            Let ib be create_builder().
            Let ia be builder_append(ib, "1").
            Let j be 0.
            Repeat while j is less than 400.
            Change ia to builder_append(ib, "0").
            Increase j by 1.
            Done.
            Change ia to builder_append(ib, "e-400").
            Let int_cancel be ptr_to_str(builder_to_string(ib)).
            If provider_number_is_finite(int_cancel) is not 1, give back 5.

            Say "Z3_FINITE_OK".
            Give back 0.
            Done.
            """
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("Z3_FINITE_OK", res.stdout)

    def test_special_ranges_denies_non_forwardable_ipv6_overlays_and_nat64(self) -> None:
        """Verify non-forwardable IPv6 overlays (ORCHIDv2 2001:20::/28, DET 2001:30::/28) and NAT64 are denied."""
        res = compile_and_run_ep(
            """
            Use "app/network/public_address".

            To check_v6 with lib (Number), addr_text (Text) returning Number.
            Let bytes be research_native_words(2).
            If ep_dlcall3(echo_dlsym(lib, "inet_pton"), 30, str_to_ptr(addr_text), get_list_data_ptr(bytes)) is not 1.
            Give back -1.
            Done.
            Give back network_address_public(lib, 30, get_list_data_ptr(bytes)).
            Done.

            To start returning Number.
            Let lib be ep_dlopen("/usr/lib/libSystem.B.dylib").
            If lib is 0, give back 1.

            # Non-forwardable overlay & translation prefixes must be denied (0)
            If check_v6(lib, "2001:20::1") is not 0, give back 2.
            If check_v6(lib, "2001:30::1") is not 0, give back 3.
            If check_v6(lib, "64:ff9b::127.0.0.1") is not 0, give back 4.
            If check_v6(lib, "2001:10::1") is not 0, give back 5.
            If check_v6(lib, "2001:db8::1") is not 0, give back 6.

            # Genuine global forwardable IPv6 addresses remain allowed (1)
            If check_v6(lib, "2606:4700:4700::1111") is not 1, give back 7.
            If check_v6(lib, "2001:4860:4860::8888") is not 1, give back 8.
            If check_v6(lib, "2001:1::1") is not 1, give back 9.

            Let cl be ep_dlclose(lib).
            Say "IPV6_OVERLAY_DENY_OK".
            Give back 0.
            Done.
            """
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("IPV6_OVERLAY_DENY_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
