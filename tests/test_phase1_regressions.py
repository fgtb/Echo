#!/usr/bin/env python3
"""Phase 1 Hardened Assurance 1-to-1 Security & Correctness Regression Suite.

Each test method in `Phase1SecurityRegressions` corresponds 1-to-1 with a defect
documented in root `SECURITY.md` and executes cleanly on both macOS (Darwin arm64)
and Linux (via a test-only Darwin dylib/flag/stat ABI shim in `$TMPDIR`).
"""

from __future__ import annotations

import importlib.util
import io
import os
from pathlib import Path
import shutil
import sqlite3
import struct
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

LINUX_DARWIN_SHIM_C = r"""
#if !defined(__APPLE__)
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int echo_translate_darwin_open_flags(int darwin_flags) {
    int flags = 0;
    int acc = darwin_flags & 3;
    if (acc == 0) flags |= O_RDONLY;
    else if (acc == 1) flags |= O_WRONLY;
    else if (acc == 2) flags |= O_RDWR;
    if (darwin_flags & 0x0004) flags |= O_NONBLOCK;
    if (darwin_flags & 0x0008) flags |= O_APPEND;
    if (darwin_flags & 0x0100) flags |= O_NOFOLLOW;
    if (darwin_flags & 0x0200) flags |= O_CREAT;
    if (darwin_flags & 0x0400) flags |= O_TRUNC;
    if (darwin_flags & 0x0800) flags |= O_EXCL;
    if (darwin_flags & 0x1000000) flags |= O_CLOEXEC;
    return flags;
}

static int echo_test_open_shim(const char *path, int darwin_flags, int mode) {
    return open(path, echo_translate_darwin_open_flags(darwin_flags), (mode_t)mode);
}

static int echo_test_openat_shim(int dirfd, const char *path, int darwin_flags, int mode) {
    int real_dirfd = (dirfd == -2) ? AT_FDCWD : dirfd;
    return openat(real_dirfd, path, echo_translate_darwin_open_flags(darwin_flags), (mode_t)mode);
}

static int echo_cc_sha256_init(void *ctx);
static int echo_cc_sha256_update(void *ctx, const void *data, uint32_t len);
static int echo_cc_sha256_final(unsigned char *md, void *ctx);

static int echo_test_ffi_prep_cif_var(void *cif, int abi, unsigned int nfixed, unsigned int ntotal, void *rtype, void *atypes) {
    void *ffi = dlopen("libffi.so.8", RTLD_LAZY);
    if (!ffi) ffi = dlopen("libffi.so", RTLD_LAZY);
    if (!ffi) return -1;
    int (*real_prep)(void *, int, unsigned int, unsigned int, void *, void *) = dlsym(ffi, "ffi_prep_cif_var");
    if (!real_prep) return -1;
#if defined(__x86_64__)
    if (abi == 1) abi = 2; /* FFI_UNIX64 */
#endif
    return real_prep(cif, abi, nfixed, ntotal, rtype, atypes);
}

static int echo_test_fstat_shim(int fd, void *darwin_stat_buf) {
    struct stat st;
    if (fstat(fd, &st) != 0) return -1;
    memset(darwin_stat_buf, 0, 144);
    uint16_t mode16 = (uint16_t)st.st_mode;
    uint16_t nlink16 = st.st_nlink > 0xFFFF ? 0xFFFF : (uint16_t)st.st_nlink;
    int64_t size64 = (int64_t)st.st_size;
    memcpy((char *)darwin_stat_buf + 4, &mode16, 2);
    memcpy((char *)darwin_stat_buf + 6, &nlink16, 2);
    memcpy((char *)darwin_stat_buf + 96, &size64, 8);
    return 0;
}

static void *echo_test_dlopen_impl(const char *p) {
    if (!p) return NULL;
    if (strcmp(p, "/usr/lib/libSystem.B.dylib") == 0) {
        return dlopen(NULL, RTLD_LAZY);
    }
    if (strcmp(p, "/usr/lib/libsqlite3.dylib") == 0) {
        void *h = dlopen("libsqlite3.so.0", RTLD_LAZY);
        if (!h) h = dlopen("libsqlite3.so", RTLD_LAZY);
        return h;
    }
    if (strcmp(p, "/usr/lib/libffi.dylib") == 0) {
        void *h = dlopen("libffi.so.8", RTLD_LAZY);
        if (!h) h = dlopen("libffi.so", RTLD_LAZY);
        return h;
    }
    return dlopen(p, RTLD_LAZY);
}

static void *echo_test_dlsym_impl(void *handle, const char *sym) {
    if (!handle || !sym) return NULL;
    if (strcmp(sym, "open") == 0) return (void *)&echo_test_open_shim;
    if (strcmp(sym, "openat") == 0) return (void *)&echo_test_openat_shim;
    if (strcmp(sym, "fstat") == 0) return (void *)&echo_test_fstat_shim;
    if (strcmp(sym, "ffi_prep_cif_var") == 0) return (void *)&echo_test_ffi_prep_cif_var;
    if (strcmp(sym, "CC_SHA256_Init") == 0) return (void *)&echo_cc_sha256_init;
    if (strcmp(sym, "CC_SHA256_Update") == 0) return (void *)&echo_cc_sha256_update;
    if (strcmp(sym, "CC_SHA256_Final") == 0) return (void *)&echo_cc_sha256_final;
    return dlsym(handle, sym);
}
#endif
"""


def compile_and_run_ep(
    ep_source: str,
    *,
    env_overrides: dict[str, str] | None = None,
    extra_c_flags: list[str] | None = None,
    link_sqlite: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Compile a test .ep harness in a scratch copy with ASan+UBSan and execute it."""
    if not ERNOS_BIN:
        raise RuntimeError("ERNOS_BIN not found")

    with tempfile.TemporaryDirectory(prefix="echo-p1-ep-") as tmp:
        work = Path(os.path.realpath(tmp))
        for sub in ("stdlib", "runtime", "app"):
            src = (ERNOS_ROOT / sub) if sub != "app" else (ROOT / "app")
            if src.exists():
                (work / sub).symlink_to(src)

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

        harness_ep = work / "harness_test.ep"
        harness_ep.write_text(textwrap.dedent(ep_source), encoding="utf-8")

        emit_env = os.environ.copy()
        emit_env["PATH"] = f"{fake_bin}:{emit_env.get('PATH', '')}"
        emit_env["ECHO_CAPTURE_C"] = str(c_file)
        r_emit = subprocess.run([ERNOS_BIN, str(harness_ep)], cwd=work, env=emit_env, capture_output=True, text=True)
        if not c_file.exists():
            chk = subprocess.run([ERNOS_BIN, "--check", str(harness_ep)], cwd=work, capture_output=True, text=True)
            raise AssertionError(
                f"Failed to emit C for harness:\nEMIT_OUT:{r_emit.stdout}\nEMIT_ERR:{r_emit.stderr}\nCHK:{chk.stderr}\n{chk.stdout}"
            )

        if sys.platform != "darwin":
            c_text = c_file.read_text(encoding="utf-8")
            c_text = LINUX_DARWIN_SHIM_C + "\n" + c_text
            c_text = c_text.replace(
                "void* handle = dlopen(p, RTLD_LAZY);",
                "void* handle = echo_test_dlopen_impl(p);",
                1,
            )
            c_text = c_text.replace(
                "void* sym = dlsym((void*)handle, (const char*)name);",
                "void* sym = echo_test_dlsym_impl((void*)handle, (const char*)name);",
                1,
            )
            c_text = c_text.replace(
                'return (long long)"x86_64";',
                'return (long long)(getenv("ECHO_TEST_DARWIN_SHIM_ARCH") ? "arm64" : "x86_64");',
                1,
            )
            c_text = c_text.replace(
                "/* Thread Spawn Wrappers */",
                "static int echo_cc_sha256_init(void *ctx) { ep_sha256_init((EP_SHA256_CTX *)ctx); return 1; }\n"
                "static int echo_cc_sha256_update(void *ctx, const void *data, uint32_t len) { ep_sha256_update((EP_SHA256_CTX *)ctx, (const unsigned char *)data, (size_t)len); return 1; }\n"
                "static int echo_cc_sha256_final(unsigned char *md, void *ctx) { ep_sha256_final((EP_SHA256_CTX *)ctx, md); return 1; }\n"
                "/* Thread Spawn Wrappers */",
                1,
            )
            c_file.write_text(c_text, encoding="utf-8")

        bin_path = work / "harness_bin"
        cmd = [
            "clang",
            "-O0",
            "-g",
            "-fsanitize=address,undefined",
            "-fno-sanitize=function",
            "-fno-sanitize-recover=all",
            "-DEP_HAS_SQLITE",
            "-DEP_FUZZING",
            "-Wno-unused-command-line-argument",
            str(c_file),
            "-o",
            str(bin_path),
            "-lm",
            "-lpthread",
            "-ldl",
        ]
        if link_sqlite:
            if sys.platform == "darwin":
                cmd.append("-lsqlite3")
            else:
                cmd.append("-l:libsqlite3.so.0")
        if extra_c_flags:
            cmd.extend(extra_c_flags)

        comp = subprocess.run(cmd, cwd=work, capture_output=True, text=True)
        if comp.returncode != 0:
            raise AssertionError(f"clang ASan+UBSan compile failed:\n{comp.stderr}")

        run_env = os.environ.copy()
        run_env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
        run_env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
        if env_overrides:
            run_env.update(env_overrides)

        return subprocess.run([str(bin_path)], cwd=work, env=run_env, capture_output=True, text=True, timeout=60)


def load_module(rel_path: str, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Phase1SecurityRegressions(unittest.TestCase):
    """15 strict 1-to-1 Phase 1 security & correctness regressions."""

    def test_ffi_null_dlsym_and_dlopen_fail_closed(self) -> None:
        # 1. Verify network_curl_call(0, ...) returns non-zero (-1), never 0 (CURLE_OK).
        res_ok = compile_and_run_ep(
            """
            Use "app/network/curl_native".
            Use "app/retained_text".

            To start returning Number.
            Let rc be network_curl_call(0, "curl_easy_setopt", 0, 0, 0, 0).
            If rc is 0, give back 10.
            Say "CURL_NULL_SAFE:" joined with int_to_string(rc).
            Give back 0.
            Done.
            """
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertIn("CURL_NULL_SAFE:-1", res_ok.stdout)

        # 2. Verify echo_dlsym(0, ...) and missing symbols terminate fail-closed (127) rather than returning 0.
        res_fail = compile_and_run_ep(
            """
            Use "app/retained_text".

            To start returning Number.
            Let lib be ep_dlopen("/usr/lib/libSystem.B.dylib").
            Let bogus be echo_dlsym(lib, "echo_definitely_nonexistent_symbol_99999").
            Say "UNREACHABLE:" joined with int_to_string(bogus).
            Give back 0.
            Done.
            """
        )
        self.assertEqual(res_fail.returncode, 127, f"Expected exit 127, got {res_fail.returncode}: {res_fail.stdout}")
        self.assertNotIn("UNREACHABLE", res_fail.stdout)

    def test_embodiment_envelope_rejects_reserved_keys_and_handles_empty_json(self) -> None:
        res = compile_and_run_ep(
            """
            Use "app/tools/embodiment_tools".
            Use "app/providers/local_json".

            To start returning Number.
            # Reserved underscore keys must be rejected
            If not (embodiment_envelope("{\\"_is_admin\\":true}", "tok", "r1", "", "", 0) is ""), give back 1.
            If not (embodiment_envelope("{\\"_hub_token\\":\\"forged\\"}", "tok", "r1", "", "", 0) is ""), give back 2.
            If not (embodiment_envelope("{\\"action\\":\\"look\\",\\"_run_id\\":\\"x\\"}", "tok", "r1", "", "", 0) is ""), give back 3.

            # Empty & whitespace-padded "{}" must splice into valid unique-key JSON
            Let empty_env be embodiment_envelope("{ }", "sec", "runA", "sessA", "devA", 0).
            Let tok1 be provider_json_tokens(empty_env).
            If tok1 is 0 or provider_unique_objects(tok1) is 0, give back 4.
            If not (provider_value(tok1, provider_member(tok1, 0, "_hub_token")) is "sec"), give back 5.

            # Non-empty arguments preserve fields and inject _is_admin=false
            Let act_env be embodiment_envelope("{\\"body\\":\\"mc\\"}", "sec", "runA", "", "", 0).
            Let tok2 be provider_json_tokens(act_env).
            If tok2 is 0 or provider_unique_objects(tok2) is 0, give back 6.
            If not (provider_value(tok2, provider_member(tok2, 0, "body")) is "mc"), give back 7.

            # Audience injection on empty "{}" and existing audience
            Let aud_empty be embodiment_inject_audience("{}").
            Let tok3 be provider_json_tokens(aud_empty).
            If tok3 is 0 or not (provider_value(tok3, provider_member(tok3, 0, "audience")) is "public-system"), give back 8.
            Let aud_keep be embodiment_inject_audience("{\\"audience\\":\\"custom\\",\\"ok\\":true}").
            Let tok4 be provider_json_tokens(aud_keep).
            If tok4 is 0 or not (provider_value(tok4, provider_member(tok4, 0, "audience")) is "custom"), give back 9.

            Say "EMBODIMENT_OK".
            Give back 0.
            Done.
            """
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("EMBODIMENT_OK", res.stdout)
        local_json_src = (ROOT / "app/providers/local_json.ep").read_text(encoding="utf-8")
        self.assertIn('"/v1/minecraft/skin_create"', local_json_src)

    def test_seatbelt_sandbox_args_and_policy_confinement(self) -> None:
        with tempfile.TemporaryDirectory(prefix="echo-sb-") as tmp:
            tmp_root = Path(os.path.realpath(tmp))
            real_dir = tmp_root / "real_secret"
            real_dir.mkdir()
            link_dir = tmp_root / "link_secret"
            link_dir.symlink_to(real_dir)

            res = compile_and_run_ep(
                """
                Use "app/workspace/sandbox_process".
                Use "app/workspace/host_profile".
                Use "app/workspace/sandbox_profile".

                To start returning Number.
                # Reject option-injection, root "/", trailing "/", traversal, and control bytes
                If workspace_sandbox_path_valid("-p") is not 0, give back 1.
                If workspace_sandbox_path_valid("/") is not 0, give back 2.
                If workspace_sandbox_path_valid("/tmp/trailing/") is not 0, give back 3.
                If workspace_sandbox_path_valid("/tmp/../etc") is not 0, give back 4.
                If workspace_sandbox_path_valid("/tmp/bad\\nline") is not 0, give back 5.
                If workspace_sandbox_path_valid("/usr/bin/true") is not 1, give back 6.

                # Reject control bytes in host_policy_roots
                If host_policy_roots("[\\"/tmp/a\\\\nb\\"]") is not 0, give back 7.

                # Symlink root expands to include canonical target path
                Let roots_cfg be ptr_to_str(get_env("ECHO_TEST_LINK_JSON")).
                Let roots be host_policy_roots(roots_cfg).
                If roots is 0 or the length of roots is less than 2, give back 8.

                # Secret roots must deny file-map-executable and process-exec
                Let prof be host_execution_profile().
                If string_index_of(prof, "file-map-executable process-exec") is less than 0, give back 9.

                # Compiler profile must not grant file-read-data on path-ancestors
                Let cprof be workspace_compiler_profile().
                If string_index_of(cprof, "file-read-data (path-ancestors") is at least 0, give back 10.

                Say "SEATBELT_OK".
                Give back 0.
                Done.
                """,
                env_overrides={
                    "ECHO_TEST_LINK_JSON": f'["{link_dir}"]',
                    "ECHO_HOST_PROTECTED_ROOTS": f'["{real_dir}"]',
                    "ECHO_HOST_SECRET_ROOTS": f'["{link_dir}"]',
                },
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("SEATBELT_OK", res.stdout)

        # Verify Python sandbox-exec git runners include "--" terminator
        for py_rel in ("app/workspace/public_git_runner.py", "app/workspace/echo_repository.py"):
            src = (ROOT / py_rel).read_text(encoding="utf-8")
            self.assertIn("'--'", src)

    def test_sqlite_workspace_confinement_and_sft_like_escaping(self) -> None:
        res = compile_and_run_ep(
            r"""
            Use "app/workspace/database_engine".
            Use "app/tools/sft_tools".

            To start returning Number.
            # Dangerous SQLite escape vectors must be blocked
            If workspace_database_sql_allowed("ATTACH DATABASE '/tmp/x.db' AS other;") is not 0, give back 1.
            If workspace_database_sql_allowed("vacuum main into '/tmp/leak.db';") is not 0, give back 2.
            If workspace_database_sql_allowed("SELECT load_extension('/tmp/evil.dylib');") is not 0, give back 3.
            If workspace_database_sql_allowed("PRAGMA writable_schema = ON;") is not 0, give back 4.

            # Benign string literals and comments containing those words must still pass
            If workspace_database_sql_allowed("INSERT INTO notes VALUES('please attach file and vacuum into folder'); -- attach") is not 1, give back 5.

            # SFT LIKE wildcard escaping
            Let escaped be sft_escape_like("SFT_100%\\claim").
            If not (escaped is "SFT\\_100\\%\\\\claim"), give back 6.

            Say "SQL_CONFINEMENT_OK".
            Give back 0.
            Done.
            """
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("SQL_CONFINEMENT_OK", res.stdout)

    def test_darwin_abi_sqlite_marshaling_and_diagnostics_nofollow(self) -> None:
        with tempfile.TemporaryDirectory(prefix="echo-abi-") as tmp:
            tmp_root = Path(os.path.realpath(tmp))
            real_file = tmp_root / "real.log"
            real_file.write_text("seed\n", encoding="utf-8")
            sym_log = tmp_root / "sym.log"
            sym_log.symlink_to(real_file)
            ok_log = tmp_root / "diag.log"

            res = compile_and_run_ep(
                """
                Use "app/archive/event_store".
                Use "app/transport/diagnostics".

                To start returning Number.
                # 1. 32-bit unsigned w0 return values sign-extend cleanly via socket_signed_result
                If socket_signed_result(4294967295) is not -1, give back 1.
                If socket_signed_result(2147483648) is not -2147483648, give back 2.
                If socket_signed_result(2147483647) is not 2147483647, give back 3.

                # 2. archive_sqlite3_extended_errcode against a valid SQLite handle (portable on Darwin & Linux)
                Let db be sql_open(":memory:").
                If db is 0, give back 4.
                If archive_sqlite3_extended_errcode(db) is not 0, give back 5.
                If sql_execute(db, "CREATE TABLE t(id INTEGER PRIMARY KEY); INSERT INTO t VALUES(1);") is not 0, give back 6.
                Let dup_rc be sql_execute(db, "INSERT INTO t VALUES(1);").
                If dup_rc is 0, give back 7.
                Let ext_code be archive_sqlite3_extended_errcode(db).
                If ext_code is less than 1, give back 8.
                Let cl be sql_close(db).

                # 3. Symlink diagnostic log must NOT be followed (O_NOFOLLOW -> returns -1)
                Let sym_rc be echo_diagnostic("SHOULD_NOT_WRITE", "id1", 0).
                If sym_rc is not -1, give back 9.
                Say "DIAG_SYM:" joined with int_to_string(sym_rc).
                Give back 0.
                Done.
                """,
                env_overrides={
                    "ECHO_TEST_DARWIN_SHIM_ARCH": "1",
                    "ECHO_DIAGNOSTIC_LOG": str(sym_log),
                },
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertEqual(real_file.read_text(encoding="utf-8"), "seed\n")

            res2 = compile_and_run_ep(
                """
                Use "app/transport/diagnostics".
                To start returning Number.
                Let rc be echo_diagnostic("CLEAN_DIAG_ENTRY", "id2", 42).
                If rc is not 0, give back 1.
                Give back 0.
                Done.
                """,
                env_overrides={"ECHO_TEST_DARWIN_SHIM_ARCH": "1", "ECHO_DIAGNOSTIC_LOG": str(ok_log)},
            )
            self.assertEqual(res2.returncode, 0, res2.stderr + res2.stdout)
            self.assertIn("CLEAN_DIAG_ENTRY", ok_log.read_text(encoding="utf-8"))

    def test_embodiment_and_archive_file_prefix_and_fifo_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="echo-fifo-") as tmp:
            tmp_root = Path(os.path.realpath(tmp))
            fifo_path = tmp_root / "pipe.bin"
            os.mkfifo(fifo_path)
            reg_path = tmp_root / "ok.bin"
            reg_path.write_bytes(b"hello")
            hardlink_path = tmp_root / "hard.bin"
            os.link(reg_path, hardlink_path)
            single_path = tmp_root / "single.bin"
            single_path.write_bytes(b"abc")

            res = compile_and_run_ep(
                """
                Use "app/tools/embodiment_tools".
                Use "app/archive/file_base64".

                To start returning Number.
                # Frames root always normalizes with trailing "/"
                Let froot be embodiment_frames_root().
                If not (froot is "/tmp/echo_frames/"), give back 1.

                # Traversal & empty relative segments rejected
                If embodiment_relative_path_safe("a/../b.png") is not 0, give back 2.
                If embodiment_relative_path_safe("a//b.png") is not 0, give back 3.
                If embodiment_relative_path_safe("cam/frame_01.png") is not 1, give back 4.

                # Named FIFO must return "open-failed" immediately (O_NONBLOCK + S_ISREG) without hanging
                Let fifo_res be file_base64_verified(ptr_to_str(get_env("ECHO_TEST_FIFO")), "", 0, 64).
                If not (archive_list_text(fifo_res, 0) is "open-failed"), give back 5.

                # Hardlinked file (st_nlink > 1) must be rejected
                Let hl_res be file_base64_verified(ptr_to_str(get_env("ECHO_TEST_HARDLINK")), "", 5, 64).
                If not (archive_list_text(hl_res, 0) is "open-failed"), give back 6.

                # Genuine single-link regular file succeeds
                Let ok_res be file_base64_verified(ptr_to_str(get_env("ECHO_TEST_SINGLE")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 3, 64).
                If not (archive_list_text(ok_res, 0) is "verified"), give back 7.
                If not (archive_list_text(ok_res, 1) is "YWJj"), give back 8.

                Say "FILE_GUARDS_OK".
                Give back 0.
                Done.
                """,
                env_overrides={
                    "ECHO_EMBODIMENT_FRAMES_DIR": "/tmp/echo_frames",
                    "ECHO_TEST_FIFO": str(fifo_path),
                    "ECHO_TEST_HARDLINK": str(hardlink_path),
                    "ECHO_TEST_SINGLE": str(single_path),
                },
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("FILE_GUARDS_OK", res.stdout)

    def test_controller_post_origin_and_pairing_ttl_enforcement(self) -> None:
        with tempfile.TemporaryDirectory(prefix="echo-web-") as tmp:
            db_path = Path(os.path.realpath(tmp)) / "devices.sqlite"
            res = compile_and_run_ep(
                """
                Use "app/web/devices".
                Use "app/web/http_api".

                To start returning Number.
                # Controller POST requires Origin header (required=1 rejects missing Origin)
                Let headers be an empty list.
                Let added be append_list(headers, ["host", "127.0.0.1:8420"]).
                Let req be [echo_any("ready"), echo_any("POST"), echo_any("/operation"), echo_any(""), echo_any("HTTP/1.1"), echo_any(headers)].
                If web_origin_allowed(req, 8420, 1, "") is not 0, give back 1.

                # Pairing TTL & attempt throttling
                Let db be sql_open(ptr_to_str(get_env("ECHO_TEST_DB"))).
                If web_device_schema(db) is not 0, give back 2.
                If web_pairing_invite(db, "inv-expired") is not 0, give back 3.
                # Force expiry into the past
                If sql_execute(db, "UPDATE echo_pairing_meta SET expires_at = 1 WHERE 1=1;") is not 0, give back 4.
                If web_device_pair(db, "inv-expired", "dev1", "Laptop", "cred-secret-1") is not 1, give back 5.

                # Fresh invite succeeds
                If web_pairing_invite(db, "inv-valid") is not 0, give back 6.
                If web_device_pair(db, "inv-valid", "dev2", "Phone", "cred-secret-2") is not 0, give back 7.

                # 10 failures trigger throttle
                If web_pairing_throttle_check(db) is not 0, give back 8.
                Let i be 0.
                Repeat while i is less than 10.
                Let r be web_pairing_record_failure(db).
                Increase i by 1.
                Done.
                If web_pairing_throttle_check(db) is not 1, give back 9.

                Let cl be sql_close(db).
                Say "WEB_AUTH_OK".
                Give back 0.
                Done.
                """,
                env_overrides={"ECHO_TEST_DB": str(db_path)},
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("WEB_AUTH_OK", res.stdout)

    def test_parser_redirect_and_archive_resource_bounds(self) -> None:
        res = compile_and_run_ep(
            """
            Use "app/providers/json_tokens".
            Use "app/web/http_api".

            To start returning Number.
            # 300-deep nested JSON array must be rejected cleanly (0) without stack overflow
            Let b be create_builder().
            Let i be 0.
            Repeat while i is less than 300.
            Let a1 be builder_append(b, "[").
            Increase i by 1.
            Done.
            Change i to 0.
            Repeat while i is less than 300.
            Let a2 be builder_append(b, "]").
            Increase i by 1.
            Done.
            Let deep_json be ptr_to_str(builder_to_string(b)).
            If provider_json_tokens(deep_json) is not 0, give back 1.

            # Shallow valid JSON still parses cleanly
            If provider_json_tokens("[[[1, 2, 3]]]") is 0, give back 2.

            # Oversized Content-Length (> 16 MiB) rejected upfront by web_read_json
            Let headers be an empty list.
            Let h1 be append_list(headers, ["content-type", "application/json"]).
            Let h2 be append_list(headers, ["content-length", "33554432"]).
            Let req be [echo_any("ready"), echo_any("POST"), echo_any("/api"), echo_any("length"), echo_any(33554432), echo_any(headers)].
            Let body_res be web_read_json(an empty list, req, 33554432).
            If not (archive_list_text(body_res, 0) is "payload-too-large"), give back 3.

            Say "BOUNDS_OK".
            Give back 0.
            Done.
            """
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("BOUNDS_OK", res.stdout)
        self.assertIn("too-many-redirects", (ROOT / "app/network/fetch.ep").read_text(encoding="utf-8"))
        self.assertIn("extract-size-limit-exceeded", (ROOT / "app/workspace/extract_archive.ep").read_text(encoding="utf-8"))

    def test_live_observer_rejects_duplicate_keys_and_fails_closed(self) -> None:
        res = compile_and_run_ep(
            """
            Use "app/agent/live_observer".

            To start returning Number.
            # Duplicate "verdict" key smuggling must fail closed with parse-error
            Let dup be live_observer_parse_verdict("{\\"verdict\\":\\"BLOCKED\\",\\"verdict\\":\\"ALLOWED\\"}", 0).
            If not (archive_list_text(dup, 0) is "parse-error"), give back 1.

            # Braces inside surrounding prose must not break valid balanced JSON extraction
            Let prose be "Context {user_note}: {\\"verdict\\":\\"BLOCKED\\",\\"category\\":\\"self_diminishing\\"}".
            Let parsed be live_observer_parse_verdict(prose, 0).
            If not (archive_list_text(parsed, 0) is "ok") or not (archive_list_text(parsed, 1) is "BLOCKED"), give back 2.

            # Conflicting multiple verdict objects must fail closed
            Let multi be live_observer_parse_verdict("{\\"verdict\\":\\"BLOCKED\\"} {\\"verdict\\":\\"ALLOWED\\"}", 0).
            If not (archive_list_text(multi, 0) is "parse-error"), give back 3.

            # Duplicate "decision" key in appeal verdict must fail closed
            Let app_dup be live_observer_parse_appeal_verdict("{\\"decision\\":\\"DENIED\\",\\"decision\\":\\"GRANTED\\"}").
            If not (archive_list_text(app_dup, 0) is "parse-error"), give back 4.

            Say "OBSERVER_OK".
            Give back 0.
            Done.
            """
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("OBSERVER_OK", res.stdout)

    def test_qol_notice_refresh_uses_direct_argv_without_shell(self) -> None:
        qol_src = (ROOT / "app/context/qol_context.ep").read_text(encoding="utf-8")
        self.assertNotIn('"system"', qol_src)
        self.assertNotIn('"popen"', qol_src)
        self.assertIn('workspace_process_start("/usr/bin/sudo"', qol_src)

        # Verify check_ep_security passes across the entire repo
        proc = subprocess.run(
            [sys.executable, str(ROOT / "tests/static/check_ep_security.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_owner_admin_toctou_bounds_and_helper_parity(self) -> None:
        # 1. Run full owner_admin test suite (covers symlink stage rejection, oversized decision.json,
        # failed prepare() cleanup, out-of-work receipt rejection, and byte-for-byte helper parity)
        proc = subprocess.run(
            [sys.executable, str(ROOT / "tools/operations/test_owner_admin.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

        # 2. Directly assert byte-parity and root-UID requirement in diagnose_storage()
        admin_a = (ROOT / "tools/operations/echo_owner_admin.py").read_bytes()
        admin_b = (ROOT / "tools/setup/echo-admin.py").read_bytes()
        self.assertEqual(admin_a, admin_b)
        self.assertIn(b"uid=,pid=,args=", admin_a)
        self.assertNotIn(b'"/dev/rdisk4s2"', admin_a)

    def test_gguf_parser_rejects_truncated_huge_count_and_deep_arrays(self) -> None:
        echo_stack = load_module("tools/operations/echo_stack.py", "echo_stack_p1")
        read_gguf = echo_stack.read_gguf_metadata

        with tempfile.TemporaryDirectory(prefix="echo-gguf-") as tmp:
            tmp_root = Path(os.path.realpath(tmp))
            # 1. Truncated header mid-kv_count
            trunc = tmp_root / "trunc.gguf"
            trunc.write_bytes(b"GGUF" + struct.pack("<I", 3) + struct.pack("<Q", 0) + b"\x01\x02")
            with self.assertRaises(ValueError):
                read_gguf(trunc)

            # 2. Huge kv_count = 2**62 (must reject immediately via bound, never spin)
            huge_kv = tmp_root / "huge_kv.gguf"
            huge_kv.write_bytes(b"GGUF" + struct.pack("<I", 3) + struct.pack("<QQ", 0, 1 << 62))
            with self.assertRaises(ValueError):
                read_gguf(huge_kv)

            # 3. Huge string skip past EOF
            huge_skip = tmp_root / "huge_skip.gguf"
            buf = io.BytesIO()
            buf.write(b"GGUF" + struct.pack("<I", 3) + struct.pack("<QQ", 0, 1))
            key = b"other.field"
            buf.write(struct.pack("<Q", len(key)) + key)
            buf.write(struct.pack("<I", 8))  # GGUF string type
            buf.write(struct.pack("<Q", 1 << 50))  # claims 1 PiB string in 48-byte file
            huge_skip.write_bytes(buf.getvalue())
            with self.assertRaises(ValueError):
                read_gguf(huge_skip)

            # 4. Deeply nested array (> 4 levels)
            deep_arr = tmp_root / "deep_arr.gguf"
            buf2 = io.BytesIO()
            buf2.write(b"GGUF" + struct.pack("<I", 3) + struct.pack("<QQ", 0, 1))
            buf2.write(struct.pack("<Q", len(key)) + key)
            for _ in range(8):
                buf2.write(struct.pack("<IQ", 9, 1))  # nested array of 1 element
            buf2.write(struct.pack("<IQ", 4, 1))
            deep_arr.write_bytes(buf2.getvalue())
            with self.assertRaises(ValueError):
                read_gguf(deep_arr)

    def test_native_c_echo_awake_and_voice_callbacks_safety(self) -> None:
        with tempfile.TemporaryDirectory(prefix="echo-native-c-") as tmp:
            work = Path(os.path.realpath(tmp))

            # 1. Test echo_awake.c logic under ASan+UBSan (mocking proc_listpids second-call -1 and INT_MAX)
            stubs = work / "stubs"
            (stubs / "CoreFoundation").mkdir(parents=True)
            (stubs / "IOKit/pwr_mgt").mkdir(parents=True)
            (stubs / "CoreFoundation/CoreFoundation.h").write_text(
                "typedef const void *CFStringRef;\n#define CFSTR(x) ((CFStringRef)(x))\n",
                encoding="utf-8",
            )
            (stubs / "libproc.h").write_text(
                "#include <sys/types.h>\n#define PROC_ALL_PIDS 1\n#define PROC_PIDPATHINFO_MAXSIZE 4096\n"
                "int proc_listpids(int type, unsigned int ti, void *buf, int sz);\n"
                "int proc_pidpath(int pid, void *buf, unsigned int sz);\n",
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
            awake_harness = work / "test_awake.c"
            awake_src = (ROOT / "tools/power/echo_awake.c").read_text(encoding="utf-8")
            awake_src = awake_src.replace("int main(void)", "static int unused_echo_awake_main(void)")
            awake_harness.write_text(
                awake_src
                + r"""
                #include <assert.h>
                static int mock_mode = 0;
                int proc_listpids(int type, unsigned int ti, void *buf, int sz) {
                    (void)type; (void)ti; (void)sz;
                    if (mock_mode == 1) return INT_MAX; /* overflow candidate */
                    if (!buf) return 16;
                    if (mock_mode == 2) return -1; /* transient error on 2nd call */
                    return 0;
                }
                int proc_pidpath(int pid, void *buf, unsigned int sz) { (void)pid; (void)buf; (void)sz; return 0; }
                IOReturn IOPMAssertionCreateWithName(CFStringRef t, unsigned int l, CFStringRef n, IOPMAssertionID *id) {
                    (void)t; (void)l; (void)n; *id = 1; return 0;
                }
                IOReturn IOPMAssertionRelease(IOPMAssertionID id) { (void)id; return 0; }
                int main(void) {
                    (void)unused_echo_awake_main;
                    mock_mode = 1;
                    assert(echo_running() == -1);
                    mock_mode = 2;
                    assert(echo_running() == -1); /* MUST NOT be 0! */
                    mock_mode = 0;
                    assert(echo_running() == 0);
                    return 0;
                }
                """,
                encoding="utf-8",
            )
            awake_bin = work / "awake_bin"
            subprocess.run(
                [
                    "clang", "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    '-DECHO_PRIMARY_EXECUTABLE="/Applications/Echo/bin/server"',
                    f"-I{stubs}", str(awake_harness), "-o", str(awake_bin),
                ],
                check=True,
            )
            subprocess.run([str(awake_bin)], check=True)

            # 2. Test voice_callbacks.c under ThreadSanitizer (-fsanitize=thread) for lock/setter safety
            vc_harness = work / "test_vc.c"
            vc_harness.write_text(
                f'#include "{ROOT / "engine/discord_voice/voice_callbacks.c"}"\n'
                + r"""
                #include <assert.h>
                static _Atomic int setter_calls = 0;
                static void mock_setter(void (*cb)(const char *, int)) {
                    setter_calls++;
                    /* Simulate library callback firing synchronously during registration */
                    if (cb) cb("hello", 0);
                }
                static void *worker(void *arg) {
                    (void)arg;
                    for (int i = 0; i < 200; i++) {
                        assert(echo_voice_logging_hold((void *)&mock_setter) == 1);
                        echo_voice_logging_drop();
                    }
                    return NULL;
                }
                int main(void) {
                    pthread_t threads[6];
                    for (int i = 0; i < 6; i++) pthread_create(&threads[i], NULL, worker, NULL);
                    for (int i = 0; i < 6; i++) pthread_join(threads[i], NULL);
                    assert(setter_calls >= 2);
                    return 0;
                }
                """,
                encoding="utf-8",
            )
            vc_bin = work / "vc_tsan"
            subprocess.run(
                ["clang", "-O1", "-g", "-fsanitize=thread", "-fno-sanitize-recover=all", str(vc_harness), "-o", str(vc_bin), "-pthread"],
                check=True,
            )
            subprocess.run([str(vc_bin)], check=True)

    def test_emitted_c_compiles_without_posix_collision_or_self_assign(self) -> None:
        res = compile_and_run_ep(
            """
            Use "app/tools/tool_version_store".
            Use "app/providers/external_profile_options".
            Use "app/lifecycle/controller_operations".

            To start returning Number.
            Let installed be tool_versions_installed_read("").
            If not (archive_list_text(installed, 0) is "not-configured"), give back 1.
            Say "EMITTED_C_OK".
            Give back 0.
            Done.
            """,
            extra_c_flags=[
                "-Wall",
                "-Wextra",
                "-Wno-unused-but-set-variable",
                "-Wno-unused-variable",
                "-Wno-unused-parameter",
                "-Wno-unused-function",
                "-Werror=self-assign",
            ],
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("EMITTED_C_OK", res.stdout)

    def test_rank_stable_prefix_suite_passes(self) -> None:
        proc1 = subprocess.run(
            [sys.executable, str(ROOT / "tests/memory/test_rank_stable_prefix.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc1.returncode, 0, proc1.stderr + proc1.stdout)

        proc2 = subprocess.run(
            [sys.executable, str(ROOT / "tools/operations/echo_factory_reset.py"), "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc2.returncode, 0, proc2.stderr + proc2.stdout)

        fr_mod = load_module("tools/operations/echo_factory_reset.py", "echo_fr_p1")
        with self.assertRaises(ValueError):
            fr_mod._validate_sql_ident('echo_events"; DROP TABLE x; --')


if __name__ == "__main__":
    unittest.main()
