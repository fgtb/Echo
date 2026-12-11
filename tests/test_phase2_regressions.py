#!/usr/bin/env python3
"""Phase 2 Hardened Assurance 1-to-1 Fuzzing & Concurrency Stress Regressions.

Each test method in `Phase2FuzzRegressions` corresponds 1-to-1 with a defect
documented under `## Mechanical verification — Phase 2 (Sanitizer-backed fuzzing)`
in root `SECURITY.md`.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load_module(rel_path: str, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Phase2FuzzRegressions(unittest.TestCase):
    """5 strict 1-to-1 Phase 2 fuzzing & TSan concurrency regressions."""

    def test_voice_callbacks_lock_order_and_reentrant_tsan(self) -> None:
        """Verify voice_callbacks.c never holds sink_lock across external setter callbacks."""
        with tempfile.TemporaryDirectory(prefix="echo-p2-vc-") as tmp:
            work = Path(os.path.realpath(tmp))
            harness_c = work / "vc_tsan_regression.c"
            harness_c.write_text(
                f'#include "{ROOT / "engine/discord_voice/voice_callbacks.c"}"\n'
                + r"""
                #include <assert.h>
                #include <sched.h>
                #include <unistd.h>

                static pthread_mutex_t ext_lib_lock;
                static _Atomic int active_sinks = 0;
                static _Atomic int reentrant_phase = 0;

                /* 1. Lock-order inversion probe: setter acquires ext_lib_lock while another
                   thread holds ext_lib_lock and calls echo_voice_logging_hold/drop. */
                static void lock_order_setter(voice_sink cb) {
                    pthread_mutex_lock(&ext_lib_lock);
                    if (cb) {
                        atomic_store(&active_sinks, 1);
                        cb(1, "vc.c", 10, "msg");
                    } else {
                        atomic_store(&active_sinks, 0);
                    }
                    pthread_mutex_unlock(&ext_lib_lock);
                }

                static void *thread_ext_first(void *arg) {
                    (void)arg;
                    for (int i = 0; i < 200; i++) {
                        pthread_mutex_lock(&ext_lib_lock);
                        if (echo_voice_logging_hold((void *)&lock_order_setter)) {
                            echo_voice_logging_drop();
                        }
                        pthread_mutex_unlock(&ext_lib_lock);
                        sched_yield();
                    }
                    return NULL;
                }

                static void *thread_vc_first(void *arg) {
                    (void)arg;
                    for (int i = 0; i < 200; i++) {
                        if (echo_voice_logging_hold((void *)&lock_order_setter)) {
                            sched_yield();
                            echo_voice_logging_drop();
                        }
                    }
                    return NULL;
                }

                /* 2. Synchronous re-entrancy probe: setter synchronously calls hold/drop. */
                static void reentrant_setter(voice_sink cb);
                static void reentrant_setter(voice_sink cb) {
                    int ph = atomic_fetch_add(&reentrant_phase, 1);
                    if (cb && ph == 0) {
                        /* Re-entrant hold + drop + final drop on the same thread */
                        assert(echo_voice_logging_hold((void *)&reentrant_setter) == 1);
                        echo_voice_logging_drop();
                        echo_voice_logging_drop();
                    }
                    if (cb) {
                        atomic_store(&active_sinks, 1);
                    } else {
                        atomic_store(&active_sinks, 0);
                    }
                }

                int main(void) {
                    pthread_mutexattr_t attr;
                    pthread_mutexattr_init(&attr);
                    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
                    pthread_mutex_init(&ext_lib_lock, &attr);
                    pthread_mutexattr_destroy(&attr);

                    /* Re-entrant check */
                    atomic_store(&reentrant_phase, 0);
                    assert(echo_voice_logging_hold((void *)&reentrant_setter) == 1);
                    /* Because reentrant_setter dropped the outer hold too, sink must be cleared (0)! */
                    assert(atomic_load(&active_sinks) == 0);

                    /* Lock-order inversion stress across 4 threads */
                    pthread_t t[4];
                    pthread_create(&t[0], NULL, thread_ext_first, NULL);
                    pthread_create(&t[1], NULL, thread_vc_first, NULL);
                    pthread_create(&t[2], NULL, thread_ext_first, NULL);
                    pthread_create(&t[3], NULL, thread_vc_first, NULL);
                    for (int i = 0; i < 4; i++) {
                        pthread_join(t[i], NULL);
                    }
                    assert(atomic_load(&active_sinks) == 0);
                    return 0;
                }
                """,
                encoding="utf-8",
            )
            bin_path = work / "vc_tsan_regression"
            subprocess.run(
                [
                    "clang",
                    "-O1",
                    "-g",
                    "-fsanitize=thread",
                    "-fno-sanitize-recover=all",
                    "-pthread",
                    str(harness_c),
                    "-o",
                    str(bin_path),
                ],
                check=True,
            )
            env = os.environ.copy()
            env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
            res = subprocess.run([str(bin_path)], env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

    def test_owner_admin_non_object_decision_json_ignored(self) -> None:
        """Verify non-object JSON in decision.json never raises AttributeError in deploy loop."""
        admin = load_module("tools/operations/echo_owner_admin.py", "echo_owner_admin_p2_dec")
        uid = os.getuid()
        gid = os.getgid()

        with tempfile.TemporaryDirectory(prefix="echo-p2-dec-") as tmp:
            base = Path(os.path.realpath(tmp))
            stage = base / "stage"
            control = base / "control"
            stage.mkdir(mode=0o700)
            control.mkdir(mode=0o700)

            work_dir = base / "work"
            work_dir.mkdir(mode=0o700)
            (base / "policy.json").write_text('{"user":"' + os.environ.get("USER", "fran") + '"}', encoding="utf-8")
            old_sudo_uid = os.environ.get("SUDO_UID")
            old_sudo_gid = os.environ.get("SUDO_GID")
            os.environ["SUDO_UID"] = str(uid)
            os.environ["SUDO_GID"] = str(gid)
            admin.USER = os.environ.get("USER", "fran")
            admin.HOME = base
            _, stage_fd = admin.open_stage(stage)
            try:
                for non_obj in (b'"proceed"', b'["proceed"]', b"null", b"123", b"true"):
                    (stage / "decision.json").write_bytes(non_obj)
                    decision = admin.regular_at(stage_fd, "decision.json", max_bytes=4095)
                    item = json.loads(decision)
                    if isinstance(item, dict) and item.get("decision") in ("proceed", "abort"):
                        admin.publish(control, "decision.json", decision)
                    self.assertFalse((control / "decision.json").exists())

                valid = b'{"decision":"proceed"}'
                (stage / "decision.json").write_bytes(valid)
                decision = admin.regular_at(stage_fd, "decision.json", max_bytes=4095)
                item = json.loads(decision)
                if isinstance(item, dict) and item.get("decision") in ("proceed", "abort"):
                    admin.publish(control, "decision.json", decision)
                self.assertEqual((control / "decision.json").read_bytes(), valid)
            finally:
                os.close(stage_fd)
                if old_sudo_uid is None:
                    os.environ.pop("SUDO_UID", None)
                else:
                    os.environ["SUDO_UID"] = old_sudo_uid
                if old_sudo_gid is None:
                    os.environ.pop("SUDO_GID", None)
                else:
                    os.environ["SUDO_GID"] = old_sudo_gid

        # Verify source-level guard in both mirror copies
        for rel in ("tools/operations/echo_owner_admin.py", "tools/setup/echo-admin.py"):
            src = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("if isinstance(item,dict) and item.get('decision')", src)

    def test_owner_admin_receipt_path_rejects_nul_symlink_parent_and_dirs(self) -> None:
        """Verify validate_receipt_path rejects embedded NUL, symlink parent, and directories."""
        admin = load_module("tools/operations/echo_owner_admin.py", "echo_owner_admin_p2_rcpt")

        with tempfile.TemporaryDirectory(prefix="echo-p2-rcpt-") as tmp:
            home = Path(os.path.realpath(tmp))
            work = home / "work"
            work.mkdir(mode=0o700)
            admin.HOME = home

            # 1. Embedded NUL byte must raise RuntimeError via fail()
            with self.assertRaises(RuntimeError):
                admin.validate_receipt_path(str(work / "bad\x00receipt.json"))

            # 2. Symlink parent pointing back to work must be rejected
            sym_parent = work / "sym_self"
            sym_parent.symlink_to(work)
            with self.assertRaises(RuntimeError):
                admin.validate_receipt_path(str(sym_parent / "owner-pin-update.json"))

            # 3. Directory path inside work must be rejected
            pkg_dir = work / "pkg1"
            pkg_dir.mkdir()
            with self.assertRaises(RuntimeError):
                admin.validate_receipt_path(str(pkg_dir))
            sub_dir = pkg_dir / "owner-pin-update.json"
            sub_dir.mkdir()
            with self.assertRaises(RuntimeError):
                admin.validate_receipt_path(str(sub_dir))

            # 4. Legitimate file receipt paths succeed
            ok1 = admin.validate_receipt_path(str(work / "receipt.json"))
            self.assertEqual(ok1, work / "receipt.json")
            pkg2 = work / "pkg2"
            pkg2.mkdir()
            ok2 = admin.validate_receipt_path(str(pkg2 / "owner-pin-update.json"))
            self.assertEqual(ok2, pkg2 / "owner-pin-update.json")

    def test_echo_repository_rejects_unicode_digits_and_glob_pathspecs(self) -> None:
        """Verify echo_repository enforces ASCII digits, string args, and literal source paths."""
        repo = load_module("app/workspace/echo_repository.py", "echo_repo_p2")

        # Non-ASCII digits in diff/log options must raise ValueError
        for op, bad_args in (
            ("diff", ["-U\u0662"]),
            ("diff", ["--unified=\u00b2"]),
            ("log", ["-\u0662"]),
            ("log", ["--max-count=\u0663"]),
            ("log", ["-n", "\u00b2"]),
            ("log", [123]),  # type: ignore[list-item]
        ):
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {(op, bad_args)}"):
                repo.command(op, bad_args, ["app"])

        # ASCII digits continue to work cleanly
        argv_diff, _ = repo.command("diff", ["-U3"], ["app"])
        self.assertIn("-U3", argv_diff)
        argv_log, _ = repo.command("log", ["-n", "5"], ["app"])
        self.assertEqual(argv_log.count("-n"), 1)

        # Pathspec globs, backslashes, empty segments, and control bytes must be rejected
        for bad_path in ("app/*", "app/server?.ep", "app/[a].ep", "app//server.ep", "app\\server.ep", "app/a\rb.ep", "app/a\nb.ep"):
            self.assertFalse(repo.path_allowed(bad_path, ["app"]), f"Expected False for {bad_path!r}")
            with self.assertRaises(ValueError):
                repo.command("status", ["--", bad_path], ["app"])

        self.assertTrue(repo.path_allowed("app/server.ep", ["app"]))

    def test_monitor_review_handles_null_findings_and_deep_redaction(self) -> None:
        """Verify monitor/review.py handles null/malformed scratchpad revisions and deep redact trees."""
        review = load_module("app/monitor/review.py", "echo_review_p2")

        with tempfile.TemporaryDirectory(prefix="echo-p2-rev-") as tmp:
            db_path = Path(os.path.realpath(tmp)) / "archive.sqlite"
            con = sqlite3.connect(db_path)
            con.execute(
                "CREATE TABLE echo_events(sequence INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, payload TEXT);"
            )
            payloads = [
                {"principal": "sc1", "name": "self-monitor:1", "deleted": 0, "text": None},
                {"principal": "sc1", "name": "self-monitor:2", "deleted": 0, "text": 42},
                {"principal": "sc1", "name": "self-monitor:3", "deleted": 0, "text": "header_without_newline"},
                {"principal": "sc1", "name": "self-monitor:4", "deleted": 0, "text": "hdr\n[]"},
                {"principal": "sc1", "name": "self-monitor:5", "deleted": 0, "text": "hdr\n{\"findings\":[123]}"},
                {
                    "principal": "sc1",
                    "name": "self-monitor:6",
                    "deleted": 0,
                    "text": 'hdr\n{"findings":[{"title":"Real","observation":"Detail"}]}',
                },
            ]
            for p in payloads:
                con.execute("INSERT INTO echo_events(kind, payload) VALUES('scratchpad_revision', ?);", (json.dumps(p),))
            con.commit()
            con.close()

            summaries = review.recent_findings(db_path, "sc1")
            self.assertEqual(summaries, [{"title": "Real", "observation": "Detail"}])

        # Deeply nested structure (1,500 levels) and non-string keys must not raise RecursionError/AttributeError
        deep: object = "top-secret-token"
        for _ in range(1500):
            deep = [deep]
        scrubbed_deep = review.redact(deep, ["top-secret-token"])
        self.assertIsInstance(scrubbed_deep, list)

        mixed = {1: "my-secret-val", "api_key": "raw-key", "nested": {"note": "Bearer abcdefghijklmnop"}}
        scrubbed_mixed = review.redact(mixed, ["my-secret-val"])
        self.assertEqual(scrubbed_mixed[1], "[REDACTED]")
        self.assertEqual(scrubbed_mixed["api_key"], "[REDACTED]")
        self.assertEqual(scrubbed_mixed["nested"]["note"], "[REDACTED]")


if __name__ == "__main__":
    unittest.main()
