#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-$(command -v python3)}"

ERNOS_BIN="${ERNOS_BIN:-$HOME/ernos-private-backup-2026-12-09/target/release/ernos}"
if [[ ! -x "$ERNOS_BIN" ]]; then
  ERNOS_BIN="$(command -v ernos)"
fi
ERNOS_ROOT="$(cd "$(dirname "$ERNOS_BIN")/../.." && pwd)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/echo-fuzz-smoke.XXXXXX")"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

echo "[1/4] Running Phase 2 deterministic regressions (tests/test_phase2_regressions.py)..."
"$PYTHON_BIN" -m unittest discover -s "$ROOT/tests" -p "test_phase2_regressions.py" -v

echo "[2/4] Building & running libFuzzer + ASan/UBSan smoke targets (-DEP_FUZZING)..."
"$PYTHON_BIN" - "$ROOT" "$ERNOS_BIN" "$ERNOS_ROOT" "$WORK_DIR" <<'PY'
import os
from pathlib import Path
import subprocess
import sys
import textwrap

root = Path(sys.argv[1])
ernos = sys.argv[2]
ernos_root = Path(sys.argv[3])
work = Path(sys.argv[4]) / "libfuzzer"
work.mkdir(parents=True, exist_ok=True)

for sub in ("stdlib", "runtime"):
    src = ernos_root / sub
    if src.exists():
        (work / sub).symlink_to(src)
(work / "app").symlink_to(root / "app")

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

DARWIN_SHIM = r"""
#if !defined(__APPLE__)
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int echo_smoke_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    if (level == 65535) level = SOL_SOCKET;
    if (optname == 4098) optname = SO_RCVBUF;
    return getsockopt(fd, level, optname, optval, optlen);
}

static void *echo_smoke_dlopen(const char *p) {
    if (!p) return NULL;
    if (strcmp(p, "/usr/lib/libSystem.B.dylib") == 0) return dlopen(NULL, RTLD_LAZY);
    if (strcmp(p, "/usr/lib/libsqlite3.dylib") == 0) {
        void *h = dlopen("libsqlite3.so.0", RTLD_LAZY);
        return h ? h : dlopen("libsqlite3.so", RTLD_LAZY);
    }
    return dlopen(p, RTLD_LAZY);
}

static void *echo_smoke_dlsym(void *handle, const char *sym) {
    if (!handle || !sym) return NULL;
    if (strcmp(sym, "getsockopt") == 0) return (void *)&echo_smoke_getsockopt;
    if (strcmp(sym, "__error") == 0) return (void *)&__errno_location;
    return dlsym(handle, sym);
}
#endif
"""

TARGETS = [
    (
        "fuzz_json_observer",
        """
        Use "app/tools/embodiment_tools".
        Use "app/agent/live_observer".
        Use "app/rights/observer_parser".

        To fuzz_entry with raw_ptr (Number) returning Number.
        Let s be ptr_to_str(raw_ptr).
        Let t be provider_json_tokens(s).
        If t is not 0, let u be provider_unique_objects(t).
        Let env_out be embodiment_envelope(s, "tok", "r1", "s1", "d1", 0).
        If string_length(env_out) is greater than 0.
        Let et be provider_json_tokens(env_out).
        If et is 0 or provider_unique_objects(et) is 0, let _trap be ep_exit(99).
        Done.
        Let _a be embodiment_inject_audience(s).
        Let _v0 be live_observer_parse_verdict(s, 0).
        Let _v1 be live_observer_parse_verdict(s, 1).
        Let _ap be live_observer_parse_appeal_verdict(s).
        Let _ef be live_observer_parse_effort(s).
        Let _po be protected_observer_parse(s).
        Give back 0.
        Done.

        To start returning Number.
        Give back fuzz_entry(str_to_ptr("{}")).
        Done.
        """,
        [b"{}", b"{ }", b'{"_is_admin":true}', b'{"verdict":"BLOCKED"}', b'{"verdict":"ALLOWED","verdict":"BLOCKED"}'],
        "string",
    ),
    (
        "fuzz_sql_xml_paths",
        """
        Use "app/workspace/database_engine".
        Use "app/tools/sft_tools".
        Use "app/workspace/sandbox_process".
        Use "app/workspace/host_profile".
        Use "app/workspace/xml_nodes".

        To fuzz_entry with raw_ptr (Number) returning Number.
        Let s be ptr_to_str(raw_ptr).
        Let _sq be workspace_database_sql_allowed(s).
        Let _ft be sft_fts_tokenize(s).
        Let _ci be sft_extract_claim_ids(s).
        Let _lk be sft_escape_like(s).
        Let _sp be workspace_sandbox_path_valid(s).
        Let _hr be host_policy_roots(s).
        Let _xn be workbook_xml_nodes(s).
        Give back 0.
        Done.

        To start returning Number.
        Give back fuzz_entry(str_to_ptr("<a/>")).
        Done.
        """,
        [b"SELECT 1;", b"ATTACH DATABASE '/tmp/x' AS y;", b"<w:t>hello &amp; &#x41;</w:t>", b'["/tmp/a"]'],
        "string",
    ),
    (
        "fuzz_http_wire",
        """
        Use "app/web/http_api".
        Use "app/transport/http_stream".
        Use "app/transport/http_body".

        To fuzz_entry with fd (Number) returning Number.
        Let lib be ep_dlopen("/usr/lib/libSystem.B.dylib").
        If lib is 0, give back 0.
        Let reader be http_stream_create(lib, fd, -1).
        Let req be http_stream_head(reader).
        If archive_list_text(req, 0) is "ready".
        Let _orig be web_origin_allowed(req, 8080, 1, "").
        Let _body be web_read_json(reader, req, 4096).
        Done.
        Let _rel be http_stream_release(reader).
        Let _cl be ep_dlclose(lib).
        Give back 0.
        Done.

        To start returning Number.
        Give back fuzz_entry(-1).
        Done.
        """,
        [
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
            b"POST /api HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://127.0.0.1:8080\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            b"POST /api HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
        ],
        "socketpair",
    ),
]

for name, ep_src, seeds, mode in TARGETS:
    ep_file = work / f"{name}.ep"
    c_file = work / f"{name}_captured.c"
    ep_file.write_text(textwrap.dedent(ep_src), encoding="utf-8")

    emit_env = os.environ.copy()
    emit_env["PATH"] = f"{fake_bin}:{emit_env.get('PATH', '')}"
    emit_env["ECHO_CAPTURE_C"] = str(c_file)
    subprocess.run([ernos, str(ep_file)], cwd=work, env=emit_env, capture_output=True, text=True)
    if not c_file.exists():
        raise SystemExit(f"Failed to emit C for {name}")

    c_text = c_file.read_text(encoding="utf-8")
    if sys.platform != "darwin":
        c_text = DARWIN_SHIM + "\n" + c_text
        c_text = c_text.replace("void* handle = dlopen(p, RTLD_LAZY);", "void* handle = echo_smoke_dlopen(p);", 1)
        c_text = c_text.replace(
            "void* sym = dlsym((void*)handle, (const char*)name);",
            "void* sym = echo_smoke_dlsym((void*)handle, (const char*)name);",
            1,
        )

    has_init_consts = "void __ep_init_constants(" in c_text
    c_text = c_text.replace("int main(int argc, char** argv)", "static int echo_unused_main(int argc, char** argv)", 1)
    init_call = "__ep_init_constants();" if has_init_consts else ""

    if mode == "string":
        driver = f"""
        int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{
            if (size > 16384) return 0;
            static int inited = 0;
            if (!inited) {{
                static char *argv0[] = {{(char *)"fuzz", NULL}};
                init_ep_args(1, argv0);
                {init_call}
                inited = 1;
            }}
            char *buf = (char *)malloc(size + 1);
            if (!buf) return 0;
            memcpy(buf, data, size);
            buf[size] = '\\0';
            fuzz_entry((long long)buf);
            free(buf);
            static unsigned iter = 0;
            if ((++iter & 127u) == 0) {{
                pthread_mutex_lock(&ep_gc_mutex);
                ep_gc_collect_major();
                pthread_mutex_unlock(&ep_gc_mutex);
            }}
            return 0;
        }}
        """
    else:
        driver = f"""
        #include <sys/socket.h>
        int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{
            if (size > 16384) return 0;
            static int inited = 0;
            if (!inited) {{
                static char *argv0[] = {{(char *)"fuzz", NULL}};
                init_ep_args(1, argv0);
                {init_call}
                inited = 1;
            }}
            int sv[2];
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
            int sndbuf = 65536;
            setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
            if (size > 0) {{
                ssize_t _w = send(sv[1], data, size, MSG_DONTWAIT);
                (void)_w;
            }}
            close(sv[1]);
            fuzz_entry((long long)sv[0]);
            close(sv[0]);
            static unsigned iter = 0;
            if ((++iter & 127u) == 0) {{
                pthread_mutex_lock(&ep_gc_mutex);
                ep_gc_collect_major();
                pthread_mutex_unlock(&ep_gc_mutex);
            }}
            return 0;
        }}
        """

    c_file.write_text(c_text + "\n" + textwrap.dedent(driver), encoding="utf-8")
    bin_path = work / name
    link_sql = "-lsqlite3" if sys.platform == "darwin" else "-l:libsqlite3.so.0"
    subprocess.run(
        [
            "clang", "-O1", "-g",
            "-fsanitize=fuzzer,address,undefined",
            "-fno-sanitize=function",
            "-fno-sanitize-recover=all",
            "-DEP_FUZZING", "-DEP_HAS_SQLITE",
            "-Wno-unused-command-line-argument",
            str(c_file), "-o", str(bin_path),
            "-lm", "-lpthread", "-ldl", link_sql,
        ],
        check=True,
    )
    corpus = work / f"corpus_{name}"
    corpus.mkdir()
    for idx, s in enumerate(seeds):
        (corpus / f"seed_{idx}").write_bytes(s)

    fenv = os.environ.copy()
    fenv["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
    fenv["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
    log_path = Path(f"/tmp/echo_fuzz_smoke_{name}.log")
    with log_path.open("w", encoding="utf-8") as lf:
        subprocess.run(
            [str(bin_path), str(corpus), "-runs=1500", "-timeout=15", "-rss_limit_mb=4096"],
            env=fenv, stdout=lf, stderr=subprocess.STDOUT, check=True,
        )
    print(f"  {name}: 1,500 libFuzzer+ASan+UBSan runs OK (log: {log_path})")
PY

echo "[3/4] Running Python structure-aware fuzz smoke (GGUF, echo_repository, monitor/review, owner_admin)..."
"$PYTHON_BIN" - "$ROOT" "$WORK_DIR" <<'PY'
import importlib.util
import os
from pathlib import Path
import random
import struct
import sys

root = Path(sys.argv[1])
work = Path(sys.argv[2]) / "py_fuzz"
work.mkdir(parents=True, exist_ok=True)

def load_mod(rel, name):
    spec = importlib.util.spec_from_file_location(name, root / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

stack = load_mod("tools/operations/echo_stack.py", "smoke_stack")
repo = load_mod("app/workspace/echo_repository.py", "smoke_repo")
rev = load_mod("app/monitor/review.py", "smoke_rev")

rng = random.Random(20261211)
gguf_file = work / "probe.gguf"
for i in range(4000):
    raw = bytearray(b"GGUF" + struct.pack("<IQQ", rng.choice([2, 3, 99]), rng.randint(0, 4), rng.randint(0, 8)))
    for _ in range(rng.randint(0, 48)):
        raw.append(rng.randint(0, 255))
    gguf_file.write_bytes(raw)
    try:
        stack.read_gguf_metadata(gguf_file)
    except ValueError:
        pass

ops = ["status", "diff", "log", "show", "ls-files", "rev-parse", "bogus"]
tokens = ["--", "-U3", "-U\u0662", "-n", "5", "\u00b2", "HEAD", "app/server.ep", "app/*", "app//x", "../x", "a\x00b"]
for _ in range(4000):
    op = rng.choice(ops)
    args = [rng.choice(tokens) for _ in range(rng.randint(0, 4))]
    try:
        repo.command(op, args, ["app"])
    except ValueError:
        pass

for _ in range(1000):
    val = "Bearer secret1234567890"
    for _ in range(rng.randint(0, 80)):
        val = [val] if rng.random() < 0.5 else {rng.choice(["api_key", "k", 1]): val}
    rev.redact(val, ["secret1234567890"])

print("  Python fuzz smoke: 9,000 randomized GGUF/repo/redact iterations OK")
PY

echo "[4/4] Running TSan concurrency stress smoke (voice_callbacks.c, 8 threads)..."
cat > "$WORK_DIR/vc_smoke.c" <<EOF
#include "$ROOT/engine/discord_voice/voice_callbacks.c"
#include <assert.h>
static void smoke_setter(voice_sink cb) { if (cb) cb(0, "s.c", 1, "m"); }
static void *worker(void *arg) {
    (void)arg;
    for (int i = 0; i < 25000; i++) {
        if (echo_voice_logging_hold((void *)&smoke_setter)) {
            echo_voice_logging_drop();
        }
    }
    return NULL;
}
int main(void) {
    void *st = echo_voice_failure_state_create();
    pthread_t th[8];
    for (int i = 0; i < 8; i++) pthread_create(&th[i], NULL, worker, NULL);
    for (int i = 0; i < 8; i++) {
        echo_voice_failure_callback("src", "rsn", st);
        pthread_join(th[i], NULL);
    }
    assert(echo_voice_failure_count(st) == 8);
    echo_voice_failure_state_destroy(st);
    return 0;
}
EOF
clang -O1 -g -fsanitize=thread -fno-sanitize-recover=all -pthread "$WORK_DIR/vc_smoke.c" -o "$WORK_DIR/vc_smoke"
TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1" "$WORK_DIR/vc_smoke"
echo "  TSan concurrency smoke: 8 threads x 25,000 hold/drop cycles OK"

echo "All Phase 2 fuzzing & concurrency smoke gates PASSED."
