#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-/usr/bin/python3}"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="$(command -v python3)"
fi

ERNOS_BIN="${ERNOS_BIN:-$HOME/ernos-private-backup-2026-12-09/target/release/ernos}"
if [[ ! -x "$ERNOS_BIN" ]]; then
  ERNOS_BIN="$(command -v ernos)"
fi
ERNOS_ROOT="$(cd "$(dirname "$ERNOS_BIN")/../.." && pwd)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/echo-static-lints.XXXXXX")"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

echo "[1/5] Running .ep structural & security scanner..."
"$PYTHON_BIN" "$ROOT/tests/static/check_ep_security.py"

echo "[2/5] Running Python AST, mirror-parity & native-C banned-API scanner..."
"$PYTHON_BIN" "$ROOT/tests/static/check_py_security.py"

echo "[3/5] Running hardened Ernos --check (native) & --js (browser) across repo..."
"$PYTHON_BIN" - "$ROOT" "$ERNOS_BIN" "$ERNOS_ROOT" "$WORK_DIR" <<'PY'
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import shutil
import subprocess
import sys

root = Path(sys.argv[1])
ernos = sys.argv[2]
ernos_root = Path(sys.argv[3])
work = Path(sys.argv[4]) / "ernos_check"
work.mkdir(parents=True, exist_ok=True)
for sub in ("stdlib", "runtime"):
    src = ernos_root / sub
    if src.exists():
        (work / sub).symlink_to(src)

ep_files = sorted(
    p for p in list((root / "app").rglob("*.ep")) + list((root / "tests").rglob("*.ep"))
)
browser_files = sorted(
    list((root / "app/ui").rglob("*.ep")) + list((root / "tests/web").glob("*browser*.ep"))
)
browser_set = set(browser_files)
entry_re = re.compile(r"(?m)^(?:To\s+start\b|To\s+main\b|define\s+main\b)")
native_entries = [
    p for p in ep_files
    if p not in browser_set and entry_re.search(p.read_text(encoding="utf-8"))
]

def check_native(p: Path):
    r = subprocess.run([ernos, "--check", str(p)], cwd=work, capture_output=True, text=True)
    return p, r.returncode, r.stderr + r.stdout

def check_js(p: Path):
    out_js = work / (p.stem + "_" + str(abs(hash(str(p)))) + ".js")
    r = subprocess.run([ernos, "emit", str(p), "--js", "-o", str(out_js)], cwd=work, capture_output=True, text=True)
    return p, r.returncode, r.stderr + r.stdout

with ThreadPoolExecutor(max_workers=24) as ex:
    nat_res = list(ex.map(check_native, native_entries))
    js_res = list(ex.map(check_js, browser_files))

nat_fail = [(p, out) for p, rc, out in nat_res if rc != 0]
js_fail = [(p, out) for p, rc, out in js_res if rc != 0]
if nat_fail or js_fail:
    for p, out in (nat_fail + js_fail)[:10]:
        print(f"FAIL {p.relative_to(root)}:\n{out[:500]}", file=sys.stderr)
    sys.exit(1)

print(f"  ernos --check: {len(nat_res)}/{len(nat_res)} native entrypoints OK; emit --js: {len(js_res)}/{len(js_res)} browser modules OK")
PY

echo "[4/5] Running clang -Werror & clang-tidy on native C sources..."
clang -fsyntax-only -Wall -Wextra -Werror -Wformat=2 -Werror=format-security \
  -Werror=implicit-function-declaration -Werror=return-type \
  "$ROOT/engine/discord_voice/voice_callbacks.c" -pthread

if command -v clang-tidy >/dev/null 2>&1; then
  clang-tidy --config-file="$ROOT/.clang-tidy" \
    "$ROOT/engine/discord_voice/voice_callbacks.c" -- -pthread
fi

if [[ "$(uname -s)" == "Darwin" ]]; then
  clang -fsyntax-only -Wall -Wextra -Werror -Wformat=2 -Werror=format-security \
    -Werror=implicit-function-declaration -Werror=return-type \
    "$ROOT/tools/power/echo_awake.c"
  if command -v clang-tidy >/dev/null 2>&1; then
    clang-tidy --config-file="$ROOT/.clang-tidy" "$ROOT/tools/power/echo_awake.c" --
  fi
else
  STUB_INC="$WORK_DIR/darwin_stubs"
  mkdir -p "$STUB_INC/CoreFoundation" "$STUB_INC/IOKit/pwr_mgt"
  cat > "$STUB_INC/CoreFoundation/CoreFoundation.h" <<'EOF'
#ifndef ECHO_DARWIN_STUB_CF_H
#define ECHO_DARWIN_STUB_CF_H
typedef const void *CFStringRef;
#define CFSTR(x) ((CFStringRef)(x))
#endif
EOF
  cat > "$STUB_INC/libproc.h" <<'EOF'
#ifndef ECHO_DARWIN_STUB_LIBPROC_H
#define ECHO_DARWIN_STUB_LIBPROC_H
#include <sys/types.h>
#define PROC_ALL_PIDS 1
#define PROC_PIDPATHINFO_MAXSIZE 4096
int proc_listpids(int type, unsigned int typeinfo, void *buffer, int buffersize);
int proc_pidpath(int pid, void *buffer, unsigned int buffersize);
#endif
EOF
  cat > "$STUB_INC/IOKit/pwr_mgt/IOPMLib.h" <<'EOF'
#ifndef ECHO_DARWIN_STUB_IOPMLIB_H
#define ECHO_DARWIN_STUB_IOPMLIB_H
typedef unsigned int IOPMAssertionID;
typedef int IOReturn;
typedef const void *CFStringRef;
#define kIOPMReturnSuccess 0
#define kIOReturnSuccess 0
#define kIOPMNullAssertionID 0
#define kIOPMAssertionLevelOn 255
#define CFSTR(x) ((CFStringRef)(x))
#define kIOPMAssertionTypePreventUserIdleSystemSleep CFSTR("PreventUserIdleSystemSleep")
IOReturn IOPMAssertionCreateWithName(CFStringRef type, unsigned int level, CFStringRef name, IOPMAssertionID *id);
IOReturn IOPMAssertionRelease(IOPMAssertionID id);
#endif
EOF
  clang -fsyntax-only -Wall -Wextra -Werror -Wformat=2 -Werror=format-security \
    -Werror=implicit-function-declaration -Werror=return-type \
    -I"$STUB_INC" "$ROOT/tools/power/echo_awake.c"
  if command -v clang-tidy >/dev/null 2>&1; then
    clang-tidy --config-file="$ROOT/.clang-tidy" \
      "$ROOT/tools/power/echo_awake.c" -- -I"$STUB_INC"
  fi
fi

echo "[5/5] Verifying emitted C syntax & user-code diagnostics across core Echo binaries..."
"$PYTHON_BIN" - "$ROOT" "$ERNOS_BIN" "$ERNOS_ROOT" "$WORK_DIR" <<'PY'
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import shutil
import subprocess
import sys

root = Path(sys.argv[1])
ernos = sys.argv[2]
ernos_root = Path(sys.argv[3])
cwork = Path(sys.argv[4]) / "c_emit"
cwork.mkdir(parents=True, exist_ok=True)
for sub in ("stdlib", "runtime"):
    src = ernos_root / sub
    if src.exists():
        (cwork / sub).symlink_to(src)
shutil.copytree(root / "app", cwork / "app")

fake_bin = cwork / "fake_cc"
fake_bin.mkdir(parents=True, exist_ok=True)
shim = fake_bin / "clang"
shim.write_text('#!/bin/sh\ncase "$1" in *_compiled.c) cp "$1" "$ECHO_CAPTURE_C" 2>/dev/null || true; exit 1;; *) exit 0;; esac\n', encoding="utf-8")
shim.chmod(0o755)
for alias in ("gcc", "cc"):
    (fake_bin / alias).symlink_to(shim)
import os

targets = [
    "server.ep",
    "discord_agent.ep",
    "execute_guardian.ep",
    "rsi_controller.ep",
    "rsi_service.ep",
    "workspace_database.ep",
]

def verify_c(name: str):
    ep = cwork / "app" / name
    c_path = cwork / (ep.stem + "_captured.c")
    emit_env = os.environ.copy()
    emit_env["PATH"] = f"{fake_bin}:{emit_env.get('PATH', '')}"
    emit_env["ECHO_CAPTURE_C"] = str(c_path)
    subprocess.run([ernos, str(ep)], cwd=cwork, env=emit_env, capture_output=True, text=True)
    if not c_path.exists():
        return name, [f"failed to emit {c_path.name}"]
    lines = c_path.read_text(encoding="utf-8").splitlines()
    user_start = 1
    for idx, line in enumerate(lines, 1):
        if "/* Thread Spawn Wrappers */" in line:
            user_start = idx
            break
    r = subprocess.run(
        [
            "clang", "-fsyntax-only", "-DEP_HAS_SQLITE",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror=format-security",
            "-Werror=implicit-function-declaration", "-Werror=return-type",
            "-Wno-unused-but-set-variable", "-Wno-unused-variable",
            "-Wno-unused-parameter", "-Wno-unused-function",
            str(c_path),
        ],
        cwd=cwork,
        capture_output=True,
        text=True,
    )
    issues = []
    diag_re = re.compile(r"^.*_compiled\.c:(\d+):\d+:\s*(error|warning):\s*(.+)$")
    for dl in (r.stderr + "\n" + r.stdout).splitlines():
        m = diag_re.match(dl)
        if m:
            ln, kind, msg = int(m.group(1)), m.group(2), m.group(3)
            if kind == "error" or ln >= user_start:
                issues.append(f"L{ln} {kind}: {msg}")
    if r.returncode != 0 and not issues:
        issues.append(r.stderr[:300])
    return name, issues

with ThreadPoolExecutor(max_workers=6) as ex:
    res = list(ex.map(verify_c, targets))

failed = [(n, iss) for n, iss in res if iss]
if failed:
    for n, iss in failed:
        print(f"FAIL {n}: {iss[:5]}", file=sys.stderr)
    sys.exit(1)

print(f"  emitted C clang gate: {len(targets)}/{len(targets)} core binaries clean (0 errors, 0 user-code warnings)")
PY

echo "All Phase 1 static lints & structural guards PASSED."
