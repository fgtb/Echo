#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-$(command -v python3)}"

ERNOS_BIN="${ERNOS_BIN:-$HOME/ernos-private-backup-2026-12-09/target/release/ernos}"
if [[ ! -x "$ERNOS_BIN" ]]; then
  ERNOS_BIN="$(command -v ernos)"
fi
ERNOS_ROOT="$(cd "$(dirname "$ERNOS_BIN")/../.." && pwd)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/echo-prop-tests.XXXXXX")"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

echo "[1/4] Running Phase 3 deterministic regressions (tests/test_phase3_regressions.py)..."
"$PYTHON_BIN" -m unittest discover -s "$ROOT/tests" -p "test_phase3_regressions.py" -v

echo "[2/4] Running JSON RFC 8259, Observer & UTF-8 differential oracle (-DEP_FUZZING, ASan+UBSan)..."
"$PYTHON_BIN" - "$ROOT" "$ERNOS_BIN" "$ERNOS_ROOT" "$WORK_DIR" >/tmp/echo_prop_gate_json_utf8.log 2>&1 <<'PY'
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import textwrap

root = Path(sys.argv[1])
ernos = sys.argv[2]
ernos_root = Path(sys.argv[3])
work = Path(sys.argv[4]) / "json_utf8"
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

ep_src = r"""
Use "app/providers/archived_stream".
Use "app/agent/live_observer".
Use "app/rights/observer_parser".
Use "app/tools/sft_tools".
Use "app/retained_text".

To oracle_line with kind (Text) and payload (Text) returning Text.
If kind is "QUOTE_RT".
Let q be provider_quote(payload).
Let t be provider_json_tokens(q).
If t is 0, give back "ERR".
Let v be provider_value(t, 0).
If v is payload, give back q.
Give back "MISMATCH".
Done.
If kind is "OBS".
Let lv be live_observer_parse_verdict(payload, 0).
Let pr be provider_json_tokens(protected_observer_parse(payload)).
Let pv be "ERR".
If pr is not 0.
Change pv to provider_value(pr, provider_member(pr, 0, "parsed")) joined with (":" joined with provider_value(pr, provider_member(pr, 0, "verdict")));
Done.
Give back archive_list_text(lv, 0) joined with (":" joined with (archive_list_text(lv, 1) joined with ("|" joined with pv))).
Done.
If kind is "UTF8_SPLIT".
Let parts be an empty list.
Let cnt be retained_text_split(parts, payload, "|").
Let b be create_builder().
Let i be 0.
Repeat while i is less than the length of parts.
If i is greater than 0, let _s be builder_append(b, "|").
Let p be archive_list_text(parts, i).
If provider_valid_utf8(p) is 0, give back "BAD_UTF8".
Let _a be builder_append(b, p).
Increase i by 1.
Done.
If ptr_to_str(builder_to_string(b)) is payload, give back "OK".
Give back "LOSSY".
Done.
If kind is "SFT_LIKE".
Give back sft_escape_like(payload).
Done.
Give back "UNKNOWN".
Done.

To start returning Number.
Say oracle_line("QUOTE_RT", "ok").
Give back 0.
Done.
"""

ep_file = work / "prop_oracle.ep"
c_file = work / "prop_oracle.c"
ep_file.write_text(ep_src.replace(';', '.'), encoding="utf-8")

emit_env = os.environ.copy()
emit_env["PATH"] = f"{fake_bin}:{emit_env.get('PATH', '')}"
emit_env["ECHO_CAPTURE_C"] = str(c_file)
subprocess.run([ernos, str(ep_file)], cwd=work, env=emit_env, check=False, capture_output=True)
if not c_file.exists():
    chk = subprocess.run([ernos, "--check", str(ep_file)], cwd=work, capture_output=True, text=True)
    raise SystemExit(f"Emit failed:\n{chk.stderr}\n{chk.stdout}")

c_text = c_file.read_text(encoding="utf-8")
if sys.platform != "darwin":
    shim_c = """
    #define _GNU_SOURCE
    #include <dlfcn.h>
    #include <string.h>
    static void *echo_prop_dlopen(const char *p) {
        if (!p) return NULL;
        if (strcmp(p, "/usr/lib/libSystem.B.dylib") == 0) return dlopen(NULL, RTLD_LAZY);
        if (strcmp(p, "/usr/lib/libsqlite3.dylib") == 0) {
            void *h = dlopen("libsqlite3.so.0", RTLD_LAZY);
            return h ? h : dlopen("libsqlite3.so", RTLD_LAZY);
        }
        return dlopen(p, RTLD_LAZY);
    }
    """
    c_text = shim_c + "\n" + c_text.replace("void* handle = dlopen(p, RTLD_LAZY);", "void* handle = echo_prop_dlopen(p);", 1)

has_consts = "void __ep_init_constants(" in c_text
init_consts = "__ep_init_constants();" if has_consts else ""
c_text = c_text.replace("int main(int argc, char** argv)", "static int echo_unused_main(int argc, char** argv)", 1)
c_text += f"""
#include <stdio.h>
static int hex_val(char c) {{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}}
int main(int argc, char **argv) {{
    init_ep_args(argc, argv);
    {init_consts}
    char line[32768];
    unsigned iter = 0;
    while (fgets(line, sizeof(line), stdin)) {{
        char *tab = strchr(line, '\\t');
        if (!tab) continue;
        *tab = '\\0';
        char *hex = tab + 1;
        size_t hlen = strlen(hex);
        while (hlen > 0 && (hex[hlen - 1] == '\\n' || hex[hlen - 1] == '\\r')) hlen--;
        size_t blen = hlen / 2;
        char *buf = (char *)malloc(blen + 1);
        for (size_t i = 0; i < blen; i++) {{
            buf[i] = (char)((hex_val(hex[2*i]) << 4) | hex_val(hex[2*i + 1]));
        }}
        buf[blen] = '\\0';
        char *kind = ep_xstrdup(line);
        ep_gc_register(kind, EP_OBJ_STRING);
        char *arg = ep_xstrdup(buf);
        ep_gc_register(arg, EP_OBJ_STRING);
        free(buf);
        const char *res = (const char *)oracle_line((long long)kind, (long long)arg);
        puts(res ? res : "");
        fflush(stdout);
        if ((++iter & 127u) == 0) {{
            pthread_mutex_lock(&ep_gc_mutex);
            ep_gc_collect_major();
            pthread_mutex_unlock(&ep_gc_mutex);
        }}
    }}
    return 0;
}}
"""
c_file.write_text(c_text, encoding="utf-8")
bin_path = work / "prop_oracle_bin"
link_sql = "-lsqlite3" if sys.platform == "darwin" else "-l:libsqlite3.so.0"
subprocess.run(
    [
        "clang", "-O1", "-g",
        "-fsanitize=address,undefined", "-fno-sanitize=function", "-fno-sanitize-recover=all",
        "-DEP_FUZZING", "-DEP_HAS_SQLITE", "-Wno-unused-command-line-argument",
        str(c_file), "-o", str(bin_path), "-lm", "-lpthread", "-ldl", link_sql,
    ],
    check=True,
)

rng = random.Random(20261211)
alphabet = ["a", "Z", "0", "\"", "\\", "/", "\n", "\t", "\x01", "\x1f", "é", "ß", "中", "🌿", "𐍈", "|"]
queries = []
expected = []

# 1,500 JSON quote round-trips
for _ in range(1500):
    s = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
    queries.append(f"QUOTE_RT\t{s.encode('utf-8').hex()}\n")
    expected.append(("QUOTE_RT", s))

# 1,000 UTF-8 lossless split checks
for _ in range(1000):
    s = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 60)))
    queries.append(f"UTF8_SPLIT\t{s.encode('utf-8').hex()}\n")
    expected.append(("UTF8_SPLIT", s))

# 500 Observer duplicate-key & nested-verdict checks
obs_cases = [
    ('{"verdict":"ALLOWED","reason":"ok"}', ("ok", "ALLOWED", "1:ALLOWED")),
    ('{"verdict":"BLOCKED","reason":"no"}', ("ok", "BLOCKED", "1:BLOCKED")),
    ('{"\\u0076erdict":"BLOCKED","\\u0076erdict":"BLOCKED"} {"verdict":"ALLOWED","reason":"x"}', ("parse-error", "", "0:BLOCKED")),
    ('{"verdict":"BLOCKED","verdict":"BLOCKED","reason":"x"} {"verdict":"ALLOWED","reason":"y"}', ("parse-error", "", "0:BLOCKED")),
    ('{"outer":{"verdict":"ALLOWED","reason":"nested"}}', ("parse-error", "", "0:BLOCKED")),
]
for raw_s, exp_obs in obs_cases * 100:
    queries.append(f"OBS\t{raw_s.encode('utf-8').hex()}\n")
    expected.append(("OBS", exp_obs))

env = os.environ.copy()
env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
proc = subprocess.run([str(bin_path)], input="".join(queries), env=env, capture_output=True, text=True, check=True)
lines = proc.stdout.splitlines()
assert len(lines) == len(expected), f"Expected {len(expected)} lines, got {len(lines)}"

for idx, (out, (kind, exp)) in enumerate(zip(lines, expected)):
    if kind == "QUOTE_RT":
        assert out not in ("ERR", "MISMATCH") and json.loads(out) == exp, f"QUOTE_RT mismatch at {idx}: {out!r} vs {exp!r}"
    elif kind == "UTF8_SPLIT":
        assert out == "OK", f"UTF8_SPLIT failed at {idx}: {out!r}"
    elif kind == "OBS":
        lv_st, lv_v, pv = exp
        assert out == f"{lv_st}:{lv_v}|{pv}", f"OBS mismatch at {idx}: {out!r} vs {exp!r}"

print("OK: 3,000 JSON/Observer/UTF-8 differential cases matched")
PY
echo "  3,000 JSON RFC 8259, Dual-Observer & UTF-8 split differential cases OK"

echo "[3/4] Running SSRF IPv4/IPv6 special-range differential oracle vs Python ipaddress..."
"$PYTHON_BIN" - "$ROOT" "$ERNOS_BIN" "$ERNOS_ROOT" "$WORK_DIR" >/tmp/echo_prop_gate_ssrf.log 2>&1 <<'PY'
import ipaddress
import os
from pathlib import Path
import random
import subprocess
import sys

root = Path(sys.argv[1])
ernos = sys.argv[2]
ernos_root = Path(sys.argv[3])
work = Path(sys.argv[4]) / "ssrf"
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

ep_file = work / "ssrf_oracle.ep"
c_file = work / "ssrf_oracle.c"
ep_file.write_text(
    'Use "app/network/public_address".\n'
    "To check_ip with lib (Number), fam (Number), and ptr (Number) returning Number.\n"
    "Give back network_address_public(lib, fam, ptr).\n"
    "Done.\n"
    "To start returning Number.\n"
    "Give back check_ip(0, 2, 0).\n"
    "Done.\n",
    encoding="utf-8",
)
emit_env = os.environ.copy()
emit_env["PATH"] = f"{fake_bin}:{emit_env.get('PATH', '')}"
emit_env["ECHO_CAPTURE_C"] = str(c_file)
subprocess.run([ernos, str(ep_file)], cwd=work, env=emit_env, check=False, capture_output=True)

c_text = c_file.read_text(encoding="utf-8")
if sys.platform != "darwin":
    shim_c = """
    #define _GNU_SOURCE
    #include <arpa/inet.h>
    #include <dlfcn.h>
    #include <string.h>
    static int echo_ssrf_inet_pton(int af, const char *src, void *dst) {
        if (af == 30) af = AF_INET6;
        return inet_pton(af, src, dst);
    }
    static void *echo_ssrf_dlopen(const char *p) {
        if (!p) return NULL;
        if (strcmp(p, "/usr/lib/libSystem.B.dylib") == 0) return dlopen(NULL, RTLD_LAZY);
        if (strcmp(p, "/usr/lib/libsqlite3.dylib") == 0) {
            void *h = dlopen("libsqlite3.so.0", RTLD_LAZY);
            return h ? h : dlopen("libsqlite3.so", RTLD_LAZY);
        }
        return dlopen(p, RTLD_LAZY);
    }
    static void *echo_ssrf_dlsym(void *h, const char *s) {
        if (!h || !s) return NULL;
        if (strcmp(s, "inet_pton") == 0) return (void *)&echo_ssrf_inet_pton;
        return dlsym(h, s);
    }
    """
    c_text = shim_c + "\n" + c_text.replace("void* handle = dlopen(p, RTLD_LAZY);", "void* handle = echo_ssrf_dlopen(p);", 1)
    c_text = c_text.replace(
        "void* sym = dlsym((void*)handle, (const char*)name);",
        "void* sym = echo_ssrf_dlsym((void*)handle, (const char*)name);",
        1,
    )

has_consts = "void __ep_init_constants(" in c_text
init_consts = "__ep_init_constants();" if has_consts else ""
c_text = c_text.replace("int main(int argc, char** argv)", "static int echo_unused_main(int argc, char** argv)", 1)
c_text += f"""
#include <stdio.h>
static int hv(char c) {{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return 0;
}}
int main(int argc, char **argv) {{
    init_ep_args(argc, argv);
    {init_consts}
    long long lib = ep_dlopen((long long)"/usr/lib/libSystem.B.dylib");
    char line[128];
    unsigned char raw[16];
    unsigned iter = 0;
    while (fgets(line, sizeof(line), stdin)) {{
        int fam = (line[0] == '4') ? 2 : 30; /* Darwin AF_INET=2, AF_INET6=30 */
        int nbytes = (fam == 2) ? 4 : 16;
        for (int i = 0; i < nbytes; i++) {{
            raw[i] = (unsigned char)((hv(line[2 + 2*i]) << 4) | hv(line[2 + 2*i + 1]));
        }}
        printf("%lld\\n", check_ip(lib, fam, (long long)raw));
        if ((++iter & 127u) == 0) {{
            pthread_mutex_lock(&ep_gc_mutex);
            ep_gc_collect_major();
            pthread_mutex_unlock(&ep_gc_mutex);
        }}
    }}
    return 0;
}}
"""
c_file.write_text(c_text, encoding="utf-8")
bin_path = work / "ssrf_bin"
link_sql = "-lsqlite3" if sys.platform == "darwin" else "-l:libsqlite3.so.0"
subprocess.run(
    [
        "clang", "-O1", "-g",
        "-fsanitize=address,undefined", "-fno-sanitize=function", "-fno-sanitize-recover=all",
        "-DEP_FUZZING", "-DEP_HAS_SQLITE", "-Wno-unused-command-line-argument",
        str(c_file), "-o", str(bin_path), "-lm", "-lpthread", "-ldl", link_sql,
    ],
    check=True,
)

rng = random.Random(20261211)
v4_blocks = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
]
v6_blocks = [
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64",
    "2001::/32", "2001:2::/48", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
]

cases = []
for cidr in v4_blocks:
    net = ipaddress.ip_network(cidr)
    for addr in (net.network_address, net.broadcast_address):
        cases.append(("4", addr))
for _ in range(1500):
    cases.append(("4", ipaddress.IPv4Address(rng.getrandbits(32))))
for cidr in v6_blocks:
    net = ipaddress.ip_network(cidr)
    cases.append(("6", net.network_address))
    cases.append(("6", net.broadcast_address))
for _ in range(1500):
    cases.append(("6", ipaddress.IPv6Address(rng.getrandbits(128))))

inp = "".join(f"{tag}:{ip.packed.hex()}\n" for tag, ip in cases)
proc = subprocess.run([str(bin_path)], input=inp, capture_output=True, text=True, check=True)
outs = [int(x) for x in proc.stdout.splitlines()]
assert len(outs) == len(cases)

for (tag, ip), ep_pub in zip(cases, outs):
    if ep_pub == 1 and not ip.is_global and str(ip) != "2001:1::3":
        raise SystemExit(f"SSRF bypass: Echo marked non-global {ip} as public!")
print(f"OK: {len(cases)} IPv4/IPv6 SSRF boundary & random cases verified (0 bypasses)")
PY
echo "  3,054 IPv4/IPv6 SSRF special-range & random cases OK (0 bypasses)"

echo "[4/4] Running Python property invariants (monitor/review redaction, echo_repository, echo_factory_reset)..."
"$PYTHON_BIN" - "$ROOT" >/tmp/echo_prop_gate_py.log 2>&1 <<'PY'
import importlib.util
import json
from pathlib import Path
import random
import sqlite3
import sys
import tempfile

root = Path(sys.argv[1])

def load_mod(rel, name):
    spec = importlib.util.spec_from_file_location(name, root / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

rev = load_mod("app/monitor/review.py", "prop_rev")
fr = load_mod("tools/operations/echo_factory_reset.py", "prop_fr")

rng = random.Random(20261211)
for i in range(1000):
    sec = f'SEC_{i}_' + "".join(rng.choice(['a', '"', '\\', '+', '*', '?']) for _ in range(8))
    obj = {
        f"k1_{sec}": "ok",
        f"k2_{sec}": json.dumps({"nested": sec}),
        "PASSWD": "raw_pw_val",
    }
    res = rev.redact(obj, [sec])
    dumped = json.dumps(res)
    assert sec not in dumped and json.dumps(sec)[1:-1] not in dumped and "raw_pw_val" not in dumped

with tempfile.TemporaryDirectory(prefix="echo-prop-fr-") as tmp:
    src = Path(tmp) / "s.sqlite"
    dst = Path(tmp) / "d.sqlite"
    con = sqlite3.connect(src)
    con.executescript(
        "CREATE TABLE echo_discord_command_bindings(k TEXT PRIMARY KEY, v TEXT);"
        "INSERT INTO echo_discord_command_bindings VALUES('a','b');"
        "CREATE TABLE chat_log(id INT, msg TEXT); INSERT INTO chat_log VALUES(1, 'hi');"
        "CREATE VIRTUAL TABLE docs_fts USING fts5(body); INSERT INTO docs_fts VALUES('secret');"
        "CREATE VIEW v_chat AS SELECT COUNT(*) FROM chat_log;"
    )
    con.commit()
    con.close()
    seed = fr.extract_clean_db_seed(src, "journal")
    fr.rebuild_clean_db(dst, seed)
    vcon = sqlite3.connect(dst)
    assert vcon.execute("SELECT COUNT(*) FROM echo_discord_command_bindings;").fetchone()[0] == 1
    assert vcon.execute("SELECT COUNT(*) FROM chat_log;").fetchone()[0] == 0
    assert vcon.execute("SELECT COUNT(*) FROM docs_fts;").fetchone()[0] == 0
    assert vcon.execute("SELECT * FROM v_chat;").fetchone()[0] == 0
    vcon.close()

print("OK: Python redaction & factory-reset relational properties verified")
PY
echo "  1,000 redaction non-leakage & SQLite factory-reset relational cases OK"

echo "All Phase 3 differential & property test gates PASSED."
