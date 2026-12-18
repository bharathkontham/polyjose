#!/usr/bin/env bash
# Release check of the ML-DSA stack wipes (ADR 0078 §6, ADR 0077 §1): in each shipped native
# library, every step that holds an expanded ML-DSA signing key on the stack reaches no deeper
# than 75% of the wipe that follows it (crates/polyjose/src/jwk/akp.rs, `wipe`).
#
# 1. Builds the shipped libraries unstripped with the shipped codegen (the `bindgen` profile:
#    release, LTO, one codegen unit, no stripping): polyjose-ffi and polyjose-node for the host
#    (each on its own, as they ship), and polyjose-ffi for the four Android ABIs with cargo-ndk at
#    the AAR's minSdk (bindings/kotlin/gradle/libs.versions.toml), as cargoNdkBuild does. Six
#    libraries, in <work-dir>/target (default target/mldsa-stack-depth). These are analysis
#    builds, not release artifacts (ADR 0068).
# 2. Disassembles each with the toolchain's llvm-objdump (rustup component add llvm-tools).
# 3. Finds the roots for ML-DSA-44/65/87: akp::signed (signing), akp::encoded (a generated key's
#    `pub`), jwk::cloned (cloning) and jwk::in_own_frame (import), and computes each one's static
#    worst-case depth: its frame plus the deepest callee, recursively (aarch64, x86_64, i686,
#    arm). x86_64 calls through the GOT, direct or through a register loaded from it, are
#    resolved from the dynamic relocations.
# 4. Takes each root's wipe from the binary: the first call after the root's call site in its
#    caller must be jwk::wipe_stack::<WORDS>, WORDS × 8 bytes, and that must equal the optimized
#    figure of the matching `pick(_, optimized)` in akp.rs. A wipe reached by a tail branch after
#    the caller's epilogue starts above the caller's frame, so that frame is subtracted.
# 5. Fails (exit 1) when a root's depth exceeds 75% of its effective wipe, and fails closed when
#    a root is missing for a parameter set in a library, a root's call site has no following
#    wipe_stack, a root's frame reads as empty, or a root's call tree has a recursive cycle, an
#    indirect call or a dynamic stack adjustment that INDIRECT_OK below does not list.
# 6. Prints one line per library, root and parameter set (72): depth, wipe, effective wipe, %.
#
# Counted as 0: external calls (libc, the allocator behind __rust_alloc), and the panic entry
# points and _Unwind_Resume (NORETURN below): they never return, so on that path no wipe runs at
# all (a panic unwinds past it). Known limits: allocator and libc frames are not seen; register
# jumps (jump tables) are not followed; "the first call after the root's call" is read in address
# order; Linux, Windows and iOS libraries are not built locally (the Android builds of the same
# architectures stand in for them).
#
# Usage: scripts/check-mldsa-stack-depth.sh [work-dir]
#        scripts/check-mldsa-stack-depth.sh --dumps <dir> [akp.rs]   (analysis only, of prepared
#        <label>.<arch>.s files and optional <label>.<arch>.rel; for the self-test)
# Exit: 0 pass, 1 a check failed, 2 a tool or input is missing.
set -euo pipefail
die() { echo "ERROR: $*" >&2; exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd -P)
akp=$repo/crates/polyjose/src/jwk/akp.rs
command -v python3 >/dev/null || die "python3 is not on PATH"
if [ "${1:-}" = "--dumps" ]; then
  [ -d "${2:-}" ] || die "--dumps needs a directory"
  dumps=$2 akp=${3:-$akp}
else
  work=${1:-$repo/target/mldsa-stack-depth}
  command -v cargo >/dev/null || die "cargo is not on PATH"
  cargo ndk --version >/dev/null 2>&1 || die "cargo-ndk is missing (cargo install cargo-ndk; and the NDK)"
  host=$(rustc -vV | sed -n 's/^host: //p')
  objdump=$(rustc --print sysroot)/lib/rustlib/$host/bin/llvm-objdump
  [ -x "$objdump" ] || die "no llvm-objdump in the toolchain (rustup component add llvm-tools)"
  minsdk=$(sed -n 's/^androidMinSdk = "\([0-9]*\)"$/\1/p' "$repo/bindings/kotlin/gradle/libs.versions.toml")
  [ -n "$minsdk" ] || die "no androidMinSdk in bindings/kotlin/gradle/libs.versions.toml"
  t=$work/target dumps=$work/dumps
  mkdir -p "$dumps" && rm -f "$dumps"/*.s "$dumps"/*.rel
  cd "$repo"
  for p in polyjose-ffi polyjose-node; do
    cargo build --locked --profile bindgen --lib -p "$p" --target-dir "$t" || die "cargo build -p $p failed"
  done
  cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -t x86 --platform "$minsdk" \
    build --locked --profile bindgen --lib -p polyjose-ffi --target-dir "$t" || die "cargo ndk build failed"
  case $host in aarch64-apple-darwin) ext=dylib hostarch=aarch64 ;; *) die "host $host: only aarch64-apple-darwin is set up" ;; esac
  for lib in "bindgen/libpolyjose_ffi.$ext ffi-host.$hostarch" "bindgen/libpolyjose_node.$ext node-host.$hostarch" \
    "aarch64-linux-android/bindgen/libpolyjose_ffi.so android-arm64-v8a.aarch64" \
    "armv7-linux-androideabi/bindgen/libpolyjose_ffi.so android-armeabi-v7a.arm" \
    "x86_64-linux-android/bindgen/libpolyjose_ffi.so android-x86_64.x86_64" \
    "i686-linux-android/bindgen/libpolyjose_ffi.so android-x86.i686"; do
    read -r file label <<<"$lib"
    [ -f "$t/$file" ] || die "the build left no $t/$file"
    case $label in *.x86_64 | *.i686) syntax=(-M intel) ;; *) syntax=() ;; esac
    "$objdump" -d -C --no-show-raw-insn "${syntax[@]}" "$t/$file" >"$dumps/$label.s" || die "llvm-objdump -d $file failed"
    case $file in *.so) "$objdump" -R "$t/$file" >"$dumps/$label.rel" || die "llvm-objdump -R $file failed" ;; esac
  done
fi

python3 -I - "$akp" "$dumps" <<'PY'
import glob, os, re, sys
sys.setrecursionlimit(100000)
akp, dumps = sys.argv[1], sys.argv[2]
LIMIT = 0.75
# Panic entry points: they never return, so the wipe after the step never runs on that path.
NORETURN = re.compile(r"^(core::panicking::|core::(option|result)::(unwrap|expect)_failed"
                      r"|core::slice::index::\w+_fail|alloc::alloc::handle_alloc_error|alloc::raw_vec::handle_error"
                      r"|alloc::raw_vec::capacity_overflow|std::process::abort|__rustc::rust_begin_unwind|_Unwind_Resume$)")
# Functions whose indirect calls or dynamic stack adjustments are accepted, each with its reason.
# Keys are regexes over "<arch>:<function>".
GETRANDOM = ("getrandom 0.4 calls libc's getrandom(2) through the pointer dlsym returned (Android,"
             " ADR 0005): an external call, counted 0")
INDIRECT_OK = {r"\w+:getrandom::backends::linux_android_with_fallback::init$": GETRANDOM,
               r"\w+:polyjose::jwk::akp::signed::<": GETRANDOM + "; inlined into the signing step"}
ROOTS = [("signed", "SIGN_", r"polyjose::jwk::akp::signed::<ml_dsa::MlDsa{p}[,>]"),
         ("encoded", "", r"polyjose::jwk::akp::encoded::<ml_dsa::MlDsa{p}>"),
         ("cloned", "CLONE_", r"polyjose::jwk::cloned::<ml_dsa::signing::ExpandedSigningKey<ml_dsa::MlDsa{p}>>"),
         ("in_own_frame", "", r"polyjose::jwk::in_own_frame::<.*ExpandedSigningKey<ml_dsa::MlDsa{p}>")]
fails = []
picks = {m[0]: int(m[1]) * 1024 for m in re.findall(r"const ((?:SIGN_|CLONE_)?ML_DSA_\d\d): usize = pick\(\d+, (\d+)\)", open(akp).read())}
def die(msg): print("ERROR: " + msg, file=sys.stderr); sys.exit(2)
if len(picks) != 9: die("found %d of the 9 ML-DSA pick(...) constants in %s" % (len(picks), akp))
if not glob.glob(os.path.join(dumps, "*.s")): die("no disassembly in " + dumps)

def imm(s):
    s = s.strip().lstrip("#$")
    return int(s, 16) if s.lower().lstrip("-").startswith("0x") else int(s)

def load(path, relpath, arch):
    funcs, addr, cur = {}, {}, None
    hdr, ins = re.compile(r"^([0-9a-f]+) <(.*)>:$"), re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$")
    for line in open(path, errors="replace"):
        m = hdr.match(line.rstrip("\n"))
        if m:
            cur = m.group(2); funcs.setdefault(cur, []); addr[int(m.group(1), 16)] = cur; continue
        m = ins.match(line)
        if m and cur is not None:
            ops = m.group(3) if arch in ("x86_64", "i686") else re.sub(r"\s+(//|;|@)(\s.*)?$", "", m.group(3))
            funcs[cur].append((m.group(2), ops))
    got = {}
    if os.path.exists(relpath):
        for line in open(relpath):
            f = line.split()
            if len(f) == 3 and f[1].endswith("_RELATIVE") and f[2].startswith("*ABS*+"):
                got[int(f[0], 16)] = addr.get(int(f[2][6:], 16))   # None: not a function start
            elif len(f) == 3 and re.match(r"R_\w+_(GLOB_DAT|JUMP_SLOT)$", f[1]):
                got[int(f[0], 16)] = "EXT:" + f[2]
    return funcs, got

def target(ops, got):
    m = re.search(r"ptr \[rip \+ 0x[0-9a-f]+\]\s*# (0x[0-9a-f]+)", ops)
    if m: return got.get(int(m.group(1), 16))         # a call through the GOT
    m = re.search(r"<(.*)>\s*$", ops)
    if not m: return None
    return ("EXT:" + m.group(1)) if re.search(r"\+0x[0-9a-f]+$", m.group(1)) else m.group(1)

def analyze(arch, body, got):
    """(frame, calls, notes) of one function."""
    frame, calls, notes, regs = 0, [], [], {}
    w, sp = (8, "rsp") if arch == "x86_64" else (4, "esp")
    probe = False      # a probe loop's bound was counted: skip its one `sub sp, 0x1000`
    prologue, fn = True, {}     # fn: registers holding a function's address, loaded from the GOT
    for mn, ops in body:
        call = tail = False
        if arch == "aarch64":
            m = re.search(r"\[sp, #-(0x[0-9a-f]+|\d+)\]!", ops)
            if m and mn in ("stp", "str"): frame += imm(m.group(1))
            m = re.match(r"(sp|x\d+), sp, #(0x[0-9a-f]+|\d+)(, lsl #12)?$", ops)
            if mn == "sub" and m and probe and ops == "sp, sp, #0x1, lsl #12": probe = False
            elif mn == "sub" and m:
                frame += imm(m.group(2)) << (12 if m.group(3) else 0); probe = m.group(1) != "sp"
            elif mn == "sub" and ops.startswith("sp, "): notes.append("dynamic sub sp: " + ops)
            call, tail, ind = mn == "bl", mn == "b", mn == "blr"
        elif arch in ("x86_64", "i686"):
            if mn == "push" and prologue: frame += w     # later pushes are call arguments, popped
            elif mn not in ("push", "mov", "lea", "sub", "endbr64", "endbr32"): prologue = False
            if not re.match(r"(call|j\w+|push|cmp|test)$", mn):     # an instruction that writes its first operand
                for r in [r for r in fn if ops.startswith(r)]: del fn[r]
            m = re.match(r"(r\w+), qword ptr \[rip \+ 0x[0-9a-f]+\]\s*# (0x[0-9a-f]+)", ops)
            if mn == "mov" and m and got.get(int(m.group(2), 16)): fn[m.group(1)] = got[int(m.group(2), 16)]
            m = re.match(r"(r\w+), (r\w+)$", ops)
            if mn == "mov" and m and m.group(2) in fn: fn[m.group(1)] = fn[m.group(2)]
            if mn == "mov" and re.match(rf"(r11|eax), {sp}$", ops): regs["copy"] = ops.split(",")[0]
            m = re.match(rf"(?:(r11|eax), \[{sp} - |(r11|eax), )(0x[0-9a-f]+|\d+)\]?$", ops)
            if m and (mn == "lea" and m.group(1) or mn == "sub" and m.group(2) and regs.get("copy") == m.group(2)):
                frame += imm(m.group(3)); probe = True       # a probe loop's bound: sp - N
            m = re.match(rf"{sp}, (0x[0-9a-f]+|\d+)$", ops)
            if mn == "sub" and m and probe and imm(m.group(1)) == 0x1000: probe = False
            elif mn == "sub" and m: frame += imm(m.group(1))
            elif mn == "sub" and ops.startswith(sp + ",") and not (regs.get("probed") and ops[-2:] == "ax"):
                notes.append("dynamic sub sp: " + ops)
            m = re.match(r"(eax|rax), (0x[0-9a-f]+|\d+)$", ops)
            if mn == "mov" and m: regs["ax"] = imm(m.group(2))
            call, tail = mn == "call", mn == "jmp"
            if call and ops in fn: calls.append(fn[ops]); continue     # a GOT entry loaded earlier
            t = target(ops, got) if call or tail else None
            if call and t and re.search(r"probestack|chkstk", t):
                frame += regs.get("ax", 0); regs["probed"] = 1; continue   # __rust_probestack: the frame is in eax
            ind = call and t is None
        else:
            if mn in ("push", "push.w", "vpush"):
                for part in re.search(r"\{(.*)\}", ops).group(1).split(","):
                    a, _, b = part.strip().partition("-")
                    frame += (int(re.sub(r"\D", "", b)) - int(re.sub(r"\D", "", a)) + 1 if b else 1) * (8 if mn == "vpush" else 4)
            m = re.match(r"(r\d+|ip|lr), #(0x[0-9a-f]+|\d+)$", ops)
            if mn in ("movw", "mov", "mov.w", "movs") and m: regs[m.group(1)] = imm(m.group(2))
            if mn == "movt" and m: regs[m.group(1)] = (regs.get(m.group(1), 0) & 0xFFFF) | imm(m.group(2)) << 16
            m = re.match(r"(?:sp, )?sp, (?:#(0x[0-9a-f]+|\d+)|(r\d+|ip|lr))$", ops)
            if mn in ("sub", "sub.w", "subw") and m:
                if m.group(1): frame += imm(m.group(1))
                elif m.group(2) in regs: frame += regs[m.group(2)]
                else: notes.append("dynamic sub sp: " + ops)
            call, tail, ind = mn in ("bl", "blx"), mn in ("b", "b.w"), mn in ("blx", "bx") and not "<" in ops and ops != "lr"
        if call or tail:
            t = target(ops, got)
            if t: calls.append(t)
            elif call: ind = True
        if ind: notes.append("indirect call: %s %s" % (mn, ops))
    return frame, calls, notes

for path in sorted(glob.glob(os.path.join(dumps, "*.s"))):
    label, _, arch = os.path.basename(path)[:-2].rpartition(".")
    if arch not in ("aarch64", "x86_64", "i686", "arm"): die("%s: not <label>.<aarch64|x86_64|i686|arm>.s" % path)
    funcs, got = load(path, path[:-2] + ".rel", arch)
    info, memo = {}, {}
    def get(n):
        if n not in info: info[n] = analyze(arch, funcs[n], got)
        return info[n]
    def depth(n, stack):
        """Worst-case depth below the caller of n, and the problems in n's call tree."""
        m = re.match(r"__\w+Thunk_(.+)$", n)     # a linker range-extension thunk: its target
        if m: return depth(m.group(1), stack)
        if n.startswith("EXT:") or n not in funcs or NORETURN.match(n): return 0, []
        if n in stack: return 0, ["recursive cycle through " + n]
        if n in memo: return memo[n]
        frame, calls, notes = get(n)
        ok = any(re.match(k, arch + ":" + n) for k in INDIRECT_OK)
        bad = [] if ok else ["%s: %s" % (n, x) for x in notes]
        best = 0
        for c in dict.fromkeys(calls):
            d, b = depth(c, stack | {n}); best = max(best, d); bad += b
        memo[n] = (frame + best, bad)
        return memo[n]
    for kind, prefix, rx in ROOTS:
        for p in ("44", "65", "87"):
            names = [n for n in funcs if re.fullmatch(rx.format(p=p) + ".*", n)]
            row = "%-20s %-12s ML-DSA-%s" % (label, kind, p)
            if len(names) != 1:
                fails.append("%s: %d functions match the root (expected 1)" % (row, len(names))); continue
            root = names[0]; d, bad = depth(root, frozenset()); wipe = picks[prefix + "ML_DSA_" + p]
            fails += ["%s: %s" % (row, b) for b in dict.fromkeys(bad)]
            if get(root)[0] == 0: fails.append("%s: the root's frame reads as empty (unparsed prologue?)" % row)
            sites = [(f, i) for f, body in funcs.items() for i, (mn, ops) in enumerate(body) if target(ops, got) == root]
            if not sites: fails.append("%s: the root is never called" % row)
            eff = wipe
            for f, i in sites:
                follow = []          # the first call, branch out of f, or return after the root's call
                for mn, ops in funcs[f][i + 1:]:
                    if mn in ("ret", "retq") or mn in ("pop", "pop.w") and "pc" in ops or mn == "bx" and ops == "lr":
                        follow = [(mn, "(return)")]; break
                    t = target(ops, got) if mn in ("bl", "blx", "b", "b.w", "call", "jmp") else ""
                    if t is None and mn in ("blx", "call"): follow = [(mn, "(indirect)")]; break
                    if t and not t.startswith(("EXT:" + f + "+", f + "+")): follow = [(mn, t)]; break
                m = re.fullmatch(r"polyjose::jwk::wipe_stack::<(\d+)>", follow[0][1]) if follow else None
                if not m:
                    fails.append("%s: the call in %s is not followed by wipe_stack (next: %s)" % (row, f[:80], follow[0][1][:80] if follow else "none")); continue
                if int(m.group(1)) * 8 != wipe:
                    fails.append("%s: wipe_stack::<%s> in %s is %d bytes, akp.rs says %d" % (row, m.group(1), f[:80], int(m.group(1)) * 8, wipe))
                if follow[0][0] in ("b", "b.w", "jmp"):           # tail branch after the epilogue
                    eff = min(eff, wipe - get(f)[0])
            pct = 100.0 * d / eff if eff > 0 else float("inf")
            print("%s  depth %7d  wipe %7d  effective %7d  %5.1f%%" % (row, d, wipe, eff, pct))
            if pct > 100 * LIMIT: fails.append("%s (%s): depth %d is %.1f%% of the effective wipe %d, over %d%%" % (row, root[:90], d, pct, eff, 100 * LIMIT))
for f in fails: print("FAIL " + f)
print("FAIL: %d problem(s)" % len(fails) if fails else "OK: every ML-DSA step reaches at most %d%% of its wipe" % (100 * LIMIT))
sys.exit(1 if fails else 0)
PY
