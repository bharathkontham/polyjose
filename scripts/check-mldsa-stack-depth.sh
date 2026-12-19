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
# 2. Disassembles each with the toolchain's llvm-objdump (rustup component add llvm-tools), and
#    for an ELF library dumps its dynamic relocations and its data sections' contents: arm and
#    i686 are REL targets, whose relocation records print no addend (it is the word in the slot).
# 3. Finds the roots for ML-DSA-44/65/87: akp::signed (signing), akp::encoded (a generated key's
#    `pub`), jwk::cloned (cloning) and jwk::in_own_frame (import), and computes each one's static
#    worst-case depth: its frame plus the deepest callee, recursively (aarch64, x86_64, i686,
#    arm). Callees are the targets of calls and of branches out of the function, conditional ones
#    of both included. x86_64 calls and jumps through the GOT, direct or through a register loaded
#    from it, are resolved from the dynamic relocations, and so are a root's own call sites.
# 4. Takes each root's wipe from the binary: the first call after the root's call site in its
#    caller must be jwk::wipe_stack::<WORDS>, WORDS × 8 bytes, and that must equal the optimized
#    figure of the matching `pick(_, optimized)` in akp.rs. A wipe reached by a tail branch after
#    the caller's epilogue starts above the caller's frame, so that frame is subtracted.
# 5. Fails (exit 1) when a root's depth exceeds 75% of its effective wipe, and fails closed when
#    a root is missing for a parameter set in a library; a root's call site has no following
#    wipe_stack, or is a branch rather than a call; a root's frame reads as empty; the root's
#    address is taken in code, or sits in a relocated slot (any ELF library) that no resolved
#    call goes through (x86_64) or at all (aarch64, arm, i686); a relocated slot's addend is in
#    neither its record nor the dumped contents; or a root's call tree has a recursive cycle, an
#    unresolved callee (a name or address that is no function of the disassembly, or a branch to
#    an address with no symbol), an indirect jump, a dynamic stack adjustment, or an indirect
#    call that INDIRECT_OK below does not list. An aarch64 `br` after LLVM's jump-table sequence
#    (an indexed load added to a base) is not an indirect jump.
# 6. Prints one line per library, root and parameter set (72): depth, wipe, effective wipe, %.
#
# Counted as 0: external calls (PLT stubs, Mach-O __stubs, linker thunks to them and GOT entries
# bound to another library, unless the library defines that symbol itself: libc, the allocator
# behind __rust_alloc), and the panic entry points and _Unwind_Resume (NORETURN below): they
# never return, so on that path no wipe runs at all (a panic unwinds past it). Known limits:
# allocator and libc frames are not seen; register values are tracked in address order, not per
# path (reset at each function); calls through a register are resolved only on x86_64 and only
# from a GOT load (x86 jump tables fail as indirect jumps; arm tbb, tbh and `add pc` tables are
# not followed); aarch64 jump-table targets are taken to stay in the function; a root's address
# computed in aarch64, arm or i686 code (adrp/add, literal pools, GOT-relative lea), or stored in
# data of a host Mach-O library (no relocations are dumped), is not seen; on arm, the run of
# lld's 0xd4d4 padding that ends a function, which reads as `bmi` to its own address - 0x54, is
# not followed; "the first call after the root's call" is read in address order; Linux, Windows
# and iOS libraries are not built locally (the Android builds of the same architectures stand in
# for them).
#
# Usage: scripts/check-mldsa-stack-depth.sh [work-dir]
#        scripts/check-mldsa-stack-depth.sh --dumps <dir> [akp.rs]   (analysis only, of prepared
#        <label>.<arch>.s files and optional <label>.<arch>.rel and .contents; for the self-test)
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
  mkdir -p "$dumps" && rm -f "$dumps"/*.s "$dumps"/*.rel "$dumps"/*.contents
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
    case $file in *.so)
      "$objdump" -R "$t/$file" >"$dumps/$label.rel" || die "llvm-objdump -R $file failed"
      # The data sections' contents: arm and i686 (REL) keep a relocation's addend in its slot.
      sections=$("$objdump" -h "$t/$file" | awk '$NF == "DATA" { printf " -j %s", $2 }') || die "llvm-objdump -h $file failed"
      [ -n "$sections" ] || die "llvm-objdump -h $file lists no data section"
      # shellcheck disable=SC2086 # one word per option and section name
      "$objdump" -s $sections "$t/$file" >"$dumps/$label.contents" || die "llvm-objdump -s $file failed" ;;
    esac
  done
fi

python3 -I - "$akp" "$dumps" <<'PY'
import bisect, glob, os, re, sys
sys.setrecursionlimit(100000)
akp, dumps = sys.argv[1], sys.argv[2]
LIMIT = 0.75
# Panic entry points: they never return, so the wipe after the step never runs on that path.
NORETURN = re.compile(r"^(core::panicking::|core::(option|result)::(unwrap|expect)_failed"
                      r"|core::slice::index::\w+_fail|alloc::alloc::handle_alloc_error|alloc::raw_vec::handle_error"
                      r"|alloc::raw_vec::capacity_overflow|std::process::abort|__rustc::rust_begin_unwind|_Unwind_Resume$)")
# Stubs that jump to another library's function (ELF PLT entries, Mach-O __stubs): external.
EXTERNAL = re.compile(r"(.*@plt|\.plt|__stubs|__stub_helper)$")
# Functions whose indirect calls are accepted, each with its reason. Keys are regexes over
# "<arch>:<function>". Indirect jumps, dynamic stack adjustments and unresolved callees are never
# accepted.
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

# x86 general-purpose registers: every name (eax, ax, al, r14d, ...) -> its 64-bit register.
X86 = {}
for r in "abcd": X86.update({n: "r%sx" % r for n in ("r%sx" % r, "e%sx" % r, r + "x", r + "l", r + "h")})
for r in ("si", "di", "bp", "sp"): X86.update({n: "r" + r for n in ("r" + r, "e" + r, r, r + "l")})
for r in range(8, 16): X86.update({"r%d%s" % (r, s): "r%d" % r for s in ("", "d", "w", "b")})
CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")    # clobbered by a call
X86_READ = re.compile(r"(call|j\w+|push|cmp|test|bt|nop\w*|ud2|int3|hlt|ret\w*|endbr\d+|[lms]fence|prefetch\w*|u?comis[sd])$")
X86_IMPLICIT = {"mul": "rax rdx", "div": "rax rdx", "idiv": "rax rdx", "cqo": "rdx", "cdq": "rdx", "cwd": "rdx",
                "cdqe": "rax", "cwde": "rax", "cbw": "rax", "cpuid": "rax rbx rcx rdx", "rdtsc": "rax rdx",
                "rdtscp": "rax rcx rdx", "xgetbv": "rax rdx", "syscall": "rax rcx r11", "leave": "rbp rsp",
                "cmpxchg": "rax", "cmpxchg8b": "rax rdx", "cmpxchg16b": "rax rdx"}
X86_STRING = re.compile(r"(rep\w*|movs[bwdq]?|stos[bwdq]|lods[bwdq]|scas[bwdq]|cmps[bwdq])$")   # rax rcx rsi rdi
RIP = re.compile(r"\[rip \+ 0x[0-9a-f]+\]\s*# 0x([0-9a-f]+)")
DIRECT = re.compile(r"(?:[^<]*?, )?(?:0x)?([0-9a-f]+) <(.*)>$")
ARM_CC = "(eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)"
ARM_COND = re.compile(r"b%s(\.w|\.n)?$" % ARM_CC)              # a conditional branch
ARM_CALL = re.compile(r"bl(x)?(%s)?(\.w)?$" % ARM_CC)           # bl, blx and their conditional forms
HEADER = "<header>"   # put between the bodies of two functions of one (demangled) name

def imm(s):
    s = s.strip().lstrip("#$")
    return int(s, 16) if s.lower().lstrip("-").startswith("0x") else int(s)

def load(path, relpath, contpath, arch):
    funcs, starts, spans, cur = {}, {}, [], None
    hdr, ins = re.compile(r"^([0-9a-f]+) <(.*)>:$"), re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$")
    for line in open(path, errors="replace"):
        m = hdr.match(line.rstrip("\n"))
        if m:
            cur = m.group(2); a = int(m.group(1), 16)
            if cur in funcs: funcs[cur].append((a, HEADER, ""))
            funcs.setdefault(cur, []); starts[a] = cur; spans.append([a, a, cur]); continue
        m = ins.match(line)
        if m and cur is not None:
            ops = m.group(3) if arch in ("x86_64", "i686") else re.sub(r"\s+(//|;|@)(\s.*)?$", "", m.group(3))
            funcs[cur].append((int(m.group(1), 16), m.group(2), ops)); spans[-1][1] = int(m.group(1), 16)
    # Section contents (llvm-objdump -s): the addends of REL targets (arm, i686), which the
    # relocation records do not print.
    mem = {}
    if os.path.exists(contpath):
        for line in open(contpath, errors="replace"):
            m = re.match(r" ([0-9a-f]+) ((?:[0-9a-f]{2,8} ?){1,4})", line)
            if m and not line.startswith("Contents"):
                a = int(m.group(1), 16)
                for b in bytes.fromhex("".join(m.group(2).split())): mem[a] = b; a += 1
    size = 8 if arch in ("aarch64", "x86_64") else 4
    got, missing = {}, 0   # relocated slot -> function, "EXT:<symbol>", or None (not a function start)
    if os.path.exists(relpath):
        for line in open(relpath):
            f = line.split()
            if len(f) == 3 and f[1].endswith("_RELATIVE") and (f[2] == "*ABS*" or f[2].startswith("*ABS*+")):
                s = int(f[0], 16)
                if f[2] != "*ABS*": v = int(f[2][6:], 16)
                elif all(s + k in mem for k in range(size)): v = int.from_bytes(bytes(mem[s + k] for k in range(size)), "little")
                else: missing += 1; continue
                got[s] = starts.get(v & ~1 if arch == "arm" else v)    # bit 0 marks a Thumb function
            elif len(f) == 3 and re.match(r"R_\w+_(GLOB_DAT|JUMP_SLOT)$", f[1]):
                got[int(f[0], 16)] = "EXT:" + f[2]
    spans.sort()
    return funcs, starts, spans, got, missing

for path in sorted(glob.glob(os.path.join(dumps, "*.s"))):
    label, _, arch = os.path.basename(path)[:-2].rpartition(".")
    if arch not in ("aarch64", "x86_64", "i686", "arm"): die("%s: not <label>.<aarch64|x86_64|i686|arm>.s" % path)
    funcs, starts, spans, got, missing = load(path, path[:-2] + ".rel", path[:-2] + ".contents", arch)
    keys = [s[0] for s in spans]
    if missing: fails.append("%s: %d relocated slots have no addend and no section contents in the dump (%s.contents)" % (label, missing, path[:-2]))

    def place(a):
        """The function whose instructions span address a, or None."""
        k = bisect.bisect_right(keys, a) - 1
        return spans[k][2] if k >= 0 and a <= spans[k][1] else None

    def branch(kind, mn, ops, f, body, i):
        """A direct branch's (kind, target); None for one inside f; ("bad", why) if unresolved."""
        m = DIRECT.match(ops)
        if not m and re.fullmatch(r"#?(0x)?[0-9a-f]+", ops): return ("bad", "branch to an address with no symbol: %s %s" % (mn, ops))
        if not m: return ("ind", "indirect %s: %s %s" % ("call" if kind == "call" else "jump", mn, ops))
        off = re.fullmatch(r"(.*)\+0x[0-9a-f]+", m.group(2))
        if not off: return (kind, "EXT:" + m.group(2) if EXTERNAL.match(m.group(2)) else m.group(2))
        o = place(int(m.group(1), 16))
        if off.group(1) == f or o == f: return None
        if o and EXTERNAL.match(o): return (kind, "EXT:" + o)      # e.g. a Mach-O stub, labelled <dyld_stub_binder+0x...>
        if arch == "arm" and all(pad(body, j) for j in range(i, len(body))): return None    # lld's padding
        return ("bad", "unresolved branch target: %s %s" % (mn, ops))

    def pad(body, j):
        """arm: lld fills the gap after a Thumb function with 0xd4d4, which reads as `bmi` to its address - 0x54."""
        m = re.match(r"0x([0-9a-f]+) <", body[j][2])
        return body[j][1] == "bmi" and m is not None and int(m.group(1), 16) == body[j][0] - 0x54

    def jump_table(body, i, reg):
        """aarch64 `br reg` after `ldr{b,h,sw} T, [base, index...]` and `add reg, A, T...` (LLVM's jump table)."""
        win = body[max(0, i - 8):i]
        for k in range(len(win) - 1, -1, -1):
            m = re.match(rf"{reg}, x(\d+), [xw](\d+)(, \w+( #\d+)?)?$", win[k][2]) if win[k][1] == "add" else None
            if m:
                return any(re.match(r"ldr(b|h|sb|sh|sw)?$", mn) and re.match(rf"[xw]({m.group(2)}|{m.group(1)}), \[x\d+, [xw]\d+", ops)
                           for _, mn, ops in win[:k])
            if win[k][2].startswith(reg + ","): return False
        return False

    flows = {}
    def flow(f):
        """Per instruction of f: (call|tail|cond, target), (ind|bad, note) or None; and (x86_64) its reads of
        relocated slots that are not called through, its rip-relative slots, and the functions whose address it takes."""
        if f in flows: return flows[f]
        body = funcs[f]; res = [None] * len(body)
        fn, reads, used, slots, taken = {}, {}, set(), set(), []   # fn: register -> (function, index of its GOT load)
        for i, (_, mn, ops) in enumerate(body):
            if mn == HEADER: fn.clear(); continue           # another function of the same name starts
            if arch in ("x86_64", "i686"):
                while mn in ("lock", "notrack", "data16") and ops: mn, ops = (re.split(r"\s+", ops, 1) + [""])[:2]
                kind = "call" if mn == "call" else "tail" if mn == "jmp" else "cond" if mn[0] == "j" else None
                m = RIP.search(ops); slot = int(m.group(1), 16) if m else None
                if slot is not None: slots.add(slot)
                if kind:
                    reg = X86.get(ops)
                    if slot is not None:                          # through a relocated slot
                        res[i] = (kind, got[slot]) if got.get(slot) else ("ind", "indirect %s: %s %s" % ("call" if kind == "call" else "jump", mn, ops))
                    elif reg in fn:                               # through a register loaded from one
                        res[i] = (kind, fn[reg][0]); used.add(fn[reg][1])
                    else: res[i] = branch(kind, mn, ops, f, body, i)
                    if kind == "call":
                        for r in CALLER_SAVED: fn.pop(r, None)
                    continue
                if slot is not None:
                    if slot in got: reads[i] = slot
                    elif slot in starts: taken.append((i, starts[slot]))
                if arch == "i686": continue
                parts, new = ops.split(", "), None
                if mn == "mov" and len(parts) == 2 and X86.get(parts[0]) == parts[0]:
                    if slot is not None and got.get(slot): new = (parts[0], (got[slot], i))
                    elif X86.get(parts[1]) == parts[1] and parts[1] in fn: new = (parts[0], fn[parts[1]])
                drop = X86_IMPLICIT.get(mn, "").split()
                if mn == "imul" and len(parts) == 1: drop = ["rax", "rdx"]
                if X86_STRING.match(mn): drop = ["rax", "rcx", "rsi", "rdi"]
                if mn in ("xchg", "xadd", "cmpxchg"): drop += [X86[p] for p in parts if p in X86]
                elif not X86_READ.match(mn) and parts[0] in X86: drop.append(X86[parts[0]])
                for r in drop: fn.pop(r, None)
                if new: fn[new[0]] = new[1]
            elif arch == "aarch64":
                kind = {"bl": "call", "b": "tail"}.get(mn) or ("cond" if mn.startswith("b.") or mn in ("cbz", "cbnz", "tbz", "tbnz") else None)
                if kind: res[i] = branch(kind, mn, ops, f, body, i)
                elif mn.startswith("blr"): res[i] = ("ind", "indirect call: %s %s" % (mn, ops))
                elif (mn == "br" or mn.startswith("bra")) and not jump_table(body, i, ops):
                    res[i] = ("ind", "indirect jump: %s %s" % (mn, ops))
            else:
                call = ARM_CALL.match(mn)
                kind = ("tail" if mn in ("b", "b.w", "b.n") else "cond" if ARM_COND.match(mn) or mn in ("cbz", "cbnz") else None)
                if call and "<" in ops: res[i] = branch("call", mn, ops, f, body, i)     # conditional ones too
                elif call and call.group(1) and re.fullmatch(r"r\d+|ip|lr|sb|sl|fp", ops): res[i] = ("ind", "indirect call: %s %s" % (mn, ops))
                elif call: res[i] = ("bad", "call with no symbol: %s %s" % (mn, ops))
                elif kind: res[i] = branch(kind, mn, ops, f, body, i)
                elif (mn == "bx" and ops != "lr" or mn in ("ldr", "ldr.w", "mov", "mov.w") and ops.startswith("pc,")
                      and ops not in ("pc, lr", "pc, [sp], #4")):
                    res[i] = ("ind", "indirect jump: %s %s" % (mn, ops))
        flows[f] = (res, [(i, s) for i, s in reads.items() if i not in used], slots, taken)
        return flows[f]

    def analyze(f):
        """(frame, calls, notes) of one function."""
        body, res = funcs[f], flow(f)[0]
        frame, calls, notes, regs = 0, [], [], {}
        w, sp = (8, "rsp") if arch == "x86_64" else (4, "esp")
        probe = False      # a probe loop's bound was counted: skip its one `sub sp, 0x1000`
        prologue = True
        for i, (_, mn, ops) in enumerate(body):
            r = res[i]
            if mn == HEADER: prologue, probe, regs = True, False, {}; continue
            if arch == "aarch64":
                m = re.search(r"\[sp, #-(0x[0-9a-f]+|\d+)\]!", ops)
                if m and mn in ("stp", "str"): frame += imm(m.group(1))
                m = re.match(r"(sp|x\d+), sp, #(0x[0-9a-f]+|\d+)(, lsl #12)?$", ops)
                if mn == "sub" and m and probe and ops == "sp, sp, #0x1, lsl #12": probe = False
                elif mn == "sub" and m:
                    frame += imm(m.group(2)) << (12 if m.group(3) else 0); probe = m.group(1) != "sp"
                elif mn == "sub" and ops.startswith("sp, "): notes.append(("ind", "dynamic sub sp: " + ops))
            elif arch in ("x86_64", "i686"):
                if mn == "push" and prologue: frame += w     # later pushes are call arguments, popped
                elif mn not in ("push", "mov", "lea", "sub", "endbr64", "endbr32"): prologue = False
                if mn == "mov" and re.match(rf"(r11|eax), {sp}$", ops): regs["copy"] = ops.split(",")[0]
                m = re.match(rf"(?:(r11|eax), \[{sp} - |(r11|eax), )(0x[0-9a-f]+|\d+)\]?$", ops)
                if m and (mn == "lea" and m.group(1) or mn == "sub" and m.group(2) and regs.get("copy") == m.group(2)):
                    frame += imm(m.group(3)); probe = True       # a probe loop's bound: sp - N
                m = re.match(rf"{sp}, (0x[0-9a-f]+|\d+)$", ops)
                if mn == "sub" and m and probe and imm(m.group(1)) == 0x1000: probe = False
                elif mn == "sub" and m: frame += imm(m.group(1))
                elif mn == "sub" and ops.startswith(sp + ",") and not (regs.get("probed") and ops[-2:] == "ax"):
                    notes.append(("ind", "dynamic sub sp: " + ops))
                m = re.match(r"(eax|rax), (0x[0-9a-f]+|\d+)$", ops)
                if mn == "mov" and m: regs["ax"] = imm(m.group(2))
                if r and r[0] == "call" and re.search(r"probestack|chkstk", r[1]):
                    frame += regs.get("ax", 0); regs["probed"] = 1; continue   # __rust_probestack: the frame is in eax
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
                    else: notes.append(("ind", "dynamic sub sp: " + ops))
            if r and r[0] in ("call", "tail", "cond"): calls.append(r[1])
            elif r: notes.append(r)
        return frame, calls, notes

    info, memo = {}, {}
    plt = {m.group(1) for m in map(re.compile(r"(.+)@plt$").match, funcs) if m}    # functions behind PLT stubs
    def get(n):
        if n not in info: info[n] = analyze(n)
        return info[n]
    def depth(n, stack, via="the root"):
        """Worst-case depth below the caller (via) of n, and the problems in n's call tree."""
        m = re.match(r"__\w+Thunk_(.+)$", n)     # a linker range-extension thunk: its target
        if m and m.group(1) in funcs: return depth(m.group(1), stack, via)
        if m and m.group(1) in plt: return 0, []
        if n.startswith("EXT:"):             # external, unless the library defines the symbol itself
            s = re.sub(r"(.+)@plt$", r"\1", n[4:])
            return depth(s, stack, via) if s in funcs and not EXTERNAL.match(s) else (0, [])
        if NORETURN.match(n): return 0, []
        if m or n not in funcs: return 0, ["%s: unresolved callee %s (not a function of the disassembly)" % (via, n)]
        if n in stack: return 0, ["recursive cycle through " + n]
        if n in memo: return memo[n]
        frame, calls, notes = get(n)
        ok = any(re.match(k, arch + ":" + n) for k in INDIRECT_OK)
        bad = ["%s: %s" % (n, x) for k, x in notes if not (ok and x.startswith("indirect call:"))]
        best = 0
        for c in dict.fromkeys(calls):
            d, b = depth(c, stack | {n}, n); best = max(best, d); bad += b
        memo[n] = (frame + best, bad)
        return memo[n]

    # Every transfer of control to a function, every read of a relocated slot that no call goes
    # through, and every address taken, in the whole library.
    sites_of, loose_of, taken_of, code_slots = {}, {}, {}, set()
    for f in funcs:
        res, loose, slots, taken = flow(f)
        code_slots |= slots
        for i, r in enumerate(res):
            if r and r[0] in ("call", "tail", "cond"): sites_of.setdefault(r[1], []).append((f, i, r[0]))
        for i, s in loose: loose_of.setdefault(got[s], []).append((f, s))
        for i, t in taken: taken_of.setdefault(t, []).append(f)

    for kind, prefix, rx in ROOTS:
        for p in ("44", "65", "87"):
            names = [n for n in funcs if re.fullmatch(rx.format(p=p) + ".*", n)]
            row = "%-20s %-12s ML-DSA-%s" % (label, kind, p)
            if len(names) != 1:
                fails.append("%s: %d functions match the root (expected 1)" % (row, len(names))); continue
            root = names[0]; d, bad = depth(root, frozenset()); wipe = picks[prefix + "ML_DSA_" + p]
            fails += ["%s: %s" % (row, b) for b in dict.fromkeys(bad)]
            if get(root)[0] == 0: fails.append("%s: the root's frame reads as empty (unparsed prologue?)" % row)
            # Calls through a register are followed only on x86_64, from a GOT load: elsewhere a
            # relocated slot holding the root, and on x86_64 one that no call goes through, fails.
            for s in sorted(s for s, v in got.items() if v == root):
                if arch != "x86_64": fails.append("%s: the root's address is in the relocated slot 0x%x; calls through it are not followed on %s" % (row, s, arch))
                elif s not in code_slots: fails.append("%s: the root's address is in the relocated slot 0x%x, which no code reads (a function pointer in data?)" % (row, s))
            for f, s in loose_of.get(root, []): fails.append("%s: %s reads the root's address from 0x%x and does not call it" % (row, f[:80], s))
            for f in taken_of.get(root, []): fails.append("%s: %s takes the root's address" % (row, f[:80]))
            sites = sites_of.get(root, [])
            if not sites: fails.append("%s: the root is never called" % row)
            eff = wipe
            for f, i, how in sites:
                if how != "call":
                    fails.append("%s: %s reaches the root by a branch, not a call (no wipe can follow it)" % (row, f[:80])); continue
                follow, body, res = None, funcs[f], flow(f)[0]  # the first call, branch out of f, or return after the root's call
                for j in range(i + 1, len(body)):
                    _, mn, ops = body[j]
                    if mn == HEADER: break
                    if mn in ("ret", "retq") or mn in ("pop", "pop.w") and "pc" in ops or mn == "bx" and ops == "lr":
                        follow = ("ret", "(return)"); break
                    r = res[j]
                    if r and r[0] in ("call", "tail"): follow = r; break
                    if r and r[0] in ("ind", "bad"): follow = (r[0], "(%s)" % r[1]); break
                m = re.fullmatch(r"polyjose::jwk::wipe_stack::<(\d+)>", follow[1]) if follow else None
                if not m:
                    fails.append("%s: the call in %s is not followed by wipe_stack (next: %s)" % (row, f[:80], follow[1][:80] if follow else "none")); continue
                if int(m.group(1)) * 8 != wipe:
                    fails.append("%s: wipe_stack::<%s> in %s is %d bytes, akp.rs says %d" % (row, m.group(1), f[:80], int(m.group(1)) * 8, wipe))
                if follow[0] == "tail":                          # tail branch after the epilogue
                    eff = min(eff, wipe - get(f)[0])
            pct = 100.0 * d / eff if eff > 0 else float("inf")
            print("%s  depth %7d  wipe %7d  effective %7d  %5.1f%%" % (row, d, wipe, eff, pct))
            if pct > 100 * LIMIT: fails.append("%s (%s): depth %d is %.1f%% of the effective wipe %d, over %d%%" % (row, root[:90], d, pct, eff, 100 * LIMIT))
for f in fails: print("FAIL " + f)
print("FAIL: %d problem(s)" % len(fails) if fails else "OK: every ML-DSA step reaches at most %d%% of its wipe" % (100 * LIMIT))
sys.exit(1 if fails else 0)
PY
