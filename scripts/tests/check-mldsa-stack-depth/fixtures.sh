#!/usr/bin/env bash
# Self-test of scripts/check-mldsa-stack-depth.sh on synthetic llvm-objdump excerpts (no build),
# through its --dumps mode. Every root has the call tree root (4080) -> a (2048) -> b (4096), and
# root -> c (5120), each frame plus a frame record: 16 bytes on aarch64 and arm (stp x29, x30 /
# push {r4, r5, r7, lr}), one push on x86_64 (8) and i686 (4). The deepest path is 10272 bytes on
# aarch64 and arm, 10248 on x86_64 and 10236 on i686. Each wipe is 16 KiB (62.7% on aarch64).
# Callee a also calls memcpy@plt (on arm through a linker thunk), whose indirect jump is external.
#   1. each architecture passes with that depth, aarch64 printing 12 rows;
#   2. the tail branch to the wipe after the caller's 32-byte epilogue gives effective 16352;
#   3. 12 KiB wipes (83.6%) fail, naming the root;
#   4. a missing root (encoded, ML-DSA-65) fails;
#   5. a root call followed by another call instead of wipe_stack fails;
#   6. fail closed: an indirect call or jump, a dynamic stack adjustment, an unresolved callee or
#      branch target in a callee, and a root whose frame reads as empty, each fail (the callee "b"
#      of every root gets the injected lines);
#   7. followed: a conditional branch to d (256 + 16 bytes) on aarch64, an aarch64 jump table, and
#      on x86_64 a tail jump through a register loaded from d's GOT slot (256 + 8 bytes);
#   8. root call sites: on x86_64 a call through a register loaded from the root's GOT slot is a
#      call site (its wipe is checked), and a read of that slot that is not called fails; a root's
#      address in a relocated slot on aarch64, arm and i686 (REL: the addend in the slot's dumped
#      contents, with the Thumb bit on arm), and a root reached by a branch, fail; so do a REL
#      slot with no contents and an arm conditional call to the root with no wipe after it;
#   9. arm: a conditional call to a deep callee is counted (over 75%), a call with no symbol and a
#      conditional branch into another function fail, lld's 0xd4d4 padding (bmi to its address -
#      0x54) ending a function passes; x86: register state does not carry into a second function
#      of the same name; a locally defined memcpy is followed through memcpy@plt (over 75%); and
#      INDIRECT_OK does not waive an indirect jump in the signing step.
# Optional variables for one dump: extra (lines after b's body, may start new functions), rinj
# (lines added to every signing root), nocont (no .contents file).
set -uo pipefail
script=$(cd "$(dirname "$0")/../.." && pwd -P)/check-mldsa-stack-depth.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/mldsa-stack-depth-test.XXXXXX") || exit 2
# Fail closed: the sentinel, which the last line sets (see scripts/test-all.sh).
completed=""
trap 'rc=$?; rm -rf "$work"; [ -n "${completed:-}" ] || [ "$rc" -ne 0 ] || rc=2; exit "$rc"' EXIT
failed=0
check() { # <name> <want exit> <dir> <pattern>...: runs the script, checks its exit and output
  local name=$1 want=$2 dir=$3 out rc=0; shift 3
  out=$("$script" --dumps "$dir" "$work/akp-$kib.rs" 2>&1) || rc=$?
  [ "$rc" -eq "$want" ] || { echo "FAIL $name: exit $rc, want $want"; echo "$out"; failed=1; return; }
  for p in "$@"; do grep -Eq -- "$p" <<<"$out" || { echo "FAIL $name: no line matching /$p/"; echo "$out"; failed=1; return; }; done
  echo "ok   $name"
}
# dump <arch> <dir> <wipe words> [skip-root] [follow] [inject]: writes <dir>/lib.<arch>.s and .rel.
# follow: how each root's caller calls it: wipe (then calls wipe_stack), tail (aarch64: wipe_stack
# by a tail branch after a 32-byte epilogue), other (then calls "other"), gotreg (x86_64: through
# r14 loaded from the root's GOT slot), gotleak (x86_64: also reads that slot and stores it), slot
# (the root's address in a relocated slot), branch (a tail branch to the root), condcall (arm:
# also a second call site, `blne` to the root followed by a call to "other").
# inject: lines added to callee b, or "noframe" for roots with no prologue.
dump() {
  local arch=$1 dir=$2 words=$3 skip=${4:-} follow=${5:-wipe} inj=${6:-} p r k=0 at=$((0x10000)) root slot pro sub call tail plt rt
  local wipe="polyjose::jwk::wipe_stack::<$words>" rel=$work/rel cont=$work/contents
  mkdir -p "$dir"
  case $arch in
    aarch64) pro=$'stp\tx29, x30, [sp, #-0x10]!' sub=$'sub\tsp, sp, #0x' call=bl tail=b plt=$'br\tx17' rt=R_AARCH64_RELATIVE ;;
    x86_64) pro=$'push\trbp' sub=$'sub\trsp, 0x' call=call tail=jmp plt=$'jmp\tqword ptr [rip + 0x2] # 0x8fe000' rt=R_X86_64_RELATIVE ;;
    i686) pro=$'push\tebp' sub=$'sub\tesp, 0x' call=call tail=jmp plt=$'jmp\tdword ptr [ebx + 0xc]' rt=R_386_RELATIVE ;;
    arm) pro=$'push\t{r4, r5, r7, lr}' sub=$'sub\tsp, #0x' call=bl tail=b.w plt=$'ldr\tpc, [r12, #0xc38]!' rt=R_ARM_RELATIVE ;;
  esac
  hdr() { printf '%016x <%s>:\n' "$1" "$2"; }
  fn() { hdr "${3:-$at}" "$1"; printf ' 1:\t%s\n 1:\t%s%s\n' "$pro" "$sub" "$2"; [ -n "${3:-}" ] || at=$((at + 0x1000)); }
  ins() { printf ' 1:\t%s\n' "$@"; }                 # one instruction per argument
  to() { printf ' 1:\t%s\t0x1 <%s>\n' "$1" "$2"; }   # a direct call or branch to a function
  reloc() { # <slot> <target>: a RELATIVE record; REL targets (arm, i686) keep the addend in the slot
    local v=$(($2 | ($([ "$arch" = arm ] && echo 1 || echo 0))))   # bit 0: a Thumb function
    case $arch in
      arm | i686) printf '%08x %s           *ABS*\n' "$1" "$rt" >>"$rel"
        printf ' %x %02x%02x%02x%02x                             ....\n' "$1" $((v & 255)) $((v >> 8 & 255)) $((v >> 16 & 255)) $((v >> 24 & 255)) >>"$cont" ;;
      *) printf '%016x %s *ABS*+0x%x\n' "$1" "$rt" "$2" >>"$rel" ;;
    esac
  }
  : >"$rel"; echo "Contents of section .data.rel.ro:" >"$cont"
  reloc $((0x8ff000)) $((0x5000))     # d's GOT slot
  { fn a 800; to "$call" b; if [ "$arch" = arm ]; then to bl __ThumbV7PILongThunk_memcpy; else to "$call" memcpy@plt; fi
    fn b 1000; case $inj in "" | noframe) ;; *) while IFS= read -r l; do ins "$l"; done <<<"$inj" ;; esac
    [ -z "${extra:-}" ] || printf '%s\n' "$extra"
    fn c 1400; fn d 100 $((0x5000))
    hdr $((0x6000)) memcpy@plt; ins "$plt"
    [ "$arch" = arm ] && { hdr $((0x6100)) __ThumbV7PILongThunk_memcpy; ins $'bx\tr12'; }
    hdr $((0x7000)) "$wipe"; ins ret
    hdr $((0x8000)) other; ins ret
    for p in 44 65 87; do
      for r in "polyjose::jwk::akp::signed::<ml_dsa::MlDsa$p, polyjose::rng::CryptoRngAdapter>" \
        "polyjose::jwk::akp::encoded::<ml_dsa::MlDsa$p>" \
        "polyjose::jwk::cloned::<ml_dsa::signing::ExpandedSigningKey<ml_dsa::MlDsa$p>>" \
        "polyjose::jwk::in_own_frame::<core::option::Option<alloc::boxed::Box<ml_dsa::signing::ExpandedSigningKey<ml_dsa::MlDsa$p>>>, x>"; do
        [ "$r" = "$skip" ] && continue
        k=$((k + 1)) root=$at slot=$(printf '0x%x' $((0x900000 + 8 * k)))
        if [ "$inj" = noframe ]; then hdr "$at" "$r"; ins nop; at=$((at + 0x1000)); else fn "$r" ff0; fi
        case $r in *signed*) [ -z "${rinj:-}" ] || while IFS= read -r l; do ins "$l"; done <<<"$rinj" ;; esac
        to "$call" a; to "$call" c
        hdr "$at" "caller $p ${r%%::<*}"; at=$((at + 0x1000))
        case $follow in
          tail) ins $'stp\tx29, x30, [sp, #-0x20]!'; to bl "$r"; ins $'ldp\tx29, x30, [sp], #0x20'; to b "$wipe" ;;
          gotreg) ins $'mov\tr14, qword ptr [rip + 0x10] # '"$slot" $'call\tr14'; to call "$wipe" ;;
          gotleak) to call "$r"; to call "$wipe"; ins $'mov\trax, qword ptr [rip + 0x10] # '"$slot" $'mov\tqword ptr [rdi], rax' ;;
          branch) to "$tail" "$r" ;;
          condcall) to bl "$r"; to bl "$wipe"; to blne "$r"; to bl other ;;
          other) to "$call" "$r"; to "$call" other ;;
          *) to "$call" "$r"; to "$call" "$wipe" ;;
        esac
        case $follow in gotreg | gotleak | slot) reloc "$slot" "$root" ;; esac
      done
    done; } >"$dir/lib.$arch.s"
  mv "$rel" "$dir/lib.$arch.rel"
  case $arch in arm | i686) [ -n "${nocont:-}" ] || mv "$cont" "$dir/lib.$arch.contents" ;; esac
  rm -f "$cont"
}
for kib in 16 12; do
  for c in SIGN_ CLONE_ ""; do for p in 44 65 87; do echo "    pub(super) const ${c}ML_DSA_$p: usize = pick(999, $kib);"; done; done >"$work/akp-$kib.rs"
done
kib=16
# 1-5: depth, rows, the wipe that follows
dump aarch64 "$work/a64" 2048; check "aarch64 deepest path, pass" 0 "$work/a64" "signed +ML-DSA-44 +depth +10272 +wipe +16384 +effective +16384 +62.7%" "^OK"
[ "$("$script" --dumps "$work/a64" "$work/akp-16.rs" | grep -c ' depth ')" -eq 12 ] || { echo "FAIL: not 12 rows"; failed=1; }
dump x86_64 "$work/x64" 2048; check "x86_64 deepest path, pass" 0 "$work/x64" "in_own_frame +ML-DSA-87 +depth +10248 " "^OK"
dump i686 "$work/x86" 2048; check "i686 deepest path, pass" 0 "$work/x86" "cloned +ML-DSA-65 +depth +10236 " "^OK"
dump arm "$work/arm" 2048; check "arm deepest path (through a thunk to a PLT stub), pass" 0 "$work/arm" "encoded +ML-DSA-44 +depth +10272 " "^OK"
dump aarch64 "$work/tail" 2048 "" tail; check "tail branch subtracts the caller's frame" 0 "$work/tail" "effective +16352 "
kib=12
dump aarch64 "$work/over" 1536; check "over 75% fails" 1 "$work/over" "FAIL .*signed +ML-DSA-44.*83\.6% of the effective wipe 12288, over 75%"
kib=16
dump aarch64 "$work/miss" 2048 "polyjose::jwk::akp::encoded::<ml_dsa::MlDsa65>"; check "missing root fails" 1 "$work/miss" "FAIL .*encoded +ML-DSA-65: 0 functions match"
dump aarch64 "$work/nowipe" 2048 "" other; check "no wipe after the root fails" 1 "$work/nowipe" "not followed by wipe_stack \(next: other\)"
# 6: fail closed
dump aarch64 "$work/ind" 2048 "" wipe $'blr\tx8'; check "indirect call fails closed" 1 "$work/ind" "FAIL .*b: indirect call: blr x8"
dump x86_64 "$work/ind64" 2048 "" wipe $'call\trax'; check "indirect call fails closed (x86_64)" 1 "$work/ind64" "FAIL .*b: indirect call: call rax"
dump aarch64 "$work/br" 2048 "" wipe $'br\tx8'; check "indirect jump fails closed (aarch64 br)" 1 "$work/br" "FAIL .*b: indirect jump: br x8"
dump x86_64 "$work/jmp64" 2048 "" wipe $'jmp\tqword ptr [rax + 0x18]'; check "indirect jump fails closed (x86_64)" 1 "$work/jmp64" "FAIL .*b: indirect jump: jmp qword ptr \[rax \+ 0x18\]"
dump x86_64 "$work/alias" 2048 "" wipe $'mov\trax, qword ptr [rip + 0x10] # 0x8ff000\nxor\teax, eax\njmp\trax'
check "a GOT-loaded register overwritten through eax fails closed (x86_64)" 1 "$work/alias" "FAIL .*b: indirect jump: jmp rax"
dump i686 "$work/jmp32" 2048 "" wipe $'jmp\teax'; check "indirect jump fails closed (i686)" 1 "$work/jmp32" "FAIL .*b: indirect jump: jmp eax"
dump arm "$work/ldrpc" 2048 "" wipe $'ldr\tpc, [r0, #0x4]'; check "indirect jump fails closed (arm ldr pc)" 1 "$work/ldrpc" "FAIL .*b: indirect jump: ldr pc, \[r0, #0x4\]"
dump aarch64 "$work/unres" 2048 "" wipe $'bl\t0x1 <nowhere>'; check "unresolved callee fails closed" 1 "$work/unres" "FAIL .*b: unresolved callee nowhere"
dump arm "$work/thunk" 2048 "" wipe $'bl\t0x1 <__ThumbV7PILongThunk_nowhere>'; check "thunk to an unknown function fails closed (arm)" 1 "$work/thunk" "FAIL .*b: unresolved callee __ThumbV7PILongThunk_nowhere"
dump x86_64 "$work/mid" 2048 "" wipe $'call\t0xdead0000 <c+0x4>'; check "branch target inside no function fails closed (x86_64)" 1 "$work/mid" "FAIL .*b: unresolved branch target: call 0xdead0000 <c\+0x4>"
dump aarch64 "$work/dyn" 2048 "" wipe $'sub\tsp, sp, x8'; check "dynamic stack adjustment fails closed" 1 "$work/dyn" "FAIL .*b: dynamic sub sp: sp, sp, x8"
dump aarch64 "$work/noframe" 2048 "" wipe noframe; check "a root with an empty frame fails" 1 "$work/noframe" "FAIL .*the root's frame reads as empty"
# 7: followed transfers
dump aarch64 "$work/cond" 2048 "" wipe $'cbz\tx0, 0x1 <d>'; check "conditional branch to a function is followed" 0 "$work/cond" "signed +ML-DSA-44 +depth +10544 " "^OK"
dump aarch64 "$work/table" 2048 "" wipe $'adr\tx10, 0x1 <b+0x20>\nldrb\tw11, [x9, x8]\nadd\tx10, x10, x11, lsl #2\nbr\tx10'
check "aarch64 jump table is not an indirect jump" 0 "$work/table" "^OK"
dump x86_64 "$work/gotjmp" 2048 "" wipe $'mov\tr14, qword ptr [rip + 0x10] # 0x8ff000\nmov\trax, r14\npop\tr14\njmp\trax'
check "x86_64 tail jump through a GOT-loaded register is followed" 0 "$work/gotjmp" "encoded +ML-DSA-87 +depth +10512 " "^OK"
# 8: root call sites
dump x86_64 "$work/gotreg" 2048 "" gotreg; check "root called through a GOT-loaded register, pass (x86_64)" 0 "$work/gotreg" "signed +ML-DSA-44 +depth +10248 " "^OK"
dump x86_64 "$work/gotregow" 1024 "" gotreg; check "that call site's wipe is checked (x86_64)" 1 "$work/gotregow" "FAIL .*wipe_stack::<1024> in caller 44 .* is 8192 bytes, akp.rs says 16384"
dump x86_64 "$work/gotleak" 2048 "" gotleak; check "root's GOT slot read and not called fails (x86_64)" 1 "$work/gotleak" "FAIL .*caller 44 .* reads the root's address from 0x900008 and does not call it"
dump aarch64 "$work/slot" 2048 "" slot; check "root's address in a relocated slot fails (aarch64)" 1 "$work/slot" "FAIL .*the root's address is in the relocated slot 0x900008; calls through it are not followed on aarch64"
dump aarch64 "$work/branch" 2048 "" branch; check "root reached by a branch fails" 1 "$work/branch" "FAIL .*reaches the root by a branch, not a call"
# 8 (REL) and 9
dump arm "$work/armslot" 2048 "" slot; check "root's address in a REL slot fails (arm, Thumb bit)" 1 "$work/armslot" "FAIL .*the root's address is in the relocated slot 0x900008; calls through it are not followed on arm"
dump i686 "$work/x86slot" 2048 "" slot; check "root's address in a REL slot fails (i686)" 1 "$work/x86slot" "FAIL .*the root's address is in the relocated slot 0x900008; calls through it are not followed on i686"
nocont=1 dump arm "$work/nocont" 2048 "" slot; check "REL slots with no section contents fail closed" 1 "$work/nocont" "FAIL lib: 13 relocated slots have no addend and no section contents"
dump arm "$work/condcall" 2048 "" condcall; check "arm conditional call to the root is a call site" 1 "$work/condcall" "FAIL .*the call in caller 44 .* is not followed by wipe_stack \(next: other\)"
extra=$'0000000000005400 <deep>:\n 1:\tpush\t{r4, lr}\n 1:\tsub\tsp, #0x3000' dump arm "$work/blne" 2048 "" wipe $'blne\t0x1 <deep>'
check "arm conditional call to a deep callee is counted" 1 "$work/blne" "FAIL .*signed +ML-DSA-44.*over 75%"
dump arm "$work/nosym" 2048 "" wipe $'bl\t0x1234'; check "arm call with no symbol fails closed" 1 "$work/nosym" "FAIL .*b: call with no symbol: bl 0x1234"
dump arm "$work/bne" 2048 "" wipe $'bne\t0xdead0000 <c+0x4>'; check "arm conditional branch into another function fails closed" 1 "$work/bne" "FAIL .*b: unresolved branch target: bne 0xdead0000 <c\+0x4>"
extra=$' 5900:\tbmi\t0x58ac <c+0x2>\n 5902:\tbmi\t0x58ae <c+0x4>' dump arm "$work/pad" 2048; check "arm lld padding after a function passes" 0 "$work/pad" "^OK"
extra=$'0000000000005800 <b>:\n 1:\tjmp\tr14' dump x86_64 "$work/dup" 2048 "" wipe $'mov\tr14, qword ptr [rip + 0x10] # 0x8ff000'
check "x86_64 register state does not carry into a second function of the same name" 1 "$work/dup" "FAIL .*b: indirect jump: jmp r14"
extra=$'0000000000005800 <memcpy>:\n 1:\tstp\tx29, x30, [sp, #-0x10]!\n 1:\tsub\tsp, sp, #0x3000' dump aarch64 "$work/localplt" 2048
check "a PLT stub of a locally defined function is followed" 1 "$work/localplt" "FAIL .*signed +ML-DSA-44.*over 75%"
rinj=$'br\tx8' dump aarch64 "$work/okjump" 2048; check "INDIRECT_OK does not waive an indirect jump" 1 "$work/okjump" "FAIL .*signed::<ml_dsa::MlDsa44.*: indirect jump: br x8"
completed=1; exit "$failed"
