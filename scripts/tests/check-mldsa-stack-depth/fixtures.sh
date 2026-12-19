#!/usr/bin/env bash
# Self-test of scripts/check-mldsa-stack-depth.sh on synthetic llvm-objdump excerpts (no build),
# through its --dumps mode. Every root has the call tree root (4080) -> a (2048) -> b (4096), and
# root -> c (5120), each frame plus a 16-byte frame record (aarch64) or an 8-byte push (x86_64):
# the deepest path is 10272 bytes on aarch64 and 10248 on x86_64. Each wipe is 16 KiB (62.7%).
#   1. aarch64 and x86_64 (Intel syntax) pass, aarch64 printing 12 rows;
#   2. the tail branch to the wipe after the caller's 32-byte epilogue gives effective 16352;
#   3. 12 KiB wipes (83.6%) fail, naming the root;
#   4. a missing root (encoded, ML-DSA-65) fails;
#   5. a root call followed by another call instead of wipe_stack fails;
#   6. fail closed: an indirect call or a dynamic stack adjustment in a callee, and a root whose
#      frame reads as empty, each fail (the callee "b" of every root gets the injected line).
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
# dump <arch> <dir> <wipe words> [skip-root] [follow] [inject]: writes <dir>/lib.<arch>.s; inject is
# an instruction added to callee b, or "noframe" for roots with no prologue
dump() {
  local arch=$1 f=$2/lib.$1.s words=$3 skip=${4:-} follow=${5:-wipe} inj=${6:-} p r name
  mkdir -p "$2"
  if [ "$arch" = aarch64 ]; then pro=$'\tstp\tx29, x30, [sp, #-0x10]!' sub=$'\tsub\tsp, sp, #' call=$'\tbl\t0x1 ' tail=$'\tb\t0x1 '
  else pro=$'\tpush\trbp' sub=$'\tsub\trsp, 0x' call=$'\tcall\t0x1 ' tail=$'\tjmp\t0x1 '; fi
  fn() { printf '%016x <%s>:\n 1:\t%s\n 1:\t%s%s\n' "$RANDOM$RANDOM" "$1" "$pro" "$sub" "$2"; }
  { [ "$arch" = aarch64 ] && hex=0x || hex=
    fn a "${hex}800"; printf ' 1:%s<b>\n' "$call"; fn b "${hex}1000"; case $inj in "" | noframe) ;; *) printf ' 1:\t%s\n' "$inj" ;; esac; fn c "${hex}1400"
    printf '%016x <polyjose::jwk::wipe_stack::<%s>>:\n 1:\tret\n' 1 "$words"
    printf '%016x <other>:\n 1:\tret\n' 2
    for p in 44 65 87; do
      for r in "polyjose::jwk::akp::signed::<ml_dsa::MlDsa$p, polyjose::rng::CryptoRngAdapter>" \
        "polyjose::jwk::akp::encoded::<ml_dsa::MlDsa$p>" \
        "polyjose::jwk::cloned::<ml_dsa::signing::ExpandedSigningKey<ml_dsa::MlDsa$p>>" \
        "polyjose::jwk::in_own_frame::<core::option::Option<alloc::boxed::Box<ml_dsa::signing::ExpandedSigningKey<ml_dsa::MlDsa$p>>>, x>"; do
        [ "$r" = "$skip" ] && continue
        if [ "$inj" = noframe ]; then printf '%016x <%s>:\n 1:\tnop\n' "$RANDOM$RANDOM" "$r"; else fn "$r" "$(printf '%s%x' "$hex" 4080)"; fi
        printf ' 1:%s<a>\n 1:%s<c>\n' "$call" "$call"
        name="caller $p ${r%%::<*}"
        if [ "$follow" = tail ] && [ "$arch" = aarch64 ]; then
          printf '%016x <%s>:\n 1:\tstp\tx29, x30, [sp, #-0x20]!\n 1:%s<%s>\n 1:\tldp\tx29, x30, [sp], #0x20\n 1:%s<polyjose::jwk::wipe_stack::<%s>>\n' \
            "$RANDOM$RANDOM" "$name" "$call" "$r" "$tail" "$words"
        else
          printf '%016x <%s>:\n 1:%s<%s>\n 1:%s<%s>\n' "$RANDOM$RANDOM" "$name" "$call" "$r" "$call" \
            "$([ "$follow" = other ] && echo other || echo "polyjose::jwk::wipe_stack::<$words>")"
        fi
      done
    done; } >"$f"
}
for kib in 16 12; do
  for c in SIGN_ CLONE_ ""; do for p in 44 65 87; do echo "    pub(super) const ${c}ML_DSA_$p: usize = pick(999, $kib);"; done; done >"$work/akp-$kib.rs"
done
kib=16
dump aarch64 "$work/a64" 2048; check "aarch64 deepest path, pass" 0 "$work/a64" "signed +ML-DSA-44 +depth +10272 +wipe +16384 +effective +16384 +62.7%" "^OK"
[ "$("$script" --dumps "$work/a64" "$work/akp-16.rs" | grep -c ' depth ')" -eq 12 ] || { echo "FAIL: not 12 rows"; failed=1; }
dump x86_64 "$work/x64" 2048; check "x86_64 deepest path, pass" 0 "$work/x64" "in_own_frame +ML-DSA-87 +depth +10248 " "^OK"
dump aarch64 "$work/tail" 2048 "" tail; check "tail branch subtracts the caller's frame" 0 "$work/tail" "effective +16352 "
kib=12
dump aarch64 "$work/over" 1536; check "over 75% fails" 1 "$work/over" "FAIL .*signed +ML-DSA-44.*83\.6% of the effective wipe 12288, over 75%"
kib=16
dump aarch64 "$work/miss" 2048 "polyjose::jwk::akp::encoded::<ml_dsa::MlDsa65>"; check "missing root fails" 1 "$work/miss" "FAIL .*encoded +ML-DSA-65: 0 functions match"
dump aarch64 "$work/nowipe" 2048 "" other; check "no wipe after the root fails" 1 "$work/nowipe" "not followed by wipe_stack \(next: other\)"
dump aarch64 "$work/ind" 2048 "" wipe $'blr\tx8'; check "indirect call fails closed" 1 "$work/ind" "FAIL .*b: indirect call: blr x8"
dump x86_64 "$work/ind64" 2048 "" wipe $'call\trax'; check "indirect call fails closed (x86_64)" 1 "$work/ind64" "FAIL .*b: indirect call: call rax"
dump aarch64 "$work/dyn" 2048 "" wipe $'sub\tsp, sp, x8'; check "dynamic stack adjustment fails closed" 1 "$work/dyn" "FAIL .*b: dynamic sub sp: sp, sp, x8"
dump aarch64 "$work/noframe" 2048 "" wipe noframe; check "a root with an empty frame fails" 1 "$work/noframe" "FAIL .*the root's frame reads as empty"
completed=1; exit "$failed"
