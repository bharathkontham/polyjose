#!/usr/bin/env bash
# Negative tests of the js mode of scripts/check-binding-api.sh (feature 0013 T13; ADR 0030 §2,
# §8; ADR 0047): the names in the tsc-generated declarations of bindings/ts-common must equal the
# inventory, so an extra or renamed operation, record or field in the TypeScript sources fails
# with exactly that difference; a tsc error fails; without node, npm or the sources the mode is
# SKIPPED, never passed.
#
# Each case builds the copy's declarations with the real tsc (lib.sh). Without node and npm on
# PATH only the SKIPPED cases run.
#
# Usage: scripts/tests/check-binding-api/js.sh (under /bin/bash 3.2 and bash 5).
set -euo pipefail
export LC_ALL=C
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

api=bindings/ts-common/src/api.ts
types=bindings/ts-common/src/types.ts

# facade_only: removes the facade's tests and conformance runner from the copy. A case whose change
# they would no longer compile against (a rename, a required flag) stands for a change made
# consistently everywhere, so tsc passes and only the name check can catch it.
facade_only() { rm -rf "${case_dir:?}/bindings/ts-common/test" "${case_dir:?}/bindings/ts-common/conformance"; }

# --- Missing inputs ----------------------------------------------------------------------------------

# A PATH with only the tools the main script needs, so node and npm are missing.
nonode=$scratch/bin-nonode
mkdir -p "$nonode" || lib_die "could not create $nonode"
for tool in awk cat cmp comm cp dirname grep mkdir mktemp rm sed sort tr uniq; do
  path=$(command -v "$tool") || lib_die "$tool not found on PATH"
  ln -s "$path" "$nonode/$tool" || lib_die "could not link $tool"
done

new_case no-node
rc=0
(cd "$case_dir" && PATH=$nonode "$BASH" scripts/check-binding-api.sh js) </dev/null >"$scratch/out" 2>&1 || rc=$?
check_last_line "without node the js mode is SKIPPED with the reason" 0 'SKIPPED (js: node missing)'
check_absent "a skipped js mode is not reported as passing" 'PASS'

new_case no-sources
rm -rf "${case_dir:?}/bindings/ts-common"
run_check js
check_last_line "without bindings/ts-common the js mode is SKIPPED with the reason" 0 \
  'SKIPPED (js: bindings/ts-common/package.json missing)'

if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  echo "note: node or npm missing; the cases that build the declarations did not run"
  finish
  exit
fi

# --- The real sources pass ---------------------------------------------------------------------------

# The counts are the inventory's operations, records and fields and the core's codes (lib.sh), so
# the case does not change when the API grows.
n_codes=$(core_codes | awk 'END { print NR }')
# The key object classes (ADR 0075 §1) add the objects part of the summary.
n_objects=$(inventory_count object js)
n_members=$(inventory_count member js)
objects_part=""
[ "$n_objects" -eq 0 ] || objects_part=", $n_objects objects, $n_members members"
new_case pass
use_js_modules
run_check js
check_last_line "the facade's declarations match the inventory" 0 \
  "check-binding-api: js: PASS ($(inventory_count op js) operations, $(inventory_count record js) records, $(inventory_count field js) fields, $n_codes codes$objects_part)"
dist_ok=1
[ ! -e "$case_dir/bindings/ts-common/dist" ] || dist_ok=0
report "the declarations are built in the mode's scratch directory, not bindings/ts-common/dist" "$dist_ok" \
  "the check wrote bindings/ts-common/dist"

# --- Operations --------------------------------------------------------------------------------------

new_case extra-op
use_js_modules
edit $api '  jwkToDer(jwk: Jwk, format: KeyFormat): Promise<Uint8Array>;' \
  '  jwkToDer(jwk: Jwk, format: KeyFormat): Promise<Uint8Array>;
  jwkPeek?(jwk: Jwk): Promise<string>;'
run_check js
check_diffs "an extra PolyjoseApi member fails" 'extra in js (not in the inventory): op jwkPeek'

# ADR 0071 §5: the platform-key operations are Kotlin and Swift only (`only surface kotlin swift`).
new_case platform-key-op
use_js_modules
edit $api '  jwkToDer(jwk: Jwk, format: KeyFormat): Promise<Uint8Array>;' \
  '  jwkToDer(jwk: Jwk, format: KeyFormat): Promise<Uint8Array>;
  jwsSignCompactWithPlatformKey?(payload: Uint8Array): Promise<string>;'
run_check js
check_diffs "a facade member named like a Kotlin/Swift-only platform-key operation fails" \
  'extra in js (not in the inventory): op jwsSignCompactWithPlatformKey'

new_case renamed-op
use_js_modules
# The interface member and createApi's implementation (facade_only). Each edit matches the
# member's name and the token after it at its indent, not its parameters or body, so a change to
# the signature or to how createApi implements it does not break the case.
edit $api '  jwtVerifyWithJwks(' '  jwtVerifyJwks('
edit $api '    jwtVerifyWithJwks:' '    jwtVerifyJwks:'
facade_only
run_check js
check_diffs "a renamed operation fails as missing and extra" \
  'missing from js (in the inventory): op jwtVerifyWithJwks' \
  'extra in js (not in the inventory): op jwtVerifyJwks'

# --- Classes: the key objects (ADR 0075 §1) --------------------------------------------

# A facade class with a private field, a private constructor, a static factory, a method, a
# property and a symbol-keyed accessor: the private parts and the symbol member are host idiom.
probe_class='
/** A test class. */
export class Probe {
  #inner = 0;
  readonly label: string = "probe";
  private constructor() {}
  static async make(): Promise<Probe> {
    return new Probe();
  }
  peek(): number {
    return this.#inner;
  }
  get [Symbol.toStringTag](): string {
    return "Probe";
  }
}'

new_case extra-class
use_js_modules
append $api "$probe_class"
run_check js
check_diffs "an extra facade class fails as an object with its public members" \
  'extra in js (not in the inventory): object Probe' \
  'extra in js (not in the inventory): member Probe.label' \
  'extra in js (not in the inventory): member Probe.make' \
  'extra in js (not in the inventory): member Probe.peek'

new_case listed-class
use_js_modules
append $api "$probe_class"
append bindings/api-inventory.txt '
object Probe only js
  member make
  member label
  member peek'
run_check js
check "a class listed for js, with exactly its public members, passes" 0 \
  "^check-binding-api: js: PASS \\(.*, $((n_objects + 1)) objects, $((n_members + 3)) members\\)\$"

new_case listed-class-missing-member
use_js_modules
append $api "$probe_class"
append bindings/api-inventory.txt '
object Probe only js
  member make
  member label
  member peek
  member dispose'
run_check js
check_diffs "a listed member the class lacks fails" 'missing from js (in the inventory): member Probe.dispose'

new_case api-member-class
use_js_modules
append $api "$probe_class"
append bindings/api-inventory.txt '
object Probe only js
  member make
  member label
  member peek'
edit $api '  jwkToDer(jwk: Jwk, format: KeyFormat): Promise<Uint8Array>;' \
  '  jwkToDer(jwk: Jwk, format: KeyFormat): Promise<Uint8Array>;
  Probe?: typeof Probe;'
run_check js
check "a PolyjoseApi member named as a declared class is its export, not an operation" 0 '^check-binding-api: js: PASS '

new_case api-member-upper-not-class
use_js_modules
edit $api '  jwkToDer(jwk: Jwk, format: KeyFormat): Promise<Uint8Array>;' \
  '  jwkToDer(jwk: Jwk, format: KeyFormat): Promise<Uint8Array>;
  Peek?: string;'
run_check js
check "an UpperCamel PolyjoseApi member that is no class fails" 1 \
  'PolyjoseApi member Peek is neither an operation \(camelCase\) nor a declared class' '^check-binding-api: js: FAIL$'

# --- Records and fields ------------------------------------------------------------------------------

new_case renamed-field
use_js_modules
edit $types '  keyUse?: string | undefined;' '  keyUsage?: string | undefined;'
# The conformance runner and the tests set keyUse, so they would fail tsc first (facade_only).
facade_only
run_check js
check_diffs "a renamed record field fails as missing and extra" \
  'missing from js (in the inventory): field JwkSelector.keyUse?' \
  'extra in js (not in the inventory): field JwkSelector.keyUsage?'

new_case required-to-optional
use_js_modules
edit $types '  signatureIndex: number;' '  signatureIndex?: number;'
run_check js
check_diffs "a required field made optional fails" \
  'missing from js (in the inventory): field JwsVerified.signatureIndex' \
  'extra in js (not in the inventory): field JwsVerified.signatureIndex?'

new_case flag-required
use_js_modules
edit $types '  compress?: boolean | undefined;' '  compress: boolean;'
facade_only
run_check js
check_diffs "a flag must be optional in TypeScript (absent is false)" \
  'missing from js (in the inventory): field JweEncryptOptions.compress?' \
  'extra in js (not in the inventory): field JweEncryptOptions.compress'

new_case extra-record
use_js_modules
append $types '
/** Not in the inventory. */
export interface JwsPeeked {
  alg: string;
  kid?: string;
}'
run_check js
check_diffs "an extra exported interface fails with its fields" \
  'extra in js (not in the inventory): record JwsPeeked' \
  'extra in js (not in the inventory): field JwsPeeked.alg' \
  'extra in js (not in the inventory): field JwsPeeked.kid?'

new_case extra-api-interface
use_js_modules
edit $api 'export interface PolyjoseApi {' '/** Not in the inventory. */
export interface InitOptions {
  wasmUrl?: string;
}

export interface PolyjoseApi {'
run_check js
check_diffs "an interface exported from api.ts counts as a record too" \
  'extra in js (not in the inventory): record InitOptions' \
  'extra in js (not in the inventory): field InitOptions.wasmUrl?'

# --- Build and declaration failures ------------------------------------------------------------------

new_case tsc-error
use_js_modules
edit $types '  alg: string;
  payload: Uint8Array;' '  alg: string;
  payload: Uint8Array;
  broken: NoSuchType;'
run_check js
check "a TypeScript error fails the mode" 1 'error TS' '^check-binding-api: js: tsc failed in bindings/ts-common$' '^check-binding-api: js: FAIL$'

new_case no-reexport
use_js_modules
edit $api 'export type * from "./types.js";' ''
facade_only
run_check js
check "api.ts must re-export the records" 1 'does not re-export the records' '^check-binding-api: js: FAIL$'

finish
