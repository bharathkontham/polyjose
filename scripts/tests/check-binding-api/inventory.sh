#!/usr/bin/env bash
# Negative tests of the inventory checks of scripts/check-binding-api.sh (feature 0013 T13; ADR 0030
# §5, §8): bindings/api-inventory.txt must parse, and its code list must equal polyjose::Error::CODES
# in crates/polyjose/src/error.rs, same codes and same order. Both checks run before any mode.
#
# Usage: scripts/tests/check-binding-api/inventory.sh (under /bin/bash 3.2 and bash 5).
set -euo pipefail
export LC_ALL=C
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"

inv=bindings/api-inventory.txt
err=crates/polyjose/src/error.rs

# --- Error codes against the core --------------------------------------------------------------------

new_case codes-pass
run_check surface
check "the inventory's codes equal Error::CODES" 0 '^check-binding-api: surface: PASS '
check_absent "no inventory failure" 'inventory: FAIL'

new_case codes-order
edit $inv 'code TokenExpired
code TokenNotYetValid' 'code TokenNotYetValid
code TokenExpired'
run_check surface
check "codes in another order fail (the order is the core's)" 1 \
  "the inventory's error codes differ from polyjose::Error::CODES" '^check-binding-api: inventory: FAIL$'
check_absent "no mode runs after an inventory failure" 'surface: (PASS|FAIL)'

# The core's last two codes (lib.sh), so a code the core adds does not change these cases.
last_code=$(core_codes | tail -n 1)
prev_code=$(core_codes | awk '{ p = l; l = $0 } END { print p }')

new_case codes-missing-last
edit $inv "code $last_code
" ''
run_check surface
check "an inventory without the core's last code fails" 1 \
  "the inventory's error codes differ" "^  core: .* $prev_code $last_code \$"

new_case core-new-code
edit $err "        \"$last_code\",
    ];" "        \"$last_code\",
        \"TokenReplayed\",
    ];"
run_check surface
check "a code added to the core but not to the inventory fails" 1 \
  "the inventory's error codes differ" "^  core: .* $last_code TokenReplayed \$"

new_case core-no-codes
edit $err 'pub const CODES: &' 'pub const ALL_CODES: &'
run_check surface
check "an error.rs without the CODES block fails" 1 'no Error::CODES block' '^check-binding-api: inventory: FAIL$'

# --- The inventory's format --------------------------------------------------------------------------

new_case unknown-keyword
edit $inv 'op version' 'operation version'
run_check surface
check "an unknown keyword fails with its line number" 1 \
  '^  bindings/api-inventory\.txt:[0-9]+: unknown entry \(op, record, field, interface, method, enum, case, object, member or code\): operation version$' \
  'is malformed'

new_case bad-op-name
edit $inv 'op version' 'op Version'
run_check surface
check "an operation not in camelCase fails" 1 'op needs a camelCase name: op Version'

new_case snake-field
edit $inv '  field keyUse?' '  field key_use?'
run_check surface
check "a snake_case field fails" 1 'field needs a camelCase name, then \? or = false: field key_use\?'

new_case flag-true
edit $inv '  field detached = false' '  field detached = true'
run_check surface
check "a flag other than = false fails" 1 'field needs a camelCase name, then \? or = false: field detached = true'

new_case field-outside-record
edit $inv 'op version' 'field version
op version'
run_check surface
check "a field before any record fails" 1 'field outside a record: field version'

new_case duplicate-op
edit $inv 'op jwkToDer' 'op jwkToDer
op jwkToDer'
run_check surface
check "a duplicate operation fails" 1 'duplicate entry: op jwkToDer'

new_case duplicate-field
edit $inv '  field keyUse?' '  field keyUse?
  field keyUse'
run_check surface
check "a field listed twice (even with another marker) fails" 1 'duplicate entry: field JwkSelector\.keyUse'

new_case comments-and-layout
edit $inv 'op version' '   # an indented comment

	op version   '
run_check surface
check "comments, blank lines and surrounding whitespace are layout only" 0 '^check-binding-api: surface: PASS '

new_case no-inventory
rm "$case_dir/$inv"
run_check surface
check "a missing inventory fails, it never skips" 1 'bindings/api-inventory\.txt missing' 'inventory: FAIL'

# --- `only`, interfaces and enums (feature 0025 T02; ADR 0071 §5) -----------------------------------

new_case only-unknown-mode
edit $inv 'op jwsSignCompactWithPlatformKey only surface kotlin swift' 'op jwsSignCompactWithPlatformKey only surface kotlin swfit'
run_check surface
check "only naming a mode that does not exist fails" 1 'only names swfit, which is not a mode' '^check-binding-api: inventory: FAIL$'

new_case only-on-a-member
edit $inv '  method sign' '  method sign only kotlin'
run_check surface
check "a method cannot carry its own only marker" 1 \
  'api-inventory\.txt:[0-9]+: method entries cannot be marked only' '^check-binding-api: inventory: FAIL$'

new_case only-empty
edit $inv 'op jwtSignWithPlatformKey only surface kotlin swift' 'op jwtSignWithPlatformKey only'
run_check surface
check "only with no mode fails" 1 'api-inventory\.txt:[0-9]+: only needs at least one mode' '^check-binding-api: inventory: FAIL$'

new_case method-outside-interface
edit $inv '  case NotFound' '  method notFound'
run_check surface
check "a method outside an interface fails" 1 'api-inventory\.txt:[0-9]+: method outside an interface' '^check-binding-api: inventory: FAIL$'

# --- Objects and members (ADR 0075 §1) -------------------------------------------------

new_case member-outside-object
edit $inv '  case NotFound' '  member notFound'
run_check surface
check "a member outside an object fails" 1 'api-inventory\.txt:[0-9]+: member outside an object' '^check-binding-api: inventory: FAIL$'

new_case object-name
edit $inv 'object KeySet only surface' 'object keySet only surface'
run_check surface
check "an object not in UpperCamel fails" 1 'object needs an UpperCamel name: object keySet only surface'

new_case member-name
edit $inv '  member isPrivate
' '  member is_private
'
run_check surface
check "a member not in camelCase fails" 1 'member needs a camelCase name: member is_private'

new_case member-only-outside-object-modes
# Key is `only surface js kotlin swift` (ADR 0075 §1): wasm is not one of its modes. (The newline
# keeps the match to Key's own member, not KeyHandle's `member isPrivate only kotlin`.)
edit $inv '  member isPrivate
' '  member isPrivate only wasm
'
run_check surface
check "a member marked for a mode its object is not marked for fails" 1 \
  'api-inventory\.txt:[0-9]+: member only names wasm, which its object is not marked for' '^check-binding-api: inventory: FAIL$'

new_case member-only-narrows
# The inventory's own Key and KeySet: `member fromJwk only js`, `member dispose only js`, ... on an
# object marked `only surface js`.
grep -q '^  member dispose only js$' $inv || { echo "ERROR: the inventory has no js-only member"; exit 2; }
run_check surface
check "a member marked for one of its object's modes is left out of the others" 0 '^check-binding-api: surface: PASS '

finish
