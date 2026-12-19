/**
 * Input and output normalisation of the facade: idiom only (ADR 0030 §1 host facade row, §2;
 * ADR 0031 §1). No policy, no defaults, no JOSE validation: the core decides all of that.
 *
 * Every failure here is a host `TypeError`, never a `PolyjoseError` (ADR 0030 E2: host type
 * errors stay outside the code contract). A message names the argument and the expected type,
 * never the value, which may be key material (ADR 0030 §5, "no input in errors").
 */

import type { JsonObject } from "./types.js";

/** `null` and `undefined` both mean "absent" (napi throws on `null`, research §3). */
export function isAbsent(v: unknown): v is null | undefined {
  return v === undefined || v === null;
}

function fail(at: string, expected: string): TypeError {
  return new TypeError(`polyjose: ${at} must be ${expected}`);
}

/**
 * `%TypedArray%.prototype[Symbol.toStringTag]` reads the internal [[TypedArrayName]] slot, so
 * it can't be spoofed by an object's own `Symbol.toStringTag`, and it works across realms.
 */
const typedArrayName = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype) as object, Symbol.toStringTag)?.get;

/** A `Uint8Array`, including a Node `Buffer` (a subclass). */
export function isUint8Array(v: unknown): v is Uint8Array {
  return ArrayBuffer.isView(v) && typedArrayName?.call(v) === "Uint8Array";
}

/** An object literal (or `Object.create(null)`), not an array or class instance. */
export function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto: unknown = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

export function str(v: unknown, at: string): string {
  if (typeof v !== "string") throw fail(at, "a string");
  return v;
}

export function optStr(v: unknown, at: string): string | undefined {
  return isAbsent(v) ? undefined : str(v, at);
}

/**
 * A byte input, as a fresh copy (ADR 0030 §7; 0013 B06). The facade calls this synchronously,
 * when the operation is called and before it awaits the backend's lazy `ready()` (ADR 0031 §3),
 * so a caller that reuses its array after starting a call can't change what is signed or
 * encrypted. The copy is a plain `Uint8Array` holding exactly the view's bytes (a `Buffer` or a
 * subarray shares no memory with it) and is pushed onto `copies`, which the facade wipes once the
 * backend call settles; the caller's own array is never wiped. A view over a detached buffer
 * can't be copied and is a TypeError.
 */
export function bytes(v: unknown, at: string, copies: Uint8Array[]): Uint8Array {
  if (!isUint8Array(v)) throw fail(at, "a Uint8Array");
  let copy: Uint8Array;
  try {
    // The TypedArray constructor reads the internal slots, not `length` or an iterator.
    copy = new Uint8Array(v);
  } catch {
    throw fail(at, "a Uint8Array over an attached ArrayBuffer");
  }
  append(copies, copy);
  return copy;
}

export function optBytes(v: unknown, at: string, copies: Uint8Array[]): Uint8Array | undefined {
  return isAbsent(v) ? undefined : bytes(v, at, copies);
}

/**
 * Wipes the copies {@link bytes} made with `fill(0)` (ADR 0030 §7). JS gives no guarantee that
 * the engine kept no other copy (ADR 0030 §7 rule 4); this removes the facade's own.
 */
export function wipe(copies: readonly Uint8Array[]): void {
  for (const copy of copies) copy.fill(0);
}

export function bool(v: unknown, at: string): boolean {
  if (typeof v !== "boolean") throw fail(at, "a boolean");
  return v;
}

export function optBool(v: unknown, at: string): boolean | undefined {
  return isAbsent(v) ? undefined : bool(v, at);
}

/** The largest `u32`: sizes and counts are `u32` in the surface (ADR 0030 §2). */
const U32_MAX = 0xffff_ffff;

/**
 * A size or count: an integer in 0..=2^32−1. Checked here because wasm-bindgen would coerce
 * `-1` to `4294967295` (research §3).
 */
export function u32(v: unknown, at: string): number {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > U32_MAX) {
    throw fail(at, "an integer from 0 to 4294967295");
  }
  return v;
}

export function optU32(v: unknown, at: string): number | undefined {
  return isAbsent(v) ? undefined : u32(v, at);
}

/**
 * Whole seconds since the epoch (RFC 7519 §2), a safe integer: the NumericDate and clock range
 * ±(2^53 − 1) of ADR 0027 §2 and ADR 0028 §1, which a JS number holds exactly.
 */
export function optSeconds(v: unknown, at: string): number | undefined {
  if (isAbsent(v)) return undefined;
  if (typeof v !== "number" || !Number.isSafeInteger(v)) throw fail(at, "a safe integer (whole seconds)");
  return v;
}

/** An array literal: an `Array` whose prototype is `Array.prototype` or `null`, like {@link isPlainObject}. */
function isPlainArray(v: unknown): v is unknown[] {
  if (!Array.isArray(v)) return false;
  const proto: unknown = Object.getPrototypeOf(v);
  return proto === Array.prototype || proto === null;
}

/** A value {@link jsonText} can't serialise: caught by {@link json} and reported without the value. */
class NotJsonData extends Error {}

/**
 * The JSON text of plain data (RFC 8259 §2–§7), read from the caller's own members only
 * (0013 F09, security audit M1 follow-up). The output equals `JSON.stringify(v)` for plain data
 * in an unpolluted realm: the same member order (`Object.keys`, ECMA-262 EnumerableOwnProperties),
 * escapes and number spelling (both from `JSON.stringify` of a primitive), a member whose value
 * is `undefined` left out and an `undefined` element written as `null`, `NaN` and `±Infinity` as
 * `null`.
 *
 * It differs from `JSON.stringify` exactly where that reads the host's global state or calls
 * the caller's code:
 * - **no `toJSON` is called, at any depth**: neither an inherited one (a polluted
 *   `Object.prototype.toJSON`, `Array.prototype.toJSON` or `BigInt.prototype.toJSON` could
 *   otherwise replace the claims, key or header being sent) nor an own one;
 * - **an array hole is not data**: `JSON.stringify` reads it through `Array.prototype`, where a
 *   pollution bug could have put a key into a JWK Set; here it is a TypeError, as in
 *   {@link list};
 * - **only JSON data is accepted** (ADR 0030 §2 "a plain object", the `JsonValue` type):
 *   {@link isPlainObject} objects, {@link isPlainArray} arrays, strings, numbers, booleans and
 *   `null`. A `Date`, `Map`, class instance, boxed primitive, typed array, function, symbol or
 *   BigInt is a TypeError wherever it appears, never coerced by its own or an inherited method.
 *
 * Each own member is read once (a getter runs once, as in {@link record}), and one an earlier
 * getter deleted is skipped, never read through the prototype. A cycle is a TypeError; the same
 * object reached twice without a cycle is written twice, as `JSON.stringify` does.
 *
 * `JSON.stringify` of a string or number is safe: ECMA-262 SerializeJSONProperty looks up
 * `toJSON` only on an Object or a BigInt, so a primitive is never coerced through a prototype.
 * The output is built with `+` only, so no `Array.prototype` method is involved.
 */
function jsonText(v: unknown, ancestors: Set<object>): string | undefined {
  if (v === null) return "null";
  switch (typeof v) {
    case "string":
      return JSON.stringify(v);
    case "number":
      return Number.isFinite(v) ? JSON.stringify(v) : "null";
    case "boolean":
      return v ? "true" : "false";
    case "undefined":
      return undefined;
    case "object":
      break;
    default:
      // function, symbol, bigint: not JSON data.
      throw new NotJsonData();
  }
  if (ancestors.has(v)) throw new NotJsonData();
  if (isPlainArray(v)) {
    ancestors.add(v);
    const n = v.length;
    let out = "[";
    for (let i = 0; i < n; i++) {
      if (!Object.hasOwn(v, i)) throw new NotJsonData();
      if (i > 0) out += ",";
      out += jsonText(v[i], ancestors) ?? "null";
    }
    ancestors.delete(v);
    return out + "]";
  }
  if (isPlainObject(v)) {
    ancestors.add(v);
    let out = "{";
    let first = true;
    for (const key of Object.keys(v)) {
      if (!Object.hasOwn(v, key)) continue;
      const text = jsonText(v[key], ancestors);
      if (text === undefined) continue;
      out += (first ? "" : ",") + JSON.stringify(key) + ":" + text;
      first = false;
    }
    ancestors.delete(v);
    return out + "}";
  }
  throw new NotJsonData();
}

/**
 * The marks every copy of the facade puts on its key objects' prototypes (ADR 0075 §1). A copy of
 * `@polyjose/node` and one of `@polyjose/wasm` in one program each have their own `Key` class; a
 * key object of the other one carries the mark, so it is refused as `InvalidKey`, not as a host
 * `TypeError` (ADR 0076 §3), and one given where no key object goes gets {@link notHere}.
 */
export const KEY_MARK = Symbol.for("dev.polyjose.Key");
export const KEY_SET_MARK = Symbol.for("dev.polyjose.KeySet");

/**
 * Whether a prototype of `v` (an API's subclass, then the exported class: at most a few levels)
 * carries `mark` as an own data member. Read with descriptors only, so no caller getter runs.
 */
export function hasMark(v: unknown, mark: symbol): boolean {
  if (typeof v !== "object" || v === null) return false;
  try {
    let proto: unknown = Object.getPrototypeOf(v);
    for (let depth = 0; depth < 4 && typeof proto === "object" && proto !== null; depth++) {
      const d = Object.getOwnPropertyDescriptor(proto, mark);
      if (d !== undefined) return "value" in d && d.value === true;
      proto = Object.getPrototypeOf(proto);
    }
    return false;
  } catch {
    return false; // a Proxy whose trap throws is no key object
  }
}

/**
 * The arguments that take a key object (ADR 0075 §2), for the `TypeError` of one given anywhere
 * else: every other JWK or JWK Set argument (multi-signer JWS, JSON and multi-recipient JWE
 * encryption, nested encryption, the JWK utilities) takes JWK text only.
 */
const KEY_OBJECT_ARGUMENTS =
  "a Key goes in the key of jwsSignCompact, jwsVerifyCompact, jwsVerifyJson, jweDecryptCompact, jweDecryptJson, jwtSign and jwtVerify, " +
  "the decryptKey and key of jwtDecryptNested, the decryptKey of jwtDecryptNestedWithJwks, and the key of the only recipient of jweEncryptCompact; " +
  "a KeySet goes in the jwks of jwtVerifyWithJwks and jwtDecryptNestedWithJwks";

/** The `TypeError` of a key object at `at`, an argument that takes JWK text only, or `undefined`. */
function notHere(v: unknown, at: string): TypeError | undefined {
  const kind = hasMark(v, KEY_MARK) ? "Key" : hasMark(v, KEY_SET_MARK) ? "KeySet" : undefined;
  return kind === undefined ? undefined : new TypeError(`polyjose: ${at} does not take a ${kind} (JWK text or a plain object only): ${KEY_OBJECT_ARGUMENTS}`);
}

/**
 * JSON text (ADR 0030 §2): a string is passed through unchanged (so member order and number
 * spelling reach the core's strict parser as written); a plain object is serialised by
 * {@link jsonText}, the `JSON.stringify` text of its own plain data, with no `toJSON` consulted
 * and nothing read through a prototype (0013 F09). A key object here is a `TypeError` that names
 * the arguments taking one.
 */
export function json(v: unknown, at: string): string {
  if (typeof v === "string") return v;
  if (!isPlainObject(v)) throw notHere(v, at) ?? fail(at, "JSON text or a plain object");
  try {
    return jsonText(v, new Set()) ?? "{}";
  } catch {
    // Not JSON data, a cycle, a throwing getter or a nesting too deep for the stack. The message
    // names the argument only: a value or member name may be key material (ADR 0030 §5).
    throw fail(at, "JSON text or a plain object of JSON data (plain objects, arrays without holes, strings, numbers, booleans, null)");
  }
}

export function optJson(v: unknown, at: string): string | undefined {
  return isAbsent(v) ? undefined : json(v, at);
}

/**
 * A list, item by item, copied. Only the array's own elements below its `length` are read: a
 * hole is a TypeError naming its index, never read through `Array.prototype`, where a pollution
 * bug elsewhere in the host app could have put a value (0013 F04, security audit M1).
 */
export function list<T>(v: unknown, at: string, item: (x: unknown, at: string) => T): T[] {
  if (!Array.isArray(v)) throw fail(at, "an array");
  const n = v.length;
  const out: T[] = [];
  for (let i = 0; i < n; i++) {
    if (!Object.hasOwn(v, i)) throw fail(`${at}[${i}]`, "present: an array without holes");
    append(out, item(v[i], `${at}[${i}]`));
  }
  return out;
}

export function strList(v: unknown, at: string): string[] {
  return list(v, at, str);
}

export function optStrList(v: unknown, at: string): string[] | undefined {
  return isAbsent(v) ? undefined : strList(v, at);
}

/**
 * An allow-list (`allowedAlgs`, `allowedEnc`). Absent is passed as `[]`, which the core refuses
 * with `AlgorithmNotAllowed`, the code an empty or `none`-only list gets on every platform
 * (ADR 0030 §3). This is not a default list: it can never accept anything.
 */
export function allowList(v: unknown, at: string): string[] {
  return isAbsent(v) ? [] : strList(v, at);
}

/**
 * A record with no prototype, holding only `init`'s own members. Every record the facade hands
 * the backend is one, so a backend that reads a member by name or tests it with `in` sees only
 * what the facade put there, never an inherited member of a polluted `Object.prototype`
 * (0013 F04, security audit M1; ADR 0030 §3: an absent member is the core default).
 */
export function bare<T extends object>(init: T): T {
  return Object.assign(Object.create(null) as T, init);
}

/**
 * A record argument: a plain object whose own enumerable members are all among `members`.
 * Absent means no members. An unknown member is a TypeError, so a misspelling (`issuer` for
 * `issuers`) can never silently drop a check. The message lists the accepted members, not the
 * unknown one.
 *
 * Returns a {@link bare} copy of the caller's own enumerable members, each read exactly once, and
 * the facade reads options only from that copy (0013 F04, review S2, security audit M1). An
 * inherited member, such as `Object.prototype.ignoreAudience = true` set by a pollution bug
 * elsewhere in the host app, is never read, so it can't loosen policy, lift a limit, stand in
 * for a missing required member or inject a header: ADR 0030 §3 makes an absent option the core
 * default, and the host's global state must not write one either. A non-enumerable own member is
 * not read either, and reading once means a getter can't pass the type check with one value and
 * reach the backend with another.
 */
export function record(v: unknown, at: string, members: readonly string[]): Record<string, unknown> {
  const out = bare<Record<string, unknown>>({});
  if (isAbsent(v)) return out;
  if (!isPlainObject(v)) throw fail(at, "a plain object");
  for (const key of Object.keys(v)) {
    if (!members.includes(key)) throw fail(at, `an object with only the members ${members.join(", ")}`);
    out[key] = v[key];
  }
  return out;
}

/**
 * Creates `out[key]` as an own, enumerable, writable, configurable data property holding `value`
 * (ECMA-262 ValidateAndApplyPropertyDescriptor), the descriptor an object literal's member gets
 * (CreateDataProperty). Never an assignment (0013 F13, security audit M1 follow-up): an assignment
 * to a member `out` doesn't own consults `out`'s prototype (OrdinarySet), so on a result, which
 * keeps `Object.prototype`, an accessor a pollution bug put on `Object.prototype.aad` would run
 * its setter with the secret `aad` (ADR 0030 §7) and leave the result without it, and a
 * non-writable inherited member would make the write a TypeError.
 *
 * The descriptor itself has no prototype: `Object.defineProperty` reads `value`, `get`, `set`,
 * `writable`, ... through the descriptor's prototype chain (ToPropertyDescriptor), so with an
 * ordinary descriptor object a polluted `Object.prototype.get` would make every write a TypeError.
 */
export function define<T extends object, K extends keyof T>(out: T, key: K, value: T[K]): void {
  Object.defineProperty(out, key, bare<PropertyDescriptor>({ value, enumerable: true, writable: true, configurable: true }));
}

/** {@link define}s `out[key]` only when `value` is present, so absent optional fields are left out. */
export function put<T extends object, K extends keyof T>(out: T, key: K, value: T[K] | undefined): void {
  if (value !== undefined) define(out, key, value);
}

/**
 * Adds `value` at the end of `out` as an own data element ({@link define} at index `length`,
 * which also grows `length`, ECMA-262 ArrayDefineOwnProperty). Never `push`: `push` assigns the
 * next index (Array.prototype.push, Set(O, len, E, true)), so an accessor a pollution bug put on
 * `Array.prototype[0]` or `Object.prototype[0]` would receive the element (a byte copy of a
 * secret, a `JweRecipient` with its key) and leave a hole, and a non-writable one would make the
 * call a TypeError (0013 F13).
 */
export function append<T>(out: T[], value: T): void {
  define(out, out.length, value);
}

// --- outputs (what the backend returned) -------------------------------------------------

function badResult(at: string, expected: string): TypeError {
  return new TypeError(`polyjose: the backend returned ${at} that is not ${expected}`);
}

export function outStr(v: unknown, at: string): string {
  if (typeof v !== "string") throw badResult(at, "a string");
  return v;
}

export function outBytes(v: unknown, at: string): Uint8Array {
  if (!isUint8Array(v)) throw badResult(at, "a Uint8Array");
  return v;
}

export function outIndex(v: unknown, at: string): number {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > U32_MAX) throw badResult(at, "an index");
  return v;
}

/**
 * A list result (`errorCodes()`), item by item, copied: only the array's own elements below its
 * `length` are read, so a hole reaches `item` as `undefined` (a TypeError naming its index) and is
 * never read through a polluted `Array.prototype` (0013 F09).
 */
export function outList<T>(v: unknown, at: string, item: (x: unknown, at: string) => T): T[] {
  if (!Array.isArray(v)) throw badResult(at, "an array");
  const n = v.length;
  const out: T[] = [];
  for (let i = 0; i < n; i++) append(out, item(Object.hasOwn(v, i) ? v[i] : undefined, `${at}[${i}]`));
  return out;
}

/** JSON text the core serialized, parsed to an object (ADR 0030 §2: JWKs, headers, claims). */
export function outObject(v: unknown, at: string): JsonObject {
  let parsed: unknown;
  try {
    parsed = JSON.parse(outStr(v, at));
  } catch (e) {
    if (e instanceof TypeError) throw e;
    throw badResult(at, "JSON text");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw badResult(at, "a JSON object");
  return parsed as JsonObject;
}

/**
 * One member of a backend result (a plain object, BACKEND.md), read only if the result owns it
 * (0013 F09, security audit M1 follow-up). A member the backend left out is `undefined`, never
 * a value a pollution bug put on `Object.prototype`: an absent optional field (`kid`,
 * `keyIndex`, a header, `aad`) stays absent, and a missing required one is a TypeError.
 */
export function member(v: unknown, name: string, at: string): unknown {
  if (typeof v !== "object" || v === null) throw badResult(at, "an object");
  return Object.hasOwn(v, name) ? (v as Record<string, unknown>)[name] : undefined;
}
