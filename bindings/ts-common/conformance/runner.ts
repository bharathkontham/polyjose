/**
 * The JS conformance runner shared by `@polyjose/node` and `@polyjose/wasm` (ADR 0008 layer 4,
 * ADR 0034). It runs vector files through the **facade** (what users call), mirroring the Rust
 * reference runner `crates/polyjose/tests/conformance.rs` operation by operation, and returns the
 * ADR 0034 §2 results. No Node-only imports: `node-main.ts` feeds it files from disk, and a
 * browser page or a workerd script can feed it the same files.
 *
 * Rules (conformance/README.md "Rules for every runner"):
 * - a file that isn't strict JSON (duplicate members included, RFC 7493 §2.3) or isn't valid
 *   against `vectors.schema.json` fails, whether or not it would be skipped;
 * - a vector whose `features` this build lacks is `skipped` with `reason: "feature:<names>"`
 *   (ADR 0034 §3), and one whose `features_absent` this build has with `!<name>` after them
 *   (`feature:!deflate`, ADR 0056 §2); nothing else is ever skipped;
 * - an unknown or unmapped operation, a broken vector, and any exception that isn't a
 *   `PolyjoseError` (a facade `TypeError`, napi's `InvalidArg`) are `fail`, never an outcome;
 * - a `PolyjoseError` is the library's outcome and is compared by its `code` (ADR 0030 §5);
 * - a success expectation lists exactly the outputs; values are compared as JSON values
 *   (member order ignored, numbers as doubles, RFC 8259; 0004 T10-r1 ambiguity 1);
 * - JSON-object inputs (keys, JWK Sets, headers, claims, JSON JWS/JWE) are handed to the library
 *   as their own compact text in file order, never re-serialized from a JS object, so `jwt.issue`
 *   claims keep their member order (ADR 0027 §1; T10-r1 ambiguity 4);
 * - the clock is the vector's `now`, always (ADR 0028 §4): the runner never reads `Date.now`;
 * - a boolean policy member set to `false` keeps the default: the opt-out is never called with
 *   `false` (T10-r1 ambiguity 6).
 *
 * Key mode (conformance/README.md "Key mode", ADR 0075 §2): every vector that passed and has a
 * key-object form runs a second time with key objects (`Key.fromJwk` / `KeySet.fromJwks`, no
 * `alg`, built where the text call would parse the key) through the same facade functions, and its
 * outcome must equal the text-mode one; a difference fails the vector. The results stay the
 * text-mode run's, so the results file and the parity check are unchanged.
 */

import type { Key, KeySet, PolyjoseApi } from "../src/api.js";
import type { EcCurve, JsonObject, JwkSelector, JwtVerifyOptions, JweDecryptOptions, OkpCurve, ThumbprintHash } from "../src/types.js";
import { scanJson, textAt, type JsonNode } from "./json-text.js";
import { add, rec } from "./own.js";
import { jsonEqual, schemaViolation } from "./schema.js";

/** One vector file: its path under `conformance/vectors` (`/`-separated) and its JSON text. */
export interface VectorFile {
  readonly path: string;
  readonly json: string;
}

export interface RunOptions {
  /** The parsed `conformance/schema/vectors.schema.json`; required, so no vector runs unchecked. */
  readonly schema: unknown;
  /** The vector-file feature names this build enables (`"deflate"`, `"fixed-rng"`); bindings: none. */
  readonly features?: readonly string[];
}

/** The observed outcome of an executed vector (ADR 0034 §2). */
export type Actual = { readonly ok: true } | { readonly ok: false; readonly error: string };

/** One ADR 0034 §2 result. `reason` is the skip reason, or a human-readable failure message. */
export interface VectorResult {
  readonly id: string;
  readonly op: string;
  readonly status: "pass" | "fail" | "skipped";
  readonly actual?: Actual;
  readonly reason?: string;
}

/** A broken vector or a failed runner check: the vector fails, with this message. */
class HarnessError extends Error {}

/** The library refused: the vector's outcome is this code. */
class LibraryError extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}

type Out = Record<string, unknown>;

/** A schema-valid vector, as the runner reads it. */
interface Vector {
  operation: string;
  input: Out;
  expect: Out;
  features?: string[];
  /** The features the build must not enable (ADR 0056). */
  features_absent?: string[];
}
type Outcome = { ok: true; out: Out } | { ok: false; error: string };

type Members = Readonly<Record<string, readonly string[]>>;

/**
 * The members a generated private key has (RFC 7518 §6.2.1-§6.2.2, RFC 8037 §2, RFC 7518 §6.4.1), plus `alg`;
 * for AKP, `kty`, `alg`, `pub` and `priv` (RFC 9964 §3-§4).
 */
const GENERATED_MEMBERS: Members = {
  EC: ["alg", "crv", "d", "kty", "x", "y"],
  OKP: ["alg", "crv", "d", "kty", "x"],
  oct: ["alg", "k", "kty"],
  AKP: ["alg", "kty", "priv", "pub"],
};

/** The octet length of an AKP key's `pub` per `alg` (FIPS 204 Table 2; RFC 9964 §3). Its `priv`, the seed, has 32 (RFC 9964 §4). */
const AKP_PUB_OCTETS: Readonly<Record<string, number>> = { "ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592 };

/** {@link GENERATED_MEMBERS} of a key bound to no algorithm (`jwkGenerateOct`, `Ec`, `Okp`): no `alg`. */
const UNBOUND_MEMBERS: Members = {
  EC: ["crv", "d", "kty", "x", "y"],
  OKP: ["crv", "d", "kty", "x"],
  oct: ["k", "kty"],
};

/** The payload or plaintext of every `use_with` round trip: the ASCII octets of `polyjose` (ADR 0034 §6). */
const USE_WITH_PAYLOAD = Uint8Array.from("polyjose", (c) => c.charCodeAt(0));

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function hexDecode(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function hexEncode(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

// --- The vector-set digest (ADR 0060 §2-§3) ----------------------------------------------------

/**
 * A SHA-256 of the platform the driver runs on, never polyjose's API under test (ADR 0060 §5):
 * `node:crypto` in `node-main.ts`, {@link subtleSha256} in a browser or worker driver.
 */
export type Sha256 = (bytes: Uint8Array) => Uint8Array | ArrayBuffer | Promise<Uint8Array | ArrayBuffer>;

/**
 * One vector file the driver read, for the digest: its results-entry id (`<path>#0`) and the raw
 * bytes it parsed, with no line-ending, BOM or encoding change (ADR 0060 §2). An unreadable file
 * or a symbolic link is a `fail` result and is not handed in.
 */
export interface DigestInput {
  readonly id: string;
  readonly bytes: Uint8Array;
}

/** `crypto.subtle.digest("SHA-256", bytes)`: the browser and worker path's SHA-256 (ADR 0060 §5). */
export const subtleSha256: Sha256 = async (bytes) => {
  const subtle = (globalThis as unknown as { crypto?: { subtle?: SubtleDigest } }).crypto?.subtle;
  if (subtle === undefined) throw new Error("polyjose conformance: crypto.subtle is not available for the vectors digest");
  return subtle.digest("SHA-256", bytes);
};

interface SubtleDigest {
  digest(algorithm: "SHA-256", data: Uint8Array): Promise<ArrayBuffer>;
}

/** The platform's UTF-8 encoder (Node, browsers and workerd all have `TextEncoder`). */
function utf8(text: string): Uint8Array {
  const Encoder = (globalThis as unknown as { TextEncoder: new () => { encode(s: string): Uint8Array } }).TextEncoder;
  return new Encoder().encode(text);
}

/** Ascending unsigned lexicographic byte order; a shorter prefix sorts first (ADR 0060 §2). */
function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d !== 0) return d;
  }
  return a.length - b.length;
}

async function sha256Hex(sha256: Sha256, bytes: Uint8Array): Promise<string> {
  const out = await sha256(bytes);
  const digest = out instanceof Uint8Array ? out : new Uint8Array(out);
  if (digest.length !== 32) throw new Error(`polyjose conformance: SHA-256 returned ${digest.length} bytes, not 32 bytes`);
  return hexEncode(digest);
}

/**
 * `vectors_digest` (ADR 0060 §2-§3): one line `<id>` TAB `<lowercase hex SHA-256 of the bytes>`
 * LF per file, encoded as UTF-8 and sorted by those bytes (not by JS string order, which is
 * UTF-16), then the lowercase hex SHA-256 of their concatenation. An empty corpus is invalid, so
 * no files is an error: the run must fail and write no results file.
 */
export async function vectorsDigest(files: readonly DigestInput[], sha256: Sha256): Promise<string> {
  if (files.length === 0) throw new Error("polyjose conformance: no vector file was read, so there is no vectors digest");
  const lines: Uint8Array[] = [];
  for (const file of files) add(lines, utf8(`${file.id}\t${await sha256Hex(sha256, file.bytes)}\n`));
  lines.sort(compareBytes);
  const all = new Uint8Array(lines.reduce((n, line) => n + line.length, 0));
  let at = 0;
  for (const line of lines) {
    all.set(line, at);
    at += line.length;
  }
  return sha256Hex(sha256, all);
}

/** The results of a run, and how many passing vectors gave the same outcome with key objects. */
export interface RunReport {
  readonly results: VectorResult[];
  /** The passing vectors whose key mode gave the text-mode outcome (README "Key mode"). */
  readonly keyModeEqual: number;
}

/** Runs every file and returns one result per file, in order. */
export async function runVectors(api: PolyjoseApi, files: readonly VectorFile[], options: RunOptions): Promise<VectorResult[]> {
  return (await runVectorsReport(api, files, options)).results;
}

/** As {@link runVectors}, with the key-mode count. */
export async function runVectorsReport(api: PolyjoseApi, files: readonly VectorFile[], options: RunOptions): Promise<RunReport> {
  const results: VectorResult[] = [];
  const tally = { keyModeEqual: 0 };
  for (const file of files) add(results, await runOne(api, file, options, tally));
  return { results, keyModeEqual: tally.keyModeEqual };
}

async function runOne(api: PolyjoseApi, file: VectorFile, options: RunOptions, tally: { keyModeEqual: number }): Promise<VectorResult> {
  const id = `${file.path}#0`; // one vector per file (ADR 0034 §1 as amended by ADR 0045 §4)
  let op = "unknown";
  let source = "<missing>";
  const fail = (problem: string, actual?: Actual): VectorResult => ({
    id,
    op,
    status: "fail",
    ...(actual === undefined ? {} : { actual }),
    reason: `${file.path} (source: ${source}): ${problem}`,
  });

  let tree: JsonNode;
  let value: unknown;
  try {
    tree = scanJson(file.json);
    value = JSON.parse(file.json);
  } catch (e) {
    return fail(`not a valid JSON text (${message(e)}); see conformance/schema/vectors.schema.json`);
  }
  if (isObject(value)) {
    if (typeof value["operation"] === "string") op = value["operation"];
    if (typeof value["source"] === "string" && /\S/.test(value["source"])) source = value["source"];
  }
  try {
    if (options.schema === undefined) throw new HarnessError("no schema supplied to runVectors");
    const violation = schemaViolation(options.schema, value);
    if (violation !== undefined) return fail(violation);
    const vector = value as Vector;
    crossMemberRules(vector);
    const enabled = options.features ?? [];
    // ADR 0034 §3: the missing `features`, in order; then ADR 0056 §2: each enabled `features_absent` one as `!<name>`.
    const skip = [
      ...(vector.features ?? []).filter((f) => !enabled.includes(f)),
      ...(vector.features_absent ?? []).filter((f) => enabled.includes(f)).map((f) => `!${f}`),
    ];
    if (skip.length > 0) return { id, op, status: "skipped", reason: `feature:${skip.join(",")}` };

    const text = new Text(file.json, tree);
    const outcome = await execute(api, vector, text, "text");
    const actual: Actual = outcome.ok ? { ok: true } : { ok: false, error: outcome.error };
    const mismatch = compare(vector.expect, outcome);
    if (mismatch !== undefined) return fail(mismatch, actual);
    if (hasKeyMode(vector)) {
      const keyed = await execute(api, vector, text, "key");
      if (!sameOutcome(outcome, keyed)) {
        return fail(`key mode: the text mode gave ${describeOutcome(outcome)}, key objects gave ${describeOutcome(keyed)}`, actual);
      }
      tally.keyModeEqual++;
    }
    return { id, op, status: "pass", actual };
  } catch (e) {
    return fail(e instanceof HarnessError ? e.message : `exception in the runner or the binding: ${message(e)}`);
  }
}

function message(e: unknown): string {
  if (e instanceof Error) return `${e.name}: ${e.message}`;
  return String(e);
}

/**
 * The rules tying members together that the schema can't state, as the Rust runner's
 * `check_jwe_encrypt_features` and `check_jwt_issue` check them (conformance/README.md).
 */
function crossMemberRules(vector: Vector): void {
  const { input, expect } = vector;
  const features = vector.features ?? [];
  const absent = vector.features_absent ?? [];
  // ADR 0056 §3: no name both needed and forbidden.
  const both = absent.find((f) => features.includes(f));
  if (both !== undefined) throw new HarnessError(`/features_absent: "${both}" is listed in \`features\` too`);
  if (vector.operation === "jwe.encrypt") {
    for (const [member, feature] of [["rng_b64u", "fixed-rng"], ["protected_b64u", "fixed-rng"]] as const) {
      if (Object.hasOwn(input, member) && !features.includes(feature)) {
        throw new HarnessError(`/features: \`input/${member}\` needs "${feature}" listed in \`features\``);
      }
    }
    // ADR 0056 §4: `deflate` in either list (`features_absent` pins UnsupportedAlgorithm without it).
    if (Object.hasOwn(input, "compress") && !features.includes("deflate") && !absent.includes("deflate")) {
      throw new HarnessError('/features: `input/compress` needs "deflate" listed in `features` or `features_absent`');
    }
  }
  if (vector.operation === "jwt.issue") {
    const encrypt = Object.hasOwn(input, "encrypt");
    const validate = Object.hasOwn(input, "validate");
    if (expect["ok"] === true && Object.hasOwn(expect, "token") && encrypt) {
      throw new HarnessError("/expect/token: an encrypted token is randomized (RFC 7516 §5.1); expect {\"ok\": true} and give `validate`");
    }
    if (expect["ok"] === true && !Object.hasOwn(expect, "token") && !validate && !encrypt) {
      throw new HarnessError("/input/validate: required when the expectation has no `token`");
    }
    if (expect["ok"] === false && validate) {
      throw new HarnessError("/input/validate: used only when the issue succeeds, so a failure vector has none");
    }
  }
}

/** Compares an outcome with the expectation, as the Rust runner's `compare` does. */
function compare(expect: Out, outcome: Outcome): string | undefined {
  if (expect["ok"] === true) {
    if (!outcome.ok) return `expected success, got error ${outcome.error}`;
    for (const [name, want] of Object.entries(expect)) {
      if (name === "ok") continue;
      if (!Object.hasOwn(outcome.out, name)) return `\`${name}\`: expected ${JSON.stringify(want)}, got nothing`;
      if (!jsonEqual(want, outcome.out[name])) return `\`${name}\`: expected ${JSON.stringify(want)}, got ${JSON.stringify(outcome.out[name])}`;
    }
    for (const name of Object.keys(outcome.out)) {
      if (!Object.hasOwn(expect, name)) return `\`${name}\`: expected nothing, got ${JSON.stringify(outcome.out[name])}`;
    }
    return undefined;
  }
  if (outcome.ok) return `expected error ${String(expect["error"])}, but the operation succeeded with ${JSON.stringify(outcome.out)}`;
  return outcome.error === expect["error"] ? undefined : `expected error ${String(expect["error"])}, got error ${outcome.error}`;
}

/** The vector file's text and tree: inputs are handed over as their own text (see the module doc). */
class Text {
  readonly #text: string;
  readonly #tree: JsonNode;
  constructor(text: string, tree: JsonNode) {
    this.#text = text;
    this.#tree = tree;
  }
  /** The compact text of the value at `path` (from the vector root), in file order. */
  at(...path: (string | number)[]): string {
    const text = textAt(this.#text, this.#tree, path);
    if (text === undefined) throw new HarnessError(`no value at /${path.join("/")}`);
    return text;
  }
  /** As {@link at}, or undefined when the member is absent. */
  opt(...path: (string | number)[]): string | undefined {
    return textAt(this.#text, this.#tree, path);
  }
}

/** Calls the library: a `PolyjoseError` becomes the outcome; anything else fails the vector. */
async function lib<T>(api: PolyjoseApi, call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (e) {
    if (e instanceof api.PolyjoseError) throw new LibraryError(e.code);
    throw e;
  }
}

/** A library call inside a runner check (round trip, decoding): any failure fails the vector. */
async function check<T>(api: PolyjoseApi, what: string, call: () => Promise<T>): Promise<T> {
  try {
    return await lib(api, call);
  } catch (e) {
    if (e instanceof LibraryError) throw new HarnessError(`${what} (${e.code})`);
    throw e;
  }
}

/** A `*_b64u` input's octets. A non-canonical value is a broken vector, never an outcome. */
function decode(api: PolyjoseApi, value: unknown, name: string): Promise<Uint8Array> {
  return check(api, `\`${name}\` is not canonical base64url; the runner must decode it`, () => api.base64urlDecode(String(value)));
}

function encode(api: PolyjoseApi, bytes: Uint8Array): Promise<string> {
  return check(api, "base64url encoding of an output failed", () => api.base64urlEncode(bytes));
}

const str = (v: unknown): string => v as string;
const strs = (v: unknown): string[] => [...(v as string[])];

/**
 * Whether a vector has a key-object form (README "Key mode"): every operation that takes a key
 * and has a `…WithKey` twin; JWS signing and JWE encryption only in the compact form, for one
 * signer or recipient (multi-signer and multi-recipient records keep JWK text, ADR 0075 §2).
 */
function hasKeyMode(vector: Vector): boolean {
  const { operation, input } = vector;
  switch (operation) {
    case "jwk.thumbprint":
    case "jws.verify":
    case "jwe.decrypt":
    case "jwt.validate":
    case "jwt.issue":
      return true;
    case "jws.sign":
      return input["serialization"] === "compact";
    case "jwe.encrypt":
      return input["serialization"] === "compact" && Array.isArray(input["recipients"]) && input["recipients"].length === 1;
    default:
      return false;
  }
}

/** The two outcomes are the same: the same outputs as JSON values, or the same error code. */
function sameOutcome(a: Outcome, b: Outcome): boolean {
  if (a.ok && b.ok) return jsonEqual(a.out, b.out);
  if (!a.ok && !b.ok) return a.error === b.error;
  return false;
}

function describeOutcome(o: Outcome): string {
  return o.ok ? `success ${JSON.stringify(o.out)}` : `error ${o.error}`;
}

/**
 * The keys of one execution: in text mode a JWK or JWK Set is handed over as its text; in key
 * mode it becomes a key object at the point the text call would parse it, and every object made
 * is disposed when the execution ends.
 */
class Keys {
  readonly #api: PolyjoseApi;
  readonly #mode: Mode;
  readonly #made: { dispose(): void }[] = [];
  constructor(api: PolyjoseApi, mode: Mode) {
    this.#api = api;
    this.#mode = mode;
  }
  get keyMode(): boolean {
    return this.#mode === "key";
  }
  /** `jwk` (JSON text) as the call's key: the text, or a key object (a refusal is the outcome). */
  async key(jwk: string): Promise<string | Key> {
    if (this.#mode === "text") return jwk;
    const key = await lib(this.#api, () => this.#api.Key.fromJwk(jwk));
    add(this.#made, key);
    return key;
  }
  /** `jwks` (JSON text) as the call's key set. */
  async set(jwks: string): Promise<string | KeySet> {
    if (this.#mode === "text") return jwks;
    const set = await lib(this.#api, () => this.#api.KeySet.fromJwks(jwks));
    add(this.#made, set);
    return set;
  }
  dispose(): void {
    for (const k of this.#made) k.dispose();
  }
}

type Mode = "text" | "key";

async function execute(api: PolyjoseApi, vector: { operation: string; input: Out; expect: Out }, text: Text, mode: Mode): Promise<Outcome> {
  // Prototype-less, like every record the runner builds (own.ts): an output such as
  // `plaintext_b64u` or an imported private `jwk` is never seen by an inherited setter (0013 F13).
  const out = rec<Out>({});
  const handler = Object.hasOwn(OPERATIONS, vector.operation) ? OPERATIONS[vector.operation] : undefined;
  if (handler === undefined) {
    throw new HarnessError(`operation \`${vector.operation}\` is not implemented by the JS runner; a vector is never skipped`);
  }
  const keys = new Keys(api, mode);
  try {
    await handler(api, vector.input, vector.expect, text, out, keys);
  } catch (e) {
    if (e instanceof LibraryError) return { ok: false, error: e.code };
    throw e;
  } finally {
    keys.dispose();
  }
  return { ok: true, out };
}

type Handler = (api: PolyjoseApi, input: Out, expect: Out, text: Text, out: Out, keys: Keys) => Promise<void>;

/**
 * One handler per schema operation, each mirroring the Rust runner's function of the same name
 * (`run_jws_sign`, `run_jwe_decrypt`, ...). The facade call that ADR 0030 §4 maps it to is named
 * in each comment; conformance/README.md "Binding runners" lists the same mapping (T02).
 */
const OPERATIONS: Readonly<Record<string, Handler>> = {
  // b64url.encode → base64urlEncode(hex-decoded bytes_hex); RFC 4648 §5.
  "b64url.encode": async (api, input, _expect, _text, out) => {
    out["b64u"] = await lib(api, () => api.base64urlEncode(hexDecode(str(input["bytes_hex"]))));
  },
  // b64url.decode → base64urlDecode(b64u), hex-encoded; RFC 4648 §5.
  "b64url.decode": async (api, input, _expect, _text, out) => {
    out["bytes_hex"] = hexEncode(await lib(api, () => api.base64urlDecode(str(input["b64u"]))));
  },
  // util.decode_protected_header → decodeProtectedHeaderUnverified(token) (ADR 0069 §1-§2;
  // RFC 7515 §7.1, RFC 7516 §7.1). The token is a string, passed exactly as written.
  "util.decode_protected_header": async (api, input, _expect, _text, out) => {
    out["header"] = await lib(api, () => api.decodeProtectedHeaderUnverified(str(input["token"])));
  },
  // util.decode_jws → decodeJwsUnverified(jws): `protected` = protectedHeader, `payload_b64u` =
  // base64url(payload) (ADR 0069 §2; RFC 7515 §7.1, RFC 7797 §3).
  "util.decode_jws": async (api, input, _expect, _text, out) => {
    const decoded = await lib(api, () => api.decodeJwsUnverified(str(input["jws"])));
    out["protected"] = decoded.protectedHeader;
    out["payload_b64u"] = await encode(api, decoded.payload);
  },
  // util.decode_jwt → decodeJwtUnverified(token): `header` and `claims` (ADR 0069 §2; RFC 7519 §7.2).
  "util.decode_jwt": async (api, input, _expect, _text, out) => {
    const decoded = await lib(api, () => api.decodeJwtUnverified(str(input["token"])));
    out["header"] = decoded.header;
    out["claims"] = decoded.claims;
  },
  // jwk.thumbprint → jwkThumbprint + jwkThumbprintUri (RFC 7638 §3, §3.4, RFC 9278 §3). The
  // vector's hash is passed as given and an absent one as undefined, the core default (ADR 0054
  // §9): the core parses the name (§8.2), so there is no runner table and a name the core
  // rejects is the vector's outcome. The cast only widens the type: vectors may name any string.
  // Key mode: `thumbprint` from the key object's `thumbprint(hash)`; a key object has no
  // thumbprint URI, so `thumbprint_uri` still comes from jwkThumbprintUri.
  "jwk.thumbprint": async (api, input, _expect, text, out, keys) => {
    const hash = input["hash"] === undefined ? undefined : (str(input["hash"]) as ThumbprintHash);
    const jwk = text.at("input", "jwk");
    const key = await keys.key(jwk);
    out["thumbprint"] = await lib(api, () => (typeof key === "string" ? api.jwkThumbprint(key, hash) : key.thumbprint(hash)));
    out["thumbprint_uri"] = await lib(api, () => api.jwkThumbprintUri(jwk, hash));
  },
  // jwks.select → jwksSelect(jwks, { kid, alg, keyUse }) (RFC 7517 §5; ADR 0054 §1-§4, §9). The
  // set goes as its own text, the selector member by member, each as given and only when present
  // (`key_use` → `keyUse`): the core parses, validates and selects, so the runner maps nothing.
  // The facade returns the selected key parsed, compared as a JSON value.
  "jwks.select": async (api, input, _expect, text, out) => {
    const criteria = input["selector"] as Out;
    const selector = rec<JwkSelector>({});
    if (criteria["kid"] !== undefined) selector.kid = str(criteria["kid"]);
    if (criteria["alg"] !== undefined) selector.alg = str(criteria["alg"]);
    if (criteria["key_use"] !== undefined) selector.keyUse = str(criteria["key_use"]);
    const jwks = text.at("input", "jwks");
    out["jwk"] = await lib(api, () => api.jwksSelect(jwks, selector));
  },

  // jws.sign → jwsSignCompact / jwsSignFlattened / jwsSignGeneral (RFC 7515 §5.1, §7).
  "jws.sign": async (api, input, expect, text, out, keys) => {
    const serialization = str(input["serialization"]);
    const payload = await decode(api, input["payload_b64u"], "payload_b64u");
    const detached = input["detached"] === true;
    const signers = (input["signers"] as Out[]).map((s, i) => {
      const signer = rec<{ key: string; protectedB64u?: string; unprotectedHeader?: string }>({ key: text.at("input", "signers", i, "key") });
      if (typeof s["protected_b64u"] === "string") signer.protectedB64u = s["protected_b64u"];
      const header = text.opt("input", "signers", i, "header");
      if (header !== undefined) signer.unprotectedHeader = header; // RFC 7515 §7.2.1; ADR 0045 §1
      return signer;
    });
    const first = signers[0] as (typeof signers)[number];
    let signed: string;
    if (serialization === "compact") {
      const opts = rec<{ protectedB64u?: string; detached?: boolean }>({});
      if (first.protectedB64u !== undefined) opts.protectedB64u = first.protectedB64u;
      if (detached) opts.detached = true;
      const key = await keys.key(first.key);
      signed = await lib(api, () => api.jwsSignCompact(payload, key, opts));
    } else if (serialization === "flattened") {
      signed = await lib(api, () => api.jwsSignFlattened(payload, first, detached));
    } else {
      signed = await lib(api, () => api.jwsSignGeneral(payload, signers, detached));
    }
    const jws: unknown = serialization === "compact" ? signed : parseOutput(signed, "the signed JSON JWS");
    const verifyWith = isObject(expect["verify_with"]) ? expect["verify_with"] : undefined;
    if (verifyWith === undefined) {
      out["jws"] = jws;
      return;
    }
    // Round trip (Rust `check_round_trip`): shape, verify with verify_with, same payload.
    const shapeOk =
      serialization === "compact"
        ? signed.split(".").length === 3
        : serialization === "flattened"
          ? isObject(jws) && Object.hasOwn(jws, "signature") && !Object.hasOwn(jws, "signatures")
          : isObject(jws) && Array.isArray(jws["signatures"]) && jws["signatures"].length === signers.length;
    if (!shapeOk) throw new HarnessError(`round trip: the output is not a ${serialization} JWS with ${signers.length} signature(s)`);
    const key = await checkedKey(keys, "round trip: verify_with's key", text.at("expect", "verify_with", "key"));
    const opts = rec<{ allowedAlgs: string[]; detachedPayload?: Uint8Array }>({ allowedAlgs: strs(verifyWith["allowed_algs"]) });
    if (detached) opts.detachedPayload = payload;
    const verified = await check(api, "round trip: the signed JWS does not verify with verify_with", () =>
      serialization === "compact" ? api.jwsVerifyCompact(signed, key, opts) : api.jwsVerifyJson(signed, key, opts),
    );
    if (!bytesEqual(verified.payload, payload)) throw new HarnessError("round trip: the verified payload is not the signed one");
    out["verify_with"] = verifyWith;
  },

  // jws.verify → jwsVerifyCompact (string) / jwsVerifyJson (object, as its text); RFC 7515 §5.2.
  "jws.verify": async (api, input, _expect, text, out, keys) => {
    const key = await keys.key(text.at("input", "key"));
    const opts = rec<{ allowedAlgs: string[]; detachedPayload?: Uint8Array; maxInputLen?: number; maxSignatures?: number }>({
      allowedAlgs: strs(input["allowed_algs"]),
    });
    if (Object.hasOwn(input, "detached_payload_b64u")) opts.detachedPayload = await decode(api, input["detached_payload_b64u"], "detached_payload_b64u");
    if (typeof input["max_input_len"] === "number") opts.maxInputLen = input["max_input_len"];
    if (typeof input["max_signatures"] === "number") opts.maxSignatures = input["max_signatures"];
    const jws = input["jws"];
    const verified = await lib(api, () =>
      typeof jws === "string" ? api.jwsVerifyCompact(jws, key, opts) : api.jwsVerifyJson(text.at("input", "jws"), key, opts),
    );
    out["payload_b64u"] = await encode(api, verified.payload);
    out["alg"] = verified.alg;
    out["signature_index"] = verified.signatureIndex;
  },

  // keys.import_pem → jwkFromPem (ADR 0018 §3).
  "keys.import_pem": async (api, input, _expect, _text, out) => {
    out["jwk"] = imported(await lib(api, () => api.jwkFromPem(str(input["pem"]))));
  },
  // keys.import_der → jwkFromDer(decoded der_b64u, format).
  "keys.import_der": async (api, input, _expect, _text, out) => {
    const der = await decode(api, input["der_b64u"], "der_b64u");
    out["jwk"] = imported(await lib(api, () => api.jwkFromDer(der, str(input["format"]) as "spki")));
  },
  // keys.export_pem → jwkToPem(jwk, format); the JWK import inside is the first step.
  "keys.export_pem": async (api, input, _expect, text, out) => {
    out["pem"] = await lib(api, () => api.jwkToPem(text.at("input", "jwk"), str(input["format"]) as "spki"));
  },
  // keys.export_der → jwkToDer(jwk, format), base64url.
  "keys.export_der": async (api, input, _expect, text, out) => {
    out["der_b64u"] = await encode(api, await lib(api, () => api.jwkToDer(text.at("input", "jwk"), str(input["format"]) as "spki")));
  },
  // keys.generate_for → jwkGenerateForAlg(alg) (ADR 0018 §5); the surface resolves the RFC 7518 §7.1 name.
  // Then the `use_with` round trip when the vector has one (ADR 0034 §6).
  "keys.generate_for": async (api, input, expect, _text, out) => {
    const jwk = await lib(api, () => api.jwkGenerateForAlg(str(input["alg"])));
    out["shape"] = await generatedShape(api, jwk, GENERATED_MEMBERS);
    await echoUseWith(api, jwk, expect, out);
  },
  // keys.generate_oct → jwkGenerateOct(len_bytes) (RFC 7518 §6.4.1; ADR 0030 §4, ADR 0018 §5); the shape
  // has no `alg`, then the `use_with` round trip (ADR 0034 §6).
  "keys.generate_oct": async (api, input, expect, _text, out) => {
    const jwk = await lib(api, () => api.jwkGenerateOct(input["len_bytes"] as number));
    out["shape"] = await generatedShape(api, jwk, UNBOUND_MEMBERS);
    await echoUseWith(api, jwk, expect, out);
  },
  // keys.generate_ec → jwkGenerateEc(crv) (RFC 7518 §6.2, RFC 8812 §3.1; ADR 0030 §4).
  "keys.generate_ec": async (api, input, expect, _text, out) => {
    const jwk = await lib(api, () => api.jwkGenerateEc(str(input["crv"]) as EcCurve));
    out["shape"] = await generatedShape(api, jwk, UNBOUND_MEMBERS);
    await echoUseWith(api, jwk, expect, out);
  },
  // keys.generate_okp → jwkGenerateOkp(crv) (RFC 8037 §2; ADR 0030 §4).
  "keys.generate_okp": async (api, input, expect, _text, out) => {
    const jwk = await lib(api, () => api.jwkGenerateOkp(str(input["crv"]) as OkpCurve));
    out["shape"] = await generatedShape(api, jwk, UNBOUND_MEMBERS);
    await echoUseWith(api, jwk, expect, out);
  },

  // jwe.encrypt → jweEncryptCompact / jweEncryptJson(form) (RFC 7516 §5.1, §7).
  "jwe.encrypt": async (api, input, expect, text, out, keys) => {
    if (Object.hasOwn(input, "rng_b64u") || Object.hasOwn(input, "protected_b64u")) {
      throw new HarnessError("a reproducible encryption (rng_b64u, protected_b64u) is not in the binding API (ADR 0005)");
    }
    const serialization = str(input["serialization"]);
    const plaintext = await decode(api, input["plaintext_b64u"], "plaintext_b64u");
    const recipientsIn = input["recipients"] as Out[];
    const recipients: { alg: string; key: string; header?: string; apu?: Uint8Array; apv?: Uint8Array; p2c?: number; p2sLen?: number }[] = [];
    for (const [i, r] of recipientsIn.entries()) {
      const recipient = rec<(typeof recipients)[number]>({
        alg: str(r["alg"]),
        key: text.at("input", "recipients", i, "key"),
      });
      const header = text.opt("input", "recipients", i, "header");
      if (header !== undefined) recipient.header = header;
      if (Object.hasOwn(r, "apu_b64u")) recipient.apu = await decode(api, r["apu_b64u"], "apu_b64u");
      if (Object.hasOwn(r, "apv_b64u")) recipient.apv = await decode(api, r["apv_b64u"], "apv_b64u");
      if (typeof r["p2c"] === "number") recipient.p2c = r["p2c"];
      if (typeof r["p2s_len"] === "number") recipient.p2sLen = r["p2s_len"];
      add(recipients, recipient);
    }
    const opts = rec<{ enc: string; recipients: typeof recipients; protectedHeader?: string; sharedUnprotectedHeader?: string; aad?: Uint8Array; compress?: boolean }>({
      enc: str(input["enc"]),
      recipients,
    });
    const protectedHeader = text.opt("input", "protected");
    if (protectedHeader !== undefined) opts.protectedHeader = protectedHeader;
    const shared = text.opt("input", "unprotected");
    if (shared !== undefined) opts.sharedUnprotectedHeader = shared;
    if (Object.hasOwn(input, "aad_b64u")) opts.aad = await decode(api, input["aad_b64u"], "aad_b64u");
    if (input["compress"] === true) opts.compress = true;
    // Key mode (compact, one recipient): the recipient's key as a key object (ADR 0075 §2).
    const only = recipients[0];
    const keyed = keys.keyMode && only !== undefined ? { ...opts, recipients: [{ ...only, key: (await keys.key(only.key)) as Key }] as const } : undefined;
    const encrypted = await lib(api, () =>
      keyed !== undefined
        ? api.jweEncryptCompact(plaintext, keyed)
        : serialization === "compact"
          ? api.jweEncryptCompact(plaintext, opts)
          : api.jweEncryptJson(plaintext, opts, serialization as "general"),
    );
    const jwe: unknown = serialization === "compact" ? encrypted : parseOutput(encrypted, "the encrypted JSON JWE");
    const decryptWith = isObject(expect["decrypt_with"]) ? expect["decrypt_with"] : undefined;
    if (decryptWith === undefined) {
      out["jwe"] = jwe;
      return;
    }
    // Round trip (Rust `check_jwe_round_trip`): shape, decrypt with decrypt_with, same plaintext.
    const shapeOk =
      serialization === "compact"
        ? encrypted.split(".").length === 5
        : serialization === "flattened"
          ? isObject(jwe) && Object.hasOwn(jwe, "ciphertext") && !Object.hasOwn(jwe, "recipients")
          : isObject(jwe) && Array.isArray(jwe["recipients"]) && jwe["recipients"].length === recipients.length;
    if (!shapeOk) throw new HarnessError(`round trip: the output is not a ${serialization} JWE with ${recipients.length} recipient(s)`);
    const key = await checkedKey(keys, "round trip: decrypt_with's key", text.at("expect", "decrypt_with", "key"));
    const policy = { allowedAlgs: strs(decryptWith["allowed_algs"]), allowedEnc: strs(decryptWith["allowed_enc"]) };
    const decrypted = await check(api, "round trip: the encrypted JWE does not decrypt with decrypt_with", () =>
      serialization === "compact" ? api.jweDecryptCompact(encrypted, key, policy) : api.jweDecryptJson(encrypted, key, policy),
    );
    if (!bytesEqual(decrypted.plaintext, plaintext)) throw new HarnessError("round trip: the decrypted plaintext is not the encrypted one");
    out["decrypt_with"] = decryptWith;
  },

  // jwe.decrypt → jweDecryptCompact (string) / jweDecryptJson (object, as its text); RFC 7516 §5.2.
  "jwe.decrypt": async (api, input, _expect, text, out, keys) => {
    const key = await keys.key(text.at("input", "key"));
    const policy = jweDecryptOptions(input);
    const jwe = input["jwe"];
    const decrypted = await lib(api, () =>
      typeof jwe === "string" ? api.jweDecryptCompact(jwe, key, policy) : api.jweDecryptJson(text.at("input", "jwe"), key, policy),
    );
    out["plaintext_b64u"] = await encode(api, decrypted.plaintext);
    out["recipient"] = decrypted.recipientIndex;
  },

  // jwt.validate → jwtVerify / jwtVerifyWithJwks, or jwtDecryptNested(WithJwks) with `decrypt` (RFC 7519 §7.2).
  "jwt.validate": async (api, input, _expect, text, out, keys) => {
    const verified = await jwtValidate(api, input, ["input"], str(input["token"]), text, keys);
    out["claims"] = verified.claims;
    out["alg"] = verified.alg;
    // ADR 0029 §4: present exactly when a key set verified; 0 is an index, not "absent".
    if (verified.keyIndex !== undefined) out["key_index"] = verified.keyIndex;
  },

  // jwt.issue → jwtSign, then jwtEncryptNested with `encrypt` (RFC 7519 §7.1; ADR 0027 §7-§8).
  "jwt.issue": async (api, input, expect, text, out, keys) => {
    // Exactly the calls of the README "Binding runners" table, in order, and none of the runner's
    // own (no jwkParse pre-check, B02): jwtSign (which imports `key`, then parses `claims`), then
    // jwtEncryptNested with `encrypt` (which imports `encrypt.key`).
    const key = text.at("input", "key");
    const claims = text.at("input", "claims");
    const encrypt = isObject(input["encrypt"]) ? input["encrypt"] : undefined;
    const encryptKey = encrypt === undefined ? undefined : text.at("input", "encrypt", "key");
    const alg = str(input["alg"]);
    const opts = rec<{ alg: string; typ?: string; omitTyp?: boolean }>({ alg });
    // `typ`: absent → the core default JWT; null → omitted (RFC 7519 §5.1); a string → set.
    if (Object.hasOwn(input, "typ")) {
      if (input["typ"] === null) opts.omitTyp = true;
      else opts.typ = str(input["typ"]);
    }
    // Key mode: jwtSign with a key object; the nested encryption keeps JWK text (README "Key mode").
    const signingKey = await keys.key(key);
    let token = await lib(api, () => api.jwtSign(claims, signingKey, opts));
    let parts = 3;
    if (encrypt !== undefined && encryptKey !== undefined) {
      const signed = token;
      token = await lib(api, () =>
        api.jwtEncryptNested(signed, { enc: str(encrypt["enc"]), recipients: [{ alg: str(encrypt["alg"]), key: encryptKey }] }),
      );
      parts = 5;
    }
    if (token.split(".").length !== parts) throw new HarnessError(`the issued token is not ${parts} compact parts`);
    if (isObject(input["validate"])) {
      // Round trip (Rust `check_jwt_issue_round_trip`): validates, with the issued alg and claims.
      let verified;
      try {
        verified = await jwtValidate(api, input["validate"], ["input", "validate"], token, text, keys);
      } catch (e) {
        if (e instanceof LibraryError) throw new HarnessError(`round trip: the issued token does not validate with \`validate\` (${e.code})`);
        throw e;
      }
      if (verified.alg !== alg) throw new HarnessError(`round trip: validated with alg ${verified.alg}, issued with ${alg}`);
      if (!jsonEqual(verified.claims, input["claims"])) {
        throw new HarnessError(`round trip: validated claims ${JSON.stringify(verified.claims)} are not the issued ${claims}`);
      }
    }
    if (expect["ok"] === true && Object.hasOwn(expect, "token")) out["token"] = token;
  },
};

function parseOutput(text: string, what: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new HarnessError(`${what} does not parse as JSON`);
  }
}

/** A PEM/DER import result; an `oct` key fails the vector whatever it expects (RFC 8725 §2.1). */
function imported(jwk: JsonObject): JsonObject {
  if (jwk["kty"] === "oct") throw new HarnessError("a PEM or DER import returned an oct key (RFC 8725 §2.1)");
  return jwk;
}

/** Rust `generated_shape`: private, exactly the RFC members of `members`, imports back unchanged; then the shape. */
async function generatedShape(api: PolyjoseApi, jwk: JsonObject, members: Members): Promise<Out> {
  const kty = typeof jwk["kty"] === "string" ? jwk["kty"] : "";
  // RFC 7518 §6.4.1 (`oct` is always secret), §6.2.2.1 and RFC 8037 §2 (`d`), RFC 9964 §4 (`priv`).
  const isPrivate = kty === "oct" || Object.hasOwn(jwk, kty === "AKP" ? "priv" : "d");
  if (!isPrivate) throw new HarnessError("generate_for returned a public key");
  const names = Object.keys(jwk).sort();
  const expected = Object.hasOwn(members, kty) ? members[kty] : undefined;
  if (expected === undefined || !jsonEqual(names, [...expected])) {
    throw new HarnessError(`generate_for returned a JWK with members ${JSON.stringify(names)}`);
  }
  if (kty === "AKP") await checkAkpLengths(api, jwk);
  const again = await check(api, "the generated JWK does not import", () => api.jwkParse(JSON.stringify(jwk)));
  if (!jsonEqual(again, jwk)) throw new HarnessError("the generated JWK imports as a different key");
  const shape = rec<Out>({});
  for (const name of ["kty", "crv", "alg"]) if (Object.hasOwn(jwk, name)) shape[name] = jwk[name];
  if (typeof jwk["k"] === "string") shape["k_octets"] = (await decode(api, jwk["k"], "the generated k")).length;
  return shape;
}

/** Rust `check_akp_lengths`: what a shape can't say of a generated AKP key, its `pub` and `priv` lengths (README `keys.generate_for`). */
async function checkAkpLengths(api: PolyjoseApi, jwk: JsonObject): Promise<void> {
  const alg = jwk["alg"];
  const pubOctets = typeof alg === "string" && Object.hasOwn(AKP_PUB_OCTETS, alg) ? AKP_PUB_OCTETS[alg] : undefined;
  if (pubOctets === undefined) throw new HarnessError("generated an AKP key with an unexpected alg");
  const pub = await decode(api, str(jwk["pub"]), "the generated pub");
  const priv = await decode(api, str(jwk["priv"]), "the generated priv");
  if (pub.length !== pubOctets || priv.length !== 32) throw new HarnessError("generated an AKP key with a wrong pub or priv length");
}

/** Runs the expectation's `use_with` round trip on `jwk`, if it has one, and echoes it back as an output, as `verify_with` is. */
async function echoUseWith(api: PolyjoseApi, jwk: JsonObject, expect: Out, out: Out): Promise<void> {
  const useWith = isObject(expect["use_with"]) ? expect["use_with"] : undefined;
  if (useWith === undefined) return;
  await checkUseWith(api, jwk, useWith);
  out["use_with"] = useWith;
}

/**
 * Rust `check_use_with` (ADR 0034 §6; conformance/README.md `use_with`): every call is a check, so any
 * failure fails the vector. The other side is the key's public form, or the key itself for `oct`
 * (RFC 7518 §6.4).
 * - Without `enc`: a compact JWS (RFC 7515 §7.1) of `polyjose` under `{"alg": alg}`, verified with
 *   allow-list `[alg]` (RFC 7515 §5.1-§5.2).
 * - With `enc`: a compact JWE (RFC 7516 §7.1) of it to one recipient with `alg`, decrypted with the key
 *   and allow-lists `[alg]` and `[enc]` (RFC 7516 §5.1-§5.2).
 */
async function checkUseWith(api: PolyjoseApi, jwk: JsonObject, useWith: Out): Promise<void> {
  const alg = str(useWith["alg"]);
  const key = JSON.stringify(jwk);
  const other =
    jwk["kty"] === "oct" ? key : JSON.stringify(await check(api, "use_with: the key has no public form", () => api.jwkToPublic(key)));
  const enc = useWith["enc"];
  if (typeof enc !== "string") {
    const token = await check(api, "use_with: the key does not sign", () =>
      api.jwsSignCompact(USE_WITH_PAYLOAD, key, { protectedHeader: JSON.stringify({ alg }) }),
    );
    const verified = await check(api, "use_with: the signature does not verify", () =>
      api.jwsVerifyCompact(token, other, { allowedAlgs: [alg] }),
    );
    if (!bytesEqual(verified.payload, USE_WITH_PAYLOAD)) throw new HarnessError("use_with: the verified payload is not the signed one");
  } else {
    const token = await check(api, "use_with: encryption to the key fails", () =>
      api.jweEncryptCompact(USE_WITH_PAYLOAD, { enc, recipients: [{ alg, key: other }] }),
    );
    const decrypted = await check(api, "use_with: the key does not decrypt", () =>
      api.jweDecryptCompact(token, key, { allowedAlgs: [alg], allowedEnc: [enc] }),
    );
    if (!bytesEqual(decrypted.plaintext, USE_WITH_PAYLOAD)) throw new HarnessError("use_with: the decrypted plaintext is not the encrypted one");
  }
}

/** The decrypt options of `jwe.decrypt` and of a nested JWT's `decrypt` (Rust `jwe_policy`). */
function jweDecryptOptions(object: Out): JweDecryptOptions {
  const opts = rec<{
    allowedAlgs: string[];
    allowedEnc: string[];
    understoodCrit?: string[];
    maxInputLen?: number;
    maxRecipients?: number;
    maxPbes2Count?: number;
    maxDecompressedLen?: number;
  }>({ allowedAlgs: strs(object["allowed_algs"]), allowedEnc: strs(object["allowed_enc"]) });
  if (Object.hasOwn(object, "understood_crit")) opts.understoodCrit = strs(object["understood_crit"]);
  for (const [member, field] of [
    ["max_input_len", "maxInputLen"],
    ["max_recipients", "maxRecipients"],
    ["max_pbes2_count", "maxPbes2Count"],
    ["max_decompressed_len", "maxDecompressedLen"],
  ] as const) {
    const n = object[member];
    if (typeof n === "number") opts[field] = n;
  }
  return opts;
}

/**
 * The JWT verify options from `allowed_algs`, `now` and `policy` (Rust `jwt_policy`), member by
 * member. An absent member, or a boolean `false`, calls nothing (the library default stays).
 */
function jwtVerifyOptions(object: Out): JwtVerifyOptions {
  const policy = isObject(object["policy"]) ? object["policy"] : {};
  const opts = rec<{
    allowedAlgs: string[];
    now: number;
    issuers?: string[];
    audiences?: string[];
    subject?: string;
    leeway?: number;
    maxAge?: number;
    requiredClaims?: string[];
    allowMissingExp?: boolean;
    ignoreAudience?: boolean;
    typ?: string;
    anyTyp?: boolean;
    profile?: JwtVerifyOptions["profile"];
    maxKeyCandidates?: number;
  }>({ allowedAlgs: strs(object["allowed_algs"]), now: object["now"] as number });
  const typ = isObject(policy["typ"]) ? policy["typ"] : undefined;
  if (policy["profile"] !== undefined && typ?.["mode"] === "default") {
    throw new HarnessError(
      '`policy/typ/mode` "default" contradicts `policy/profile` "access_token", which requires typ at+jwt (RFC 9068 §4)',
    );
  }
  if (policy["issuer"] !== undefined) opts.issuers = typeof policy["issuer"] === "string" ? [policy["issuer"]] : strs(policy["issuer"]);
  if (policy["audience"] !== undefined) opts.audiences = strs(policy["audience"]);
  if (typeof policy["subject"] === "string") opts.subject = policy["subject"];
  if (typeof policy["leeway"] === "number") opts.leeway = policy["leeway"];
  if (typeof policy["max_age"] === "number") opts.maxAge = policy["max_age"];
  if (policy["require"] !== undefined) opts.requiredClaims = strs(policy["require"]);
  if (policy["allow_missing_exp"] === true) opts.allowMissingExp = true;
  if (policy["ignore_audience"] === true) opts.ignoreAudience = true;
  if (typ?.["mode"] === "exact") opts.typ = str(typ["value"]);
  if (typ?.["mode"] === "any") opts.anyTyp = true;
  // The vector's profile is passed as written, even a name the literal type doesn't allow, so
  // the core's answer (UnsupportedAlgorithm for any other name, ADR 0030 §4) is what it checks.
  if (typeof policy["profile"] === "string") opts.profile = policy["profile"] as JwtVerifyOptions["profile"];
  if (typeof policy["max_key_candidates"] === "number") opts.maxKeyCandidates = policy["max_key_candidates"];
  return opts;
}

/**
 * Validates `token` with a `jwt.validate` input or a `jwt.issue` `validate` object at `base`
 * (Rust `jwt_validation` + `jwt_verify`): the four facade forms are chosen by `decrypt` and by
 * `key` vs `jwks` (ADR 0030 §4). A nested JWT's result is its inner JWT.
 */
async function jwtValidate(
  api: PolyjoseApi,
  object: Out,
  base: (string | number)[],
  token: string,
  text: Text,
  keys: Keys,
): Promise<{ claims: JsonObject; alg: string; keyIndex?: number }> {
  const options = jwtVerifyOptions(object);
  const decrypt = isObject(object["decrypt"]) ? object["decrypt"] : undefined;
  const jwks = text.opt(...base, "jwks");
  if (decrypt !== undefined) {
    // The decrypt key first, then the verify key or set: the order the core imports them.
    const decryptKey = await keys.key(text.at(...base, "decrypt", "key"));
    const decryptOptions = jweDecryptOptions(decrypt);
    if (jwks === undefined) {
      const key = await keys.key(text.at(...base, "key"));
      return (await lib(api, () => api.jwtDecryptNested(token, decryptKey, decryptOptions, key, options))).inner;
    }
    const set = await keys.set(jwks);
    return (await lib(api, () => api.jwtDecryptNestedWithJwks(token, decryptKey, decryptOptions, set, options))).inner;
  }
  if (jwks === undefined) {
    const key = await keys.key(text.at(...base, "key"));
    return lib(api, () => api.jwtVerify(token, key, options));
  }
  const set = await keys.set(jwks);
  return lib(api, () => api.jwtVerifyWithJwks(token, set, options));
}

/** A round trip's key (`verify_with`, `decrypt_with`): as {@link Keys.key}, but a refusal fails the vector. */
async function checkedKey(keys: Keys, what: string, jwk: string): Promise<string | Key> {
  try {
    return await keys.key(jwk);
  } catch (e) {
    if (e instanceof LibraryError) throw new HarnessError(`${what} is refused (${e.code})`);
    throw e;
  }
}
