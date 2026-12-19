// A scriptable fake of the backend contract (src/backend.ts, BACKEND.md). Every call is
// recorded twice: `args` as the arguments were at the call (byte arrays copied, because the facade
// wipes the copies it hands the backend once the call settles) and `received` exactly as passed.
// An operation without a scripted handler throws a plain Error (no `code`), which the
// facade passes through unchanged (0013 F12), so a test can never pass through an unscripted path silently.
import type { Backend } from "../src/backend.js";
import { ERROR_CODES } from "../src/error-codes.js";

/** Every ADR 0030 §4 operation in camelCase, copied from the ADR (not from src/). */
export const OPERATIONS = [
  "version",
  "errorCodes",
  "base64urlEncode",
  "base64urlDecode",
  "decodeProtectedHeaderUnverified",
  "decodeJwsUnverified",
  "decodeJwtUnverified",
  "jwkParse",
  "jwkToPublic",
  "jwkThumbprint",
  "jwkThumbprintUri",
  "jwksSelect",
  "jwkGenerateOct",
  "jwkGenerateEc",
  "jwkGenerateOkp",
  "jwkGenerateForAlg",
  "jwkFromPem",
  "jwkFromDer",
  "jwkToPem",
  "jwkToDer",
  "jwsSignCompact",
  "jwsSignFlattened",
  "jwsSignGeneral",
  "jwsVerifyCompact",
  "jwsVerifyJson",
  "jweEncryptCompact",
  "jweEncryptJson",
  "jweDecryptCompact",
  "jweDecryptJson",
  "jwtSign",
  "jwtVerify",
  "jwtVerifyWithJwks",
  "jwtEncryptNested",
  "jwtDecryptNested",
  "jwtDecryptNestedWithJwks",
] as const;

/** The backend's key-object operations (ADR 0075 §1-§2): backend contract, not public API. */
export const KEY_OPERATIONS = [
  "keyFromJwk",
  "keySetFromJwks",
  "checkJweDecryptOptions",
  "jwsSignCompactWithKey",
  "jwsVerifyCompactWithKey",
  "jwsVerifyJsonWithKey",
  "jweEncryptCompactWithKey",
  "jweDecryptCompactWithKey",
  "jweDecryptJsonWithKey",
  "jwtSignWithKey",
  "jwtVerifyWithKey",
  "jwtVerifyWithKeySet",
  "jwtDecryptNestedWithKey",
  "jwtDecryptNestedWithKeySet",
] as const;

export type Operation = (typeof OPERATIONS)[number] | (typeof KEY_OPERATIONS)[number];

/**
 * A fake `KeyHandle` (BACKEND.md "Key objects"): public metadata, a release count, and the
 * surface's `InvalidKey` ("key was released") from every member after `release()`. `share()`
 * makes a second handle on the same metadata with its own release count, recorded in `shares`.
 */
export interface FakeKeyMeta {
  alg?: string;
  kty: string;
  crv?: string;
  kid?: string;
  isPrivate: boolean;
  publicJwk: string;
}

export class FakeKeyHandle {
  released = 0;
  readonly #meta: FakeKeyMeta;
  constructor(meta: FakeKeyMeta) {
    this.#meta = meta;
  }
  #live(): FakeKeyMeta {
    if (this.released > 0) throw coded("InvalidKey", "invalid key: key was released");
    return this.#meta;
  }
  alg(): string | null {
    return this.#live().alg ?? null;
  }
  kty(): string {
    return this.#live().kty;
  }
  crv(): string | null {
    return this.#live().crv ?? null;
  }
  kid(): string | null {
    return this.#live().kid ?? null;
  }
  isPrivate(): boolean {
    return this.#live().isPrivate;
  }
  publicJwk(): string {
    return this.#live().publicJwk;
  }
  thumbprint(hash: string | undefined): string {
    this.#live();
    return `tp:${String(hash)}`;
  }
  share(): FakeKeyHandle {
    const shared = new FakeKeyHandle(this.#live());
    this.shares.push(shared);
    return shared;
  }
  readonly shares: FakeKeyHandle[] = [];
  release(): void {
    this.released++;
  }
}

/** A fake `KeySetHandle`, with `share()` as {@link FakeKeyHandle}'s. */
export class FakeKeySetHandle {
  released = 0;
  readonly shares: FakeKeySetHandle[] = [];
  share(): FakeKeySetHandle {
    if (this.released > 0) throw coded("InvalidKey", "invalid key: key was released");
    const shared = new FakeKeySetHandle();
    this.shares.push(shared);
    return shared;
  }
  release(): void {
    this.released++;
  }
}

export interface Call {
  readonly op: string;
  /** The arguments as they were at the call: byte arrays copied, lists and records rebuilt. */
  readonly args: readonly unknown[];
  /** The arguments exactly as the backend received them (the facade's copies, wiped later). */
  readonly received: readonly unknown[];
}

export type Handler = (...args: never[]) => unknown;

export interface FakeOptions {
  handlers?: Partial<Record<Operation, Handler>>;
  ready?: () => Promise<void>;
  errorCodes?: readonly string[];
}

export interface Fake {
  readonly backend: Backend;
  readonly calls: Call[];
  /** The calls of one operation. */
  of(op: Operation): Call[];
}

/** An Error like napi's and wasm-bindgen's: `code` and `message` set. */
export function coded(code: string, message: string): Error {
  const e = new Error(message) as Error & { code: string };
  e.code = code;
  return e;
}

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** RFC 4648 §5 base64url without padding (test helper; the facade never encodes itself). */
export function b64uEncode(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const n = ((bytes[i] ?? 0) << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    const chars = Math.min(4, Math.ceil(((bytes.length - i) * 8) / 6));
    for (let j = 0; j < chars; j++) out += ALPHABET[(n >> (18 - 6 * j)) & 63];
  }
  return out;
}

/** Strict canonical base64url decoding; throws `InvalidBase64` like the core. */
export function b64uDecode(text: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) throw coded("InvalidBase64", "invalid base64url");
  const bytes: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const c of text) {
    acc = (acc << 6) | ALPHABET.indexOf(c);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((acc >> bits) & 255);
    }
  }
  if ((acc & ((1 << bits) - 1)) !== 0) throw coded("InvalidBase64", "non-canonical base64url");
  return Uint8Array.from(bytes);
}

/** A deep copy of a backend argument as it is now. */
function snapshot(v: unknown): unknown {
  if (v instanceof Uint8Array) return Uint8Array.from(v);
  if (Array.isArray(v)) return v.map(snapshot);
  if (typeof v === "object" && v !== null) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, snapshot(x)]));
  return v;
}

export function fakeBackend(options: FakeOptions = {}): Fake {
  const calls: Call[] = [];
  const handlers = options.handlers ?? {};
  const defaults: Partial<Record<Operation, Handler>> = {
    version: () => "0.1.2",
    errorCodes: () => [...(options.errorCodes ?? ERROR_CODES)],
    base64urlEncode: ((bytes: Uint8Array) => b64uEncode(bytes)) as Handler,
    base64urlDecode: ((text: string) => b64uDecode(text)) as Handler,
    // The core's DecryptPolicy::new, its only failure (RFC 8725 §3.1).
    checkJweDecryptOptions: ((o: { allowedAlgs: string[]; allowedEnc: string[] }) => {
      if (o.allowedAlgs.length === 0 || o.allowedEnc.length === 0) throw coded("AlgorithmNotAllowed", "algorithm not allowed");
    }) as Handler,
  };
  const backend: Record<string, unknown> = {};
  for (const op of [...OPERATIONS, ...KEY_OPERATIONS]) {
    backend[op] = (...args: unknown[]) => {
      calls.push({ op, args: args.map(snapshot), received: args });
      const handler = handlers[op] ?? defaults[op];
      if (handler === undefined) throw new Error(`fake backend: ${op} is not scripted`);
      return (handler as (...a: unknown[]) => unknown)(...args);
    };
  }
  if (options.ready !== undefined) backend["ready"] = options.ready;
  return {
    backend: backend as unknown as Backend,
    calls,
    of: (op) => calls.filter((c) => c.op === op),
  };
}
