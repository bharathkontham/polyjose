/**
 * The backend contract: what each native layer (`@polyjose/node`'s napi-rs loader,
 * `@polyjose/wasm`'s wasm-bindgen glue) exports for the facade (ADR 0031 §1). Documented in
 * `bindings/ts-common/BACKEND.md`.
 *
 * - Every ADR 0030 §4 operation, camelCase, with the ADR's argument order.
 * - JSON-valued arguments and result fields are JSON **text**; the facade does the
 *   object↔JSON idiom (ADR 0030 §2). Rust parses with the core's strict I-JSON parser.
 * - Records are plain objects with camelCase fields. The facade only ever passes fields it has
 *   validated; an absent optional field is **left out** (never `undefined` or `null`: napi
 *   throws on `null`, research §3).
 * - Integers are already range-checked (u32 sizes and counts, safe-integer `now`), because
 *   wasm-bindgen coerces `-1` to `4294967295` (research §3).
 * - Results may be returned directly or as a Promise (napi `AsyncTask`). Errors are thrown or
 *   rejected with an object whose `code` is one of `errorCodes()` (ADR 0030 §5).
 * - `version()` and `errorCodes()` are synchronous; `ready()` is optional and awaited once,
 *   lazily, before the first call (WASM initialisation without top-level await).
 * - Key objects (ADR 0075, ADR 0076): `keyFromJwk` and `keySetFromJwks` return a handle
 *   ({@link BackendKey}, {@link BackendKeySet}) that owns the parsed key in Rust; the `…WithKey`
 *   operations take it in place of the JWK text. The facade's `Key` and `KeySet` hold the handles
 *   and never give them to the caller.
 */

/** A value or a Promise of it. */
export type MaybePromise<T> = T | Promise<T>;

export interface BackendJwkSelector {
  kid?: string;
  alg?: string;
  keyUse?: string;
}

export interface BackendJwsSignOptions {
  protectedHeader?: string;
  protectedB64u?: string;
  detached?: boolean;
}

export interface BackendJwsSigner {
  key: string;
  protectedHeader?: string;
  protectedB64u?: string;
  unprotectedHeader?: string;
}

export interface BackendJwsVerifyOptions {
  allowedAlgs: string[];
  detachedPayload?: Uint8Array;
  maxInputLen?: number;
  maxSignatures?: number;
}

export interface BackendJwsVerified {
  alg: string;
  payload: Uint8Array;
  protectedHeader?: string | null | undefined;
  unprotectedHeader?: string | null | undefined;
  signatureIndex: number;
}

export interface BackendJweRecipient {
  alg: string;
  key: string;
  header?: string;
  apu?: Uint8Array;
  apv?: Uint8Array;
  p2c?: number;
  p2sLen?: number;
}

export interface BackendJweEncryptOptions {
  enc: string;
  recipients: BackendJweRecipient[];
  protectedHeader?: string;
  sharedUnprotectedHeader?: string;
  aad?: Uint8Array;
  compress?: boolean;
}

export interface BackendJweDecryptOptions {
  allowedAlgs: string[];
  allowedEnc: string[];
  maxPbes2Count?: number;
  maxDecompressedLen?: number;
  maxInputLen?: number;
  maxRecipients?: number;
  understoodCrit?: string[];
}

export interface BackendJweDecrypted {
  plaintext: Uint8Array;
  header: string;
  protectedHeader?: string | null | undefined;
  sharedUnprotectedHeader?: string | null | undefined;
  recipientHeader?: string | null | undefined;
  aad?: Uint8Array | null | undefined;
  recipientIndex: number;
}

export interface BackendJwtSignOptions {
  alg: string;
  typ?: string;
  omitTyp?: boolean;
  accessToken?: boolean;
  header?: string;
}

/** `now` is always present: the facade reads the JS clock when the caller gives none (ADR 0030 §4). */
export interface BackendJwtVerifyOptions {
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
  profile?: string;
  maxKeyCandidates?: number;
  maxInputLen?: number;
}

export interface BackendJwtVerified {
  claims: string;
  header: string;
  alg: string;
  keyIndex?: number | null | undefined;
  kid?: string | null | undefined;
}

export interface BackendJwtNestedVerified {
  inner: BackendJwtVerified;
  outerHeader: string;
  recipientIndex: number;
}

export interface BackendJwsUnverified {
  protectedHeader: string;
  payload: Uint8Array;
}

export interface BackendJwtUnverified {
  header: string;
  claims: string;
}

/** The options of `jweEncryptCompactWithKey`: one recipient, whose key and `alg` are arguments (ADR 0075 §2). */
export interface BackendJweEncryptWithKeyOptions {
  enc: string;
  protectedHeader?: string;
  sharedUnprotectedHeader?: string;
  aad?: Uint8Array;
  compress?: boolean;
  header?: string;
  apu?: Uint8Array;
  apv?: Uint8Array;
  p2c?: number;
  p2sLen?: number;
}

/**
 * A key object's handle (ADR 0075 §1, ADR 0076 §1): the backend's `KeyHandle` class. Every member
 * is synchronous and returns public data only (ADR 0076 §5). `release()` drops the handle's
 * reference and is idempotent (ADR 0076 §3); afterwards every other member, and every `…WithKey`
 * operation given the handle, fails with `InvalidKey`. `share()` returns a second handle on the
 * same key with its own reference, which only its own `release()` drops.
 */
export interface BackendKey {
  alg(): string | null | undefined;
  kty(): string;
  crv(): string | null | undefined;
  kid(): string | null | undefined;
  isPrivate(): boolean;
  /** The public JWK as JSON text. */
  publicJwk(): string;
  /** `hash` is `undefined` when the caller gave none: the core default, SHA-256 (ADR 0054 §9). */
  thumbprint(hash: string | undefined): string;
  share(): BackendKey;
  release(): void;
}

/** A key set object's handle (ADR 0075 §1): the backend's `KeySetHandle` class. */
export interface BackendKeySet {
  share(): BackendKeySet;
  release(): void;
}

/** The functions a native layer provides (BACKEND.md). */
export interface Backend {
  /** Optional one-time initialisation, awaited lazily before the first call. */
  ready?(): Promise<void>;
  version(): string;
  errorCodes(): readonly string[];

  base64urlEncode(bytes: Uint8Array): MaybePromise<string>;
  base64urlDecode(text: string): MaybePromise<Uint8Array>;
  /** The protected header as JSON text. */
  decodeProtectedHeaderUnverified(token: string): MaybePromise<string>;
  decodeJwsUnverified(jws: string): MaybePromise<BackendJwsUnverified>;
  decodeJwtUnverified(token: string): MaybePromise<BackendJwtUnverified>;

  jwkParse(jwk: string): MaybePromise<string>;
  jwkToPublic(jwk: string): MaybePromise<string>;
  /** `hash` is `undefined` when the caller gave none: the core default, SHA-256 (ADR 0054 §9). */
  jwkThumbprint(jwk: string, hash: string | undefined): MaybePromise<string>;
  jwkThumbprintUri(jwk: string, hash: string | undefined): MaybePromise<string>;
  jwksSelect(jwks: string, selector: BackendJwkSelector): MaybePromise<string>;
  jwkGenerateOct(lenBytes: number): MaybePromise<string>;
  jwkGenerateEc(crv: string): MaybePromise<string>;
  jwkGenerateOkp(crv: string): MaybePromise<string>;
  jwkGenerateForAlg(alg: string): MaybePromise<string>;
  jwkFromPem(pem: string): MaybePromise<string>;
  jwkFromDer(der: Uint8Array, format: string): MaybePromise<string>;
  jwkToPem(jwk: string, format: string): MaybePromise<string>;
  jwkToDer(jwk: string, format: string): MaybePromise<Uint8Array>;

  jwsSignCompact(payload: Uint8Array, key: string, options: BackendJwsSignOptions): MaybePromise<string>;
  jwsSignFlattened(payload: Uint8Array, signer: BackendJwsSigner, detached: boolean): MaybePromise<string>;
  jwsSignGeneral(payload: Uint8Array, signers: BackendJwsSigner[], detached: boolean): MaybePromise<string>;
  jwsVerifyCompact(token: string, key: string, options: BackendJwsVerifyOptions): MaybePromise<BackendJwsVerified>;
  jwsVerifyJson(jws: string, key: string, options: BackendJwsVerifyOptions): MaybePromise<BackendJwsVerified>;

  jweEncryptCompact(plaintext: Uint8Array, options: BackendJweEncryptOptions): MaybePromise<string>;
  jweEncryptJson(plaintext: Uint8Array, options: BackendJweEncryptOptions, form: string): MaybePromise<string>;
  jweDecryptCompact(token: string, key: string, options: BackendJweDecryptOptions): MaybePromise<BackendJweDecrypted>;
  jweDecryptJson(jwe: string, key: string, options: BackendJweDecryptOptions): MaybePromise<BackendJweDecrypted>;

  jwtSign(claims: string, key: string, options: BackendJwtSignOptions): MaybePromise<string>;
  jwtVerify(token: string, key: string, options: BackendJwtVerifyOptions): MaybePromise<BackendJwtVerified>;
  jwtVerifyWithJwks(token: string, jwks: string, options: BackendJwtVerifyOptions): MaybePromise<BackendJwtVerified>;
  jwtEncryptNested(signedJwt: string, options: BackendJweEncryptOptions): MaybePromise<string>;
  jwtDecryptNested(
    token: string,
    decryptKey: string,
    decryptOptions: BackendJweDecryptOptions,
    key: string,
    verifyOptions: BackendJwtVerifyOptions,
  ): MaybePromise<BackendJwtNestedVerified>;
  jwtDecryptNestedWithJwks(
    token: string,
    decryptKey: string,
    decryptOptions: BackendJweDecryptOptions,
    jwks: string,
    verifyOptions: BackendJwtVerifyOptions,
  ): MaybePromise<BackendJwtNestedVerified>;

  // Key objects (ADR 0075 §1-§2): the constructors, then each operation's `…WithKey` twin, with
  // the twin's arguments but the handle in place of the JWK or JWK Set text.
  /** `alg` is `undefined` when the caller gave none: the key is bound to its family (ADR 0075 §3). */
  keyFromJwk(jwk: string, alg: string | undefined): MaybePromise<BackendKey>;
  keySetFromJwks(jwks: string): MaybePromise<BackendKeySet>;
  /** The decrypt options check of every decrypt (`AlgorithmNotAllowed` for an empty allow-list), alone. */
  checkJweDecryptOptions(options: BackendJweDecryptOptions): MaybePromise<unknown>;
  jwsSignCompactWithKey(payload: Uint8Array, key: BackendKey, options: BackendJwsSignOptions): MaybePromise<string>;
  jwsVerifyCompactWithKey(token: string, key: BackendKey, options: BackendJwsVerifyOptions): MaybePromise<BackendJwsVerified>;
  jwsVerifyJsonWithKey(jws: string, key: BackendKey, options: BackendJwsVerifyOptions): MaybePromise<BackendJwsVerified>;
  jweEncryptCompactWithKey(
    plaintext: Uint8Array,
    key: BackendKey,
    alg: string,
    options: BackendJweEncryptWithKeyOptions,
  ): MaybePromise<string>;
  jweDecryptCompactWithKey(token: string, key: BackendKey, options: BackendJweDecryptOptions): MaybePromise<BackendJweDecrypted>;
  jweDecryptJsonWithKey(jwe: string, key: BackendKey, options: BackendJweDecryptOptions): MaybePromise<BackendJweDecrypted>;
  jwtSignWithKey(claims: string, key: BackendKey, options: BackendJwtSignOptions): MaybePromise<string>;
  jwtVerifyWithKey(token: string, key: BackendKey, options: BackendJwtVerifyOptions): MaybePromise<BackendJwtVerified>;
  jwtVerifyWithKeySet(token: string, keySet: BackendKeySet, options: BackendJwtVerifyOptions): MaybePromise<BackendJwtVerified>;
  jwtDecryptNestedWithKey(
    token: string,
    decryptKey: BackendKey,
    decryptOptions: BackendJweDecryptOptions,
    key: BackendKey,
    verifyOptions: BackendJwtVerifyOptions,
  ): MaybePromise<BackendJwtNestedVerified>;
  jwtDecryptNestedWithKeySet(
    token: string,
    decryptKey: BackendKey,
    decryptOptions: BackendJweDecryptOptions,
    keySet: BackendKeySet,
    verifyOptions: BackendJwtVerifyOptions,
  ): MaybePromise<BackendJwtNestedVerified>;
}
