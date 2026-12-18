/**
 * The `@polyjose/wasm` API: the shared facade bound to the wasm backend (BACKEND.md, "A package
 * entry"; ADR 0031 §1). Every runtime entry re-exports exactly this module, so the package has
 * one export list and one set of declarations, which the `types` condition points at
 * (ADR 0047).
 */
import { createApi, type Key as KeyObject, type KeySet as KeySetObject } from "./facade/api.js";
import { backend } from "./backend.js";

export const {
  version,
  errorCodes,
  base64urlEncode,
  base64urlDecode,
  decodeProtectedHeaderUnverified,
  decodeJwsUnverified,
  decodeJwtUnverified,
  jwkParse,
  jwkToPublic,
  jwkThumbprint,
  jwkThumbprintUri,
  jwksSelect,
  jwkGenerateOct,
  jwkGenerateEc,
  jwkGenerateOkp,
  jwkGenerateForAlg,
  jwkFromPem,
  jwkFromDer,
  jwkToPem,
  jwkToDer,
  jwsSignCompact,
  jwsSignFlattened,
  jwsSignGeneral,
  jwsVerifyCompact,
  jwsVerifyJson,
  jweEncryptCompact,
  jweEncryptJson,
  jweDecryptCompact,
  jweDecryptJson,
  jwtSign,
  jwtVerify,
  jwtVerifyWithJwks,
  jwtEncryptNested,
  jwtDecryptNested,
  jwtDecryptNestedWithJwks,
  PolyjoseError,
  Key,
  KeySet,
} = createApi(backend);

export { ERROR_CODES } from "./facade/api.js";
export type * from "./facade/api.js";
// The key object classes are values above and types here (ADR 0075 §1): `let key: Key`.
export type Key = KeyObject;
export type KeySet = KeySetObject;
