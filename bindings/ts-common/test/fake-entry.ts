// A package entry exactly as @polyjose/node and @polyjose/wasm write theirs (BACKEND.md), bound
// to the fake backend: the bound API is re-exported by destructuring createApi's result.
import { createApi, type Key as KeyObject, type KeySet as KeySetObject } from "../src/api.js";
import { fakeBackend } from "./fake-backend.js";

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
} = createApi(fakeBackend().backend);

export { ERROR_CODES } from "../src/api.js";
export type * from "../src/api.js";
// The key object classes are values above and types here (ADR 0075 §1): `let key: Key`.
export type Key = KeyObject;
export type KeySet = KeySetObject;
