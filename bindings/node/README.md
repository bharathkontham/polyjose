# @polyjose/node

polyjose for Node.js: JOSE (JWS, JWE, JWK and JWT; RFC 7515 to 7519) implemented in pure Rust and
loaded as a Node-API addon. All cryptography comes from the RustCrypto and dalek crates, with no
OpenSSL. Verify and decrypt always take an explicit algorithm allow-list, and `none` is never
accepted (RFC 8725).

## Install

```sh
npm install @polyjose/node
```

Prebuilt for macOS on Apple silicon (arm64), Linux (glibc and musl, x64 and arm64) and Windows
(x64 and arm64), see the docs for [platform support](https://polyjose.dev/reference/node/). On any
other platform, an Intel Mac included, the import refuses to load and names `@polyjose/wasm`,
which has the same API. Needs Node.js 22.12 or later.

## Import

The package is ESM:

```js
import { jwtSign, jwtVerify } from "@polyjose/node";
```

CommonJS code can load it too, through Node's `require(esm)`:

```js
const { jwtSign, jwtVerify } = require("@polyjose/node");
```

Every function returns a Promise, and the work runs on the libuv thread pool, so it doesn't block
the event loop. The API is the same as `@polyjose/wasm`'s.

## Quick start

Sign a JWT, then verify it with an explicit algorithm allow-list and the issuer and audience you
expect. `exp` is required and checked, with 60 seconds of leeway (RFC 8725 §3.8 to §3.10).

```js
import { jwkGenerateForAlg, jwkToPublic, jwtSign, jwtVerify, PolyjoseError } from "@polyjose/node";

// An ES256 key pair. The verifier needs only the public half.
const privateKey = await jwkGenerateForAlg("ES256");
const publicKey = await jwkToPublic(privateKey);

const now = Math.floor(Date.now() / 1000);
const token = await jwtSign(
  { iss: "https://issuer.example", sub: "user-123", aud: "https://api.example", exp: now + 300 },
  privateKey,
  { alg: "ES256" },
);

try {
  const verified = await jwtVerify(token, publicKey, {
    allowedAlgs: ["ES256"], // never trust the token's own `alg` (RFC 8725 §3.1)
    issuers: ["https://issuer.example"],
    audiences: ["https://api.example"],
  });
  console.log(verified.claims.sub); // "user-123"
} catch (err) {
  if (err instanceof PolyjoseError) console.error(err.code); // e.g. "TokenExpired"
  else throw err;
}
```

Encrypt to a recipient's public key, then decrypt, naming the algorithms you accept:

```js
import { jweDecryptCompact, jweEncryptCompact, jwkGenerateEc, jwkToPublic } from "@polyjose/node";

const recipientKey = await jwkGenerateEc("P-256");
const recipientPublicKey = await jwkToPublic(recipientKey);

const jwe = await jweEncryptCompact(new TextEncoder().encode("top secret"), {
  enc: "A256GCM",
  recipients: [{ alg: "ECDH-ES+A256KW", key: recipientPublicKey }],
});

const decrypted = await jweDecryptCompact(jwe, recipientKey, {
  allowedAlgs: ["ECDH-ES+A256KW"],
  allowedEnc: ["A256GCM"],
});
console.log(new TextDecoder().decode(decrypted.plaintext)); // "top secret"
decrypted.plaintext.fill(0); // results are plain data: wipe secret bytes, and never log them
```

Reuse a key: parse it once with `Key.fromJwk` and pass the key object as the `key` of
`jwsSignCompact`, `jwsVerifyCompact`, `jwsVerifyJson`, `jweDecryptCompact`, `jweDecryptJson`,
`jwtSign` or `jwtVerify`, the `decryptKey` or `key` of `jwtDecryptNested`, the `decryptKey` of
`jwtDecryptNestedWithJwks`, or the `key` of the only recipient of `jweEncryptCompact`.
`KeySet.fromJwks` parses a JWK Set once, for the `jwks` of `jwtVerifyWithJwks` and
`jwtDecryptNestedWithJwks`. Anywhere else a key object is a `TypeError`. A `KeySet` keeps the
expanded signing key of any private ML-DSA member for as long as it lives, so build a long-lived
set from public JWKs. Release a key object with `dispose()`, or let `using` do it, so its secret
is wiped; garbage collection alone may never run:

```js
import { Key, jwkGenerateForAlg, jwsSignCompact } from "@polyjose/node";

using key = await Key.fromJwk(await jwkGenerateForAlg("ES256"), "ES256"); // bound to ES256
for (const payload of payloads) {
  tokens.push(await jwsSignCompact(payload, key, { protectedHeader: { alg: "ES256" } }));
}
// key.dispose() runs here; any later use rejects with PolyjoseError code "InvalidKey"
```

## Documentation

- Getting started on Node.js: <https://polyjose.dev/start/node/>
- Platform support, how the addon is loaded, and handling secrets in results:
  <https://polyjose.dev/reference/node/>
- Guides (sign and verify, encrypt and decrypt, validate a JWT, keys): <https://polyjose.dev>
- Error codes: <https://polyjose.dev/concepts/errors/>
- Source and issues: <https://github.com/bharathkontham/polyjose>

## License

MIT; see [LICENSE](https://github.com/bharathkontham/polyjose/blob/main/LICENSE).
`THIRD-PARTY-NOTICES.txt` in the package lists the third-party code it contains.
