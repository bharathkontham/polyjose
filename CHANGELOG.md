# Changelog

All notable changes to polyjose are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and polyjose follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.0] - 2026-12-19

Post-quantum signatures and reusable keys. polyjose now signs and verifies with ML-DSA (RFC 9964) and imports `AKP` keys on every platform, and every binding gains key objects that parse a JWK once and are then passed to the operations instead of JWK text. **ML-DSA comes from the RustCrypto `ml-dsa` crate, which has not had an independent security audit**, and it needs much more thread stack than the other algorithms (see Security). This is a minor release because, on 0.x, a change to a binding's public API bumps the minor version: every binding adds API, and a few Rust conversions and imports now give a different result (see Changed). No existing function, type or signature was removed or renamed, and every existing algorithm signs, verifies, encrypts and decrypts as in 0.5.1, except that EdDSA verification now also rejects a non-canonical signature in a Rust build where `ed25519-dalek`'s `legacy_compatibility` feature is turned on (see Security).

### Added

- **ML-DSA signatures (RFC 9964), on every platform.** `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` (FIPS 204 ML-DSA with the empty context string, as RFC 9964 §5 requires) sign and verify in compact, flattened and general JSON JWS, alone or beside other signers, and in JWT signing and verification with one key or a JWK Set. Like every algorithm, they verify only when the allow-list names them. Signatures are 2420, 3309 and 4627 bytes and public keys 1312, 1952 and 2592 bytes, so tokens are much larger than with ECDSA. In the existing functions, keys stay JWK text and algorithms stay strings.
- **`AKP` keys (RFC 9964 §3–§4).** Import, export, `to_public`, RFC 7638 thumbprints (over `alg`, `kty` and `pub`, RFC 9964 §6) and JWK Set selection. `alg` is required and selects the parameter set, `pub` must have that set's length, and `priv` is the 32-byte seed, which must derive `pub`. The seed and the signing key expanded from it at import are wiped on drop and never appear in `Debug` output or errors. A JWK Set holds AKP keys beside RSA, EC and OKP keys; an AKP member that is malformed, or whose `alg` polyjose doesn't support, is skipped like any other unsupported key. `generate_for` (`jwk_generate_for_alg` in the bindings) creates an ML-DSA key from 32 bytes of the operating system's random number generator. ML-DSA keys have no PEM or DER form in polyjose, and there are no platform-held ML-DSA keys.
- **Hedged ML-DSA signing.** Every signature draws its 32-byte `rnd` from the operating system's random number generator (FIPS 204's default, hedged variant), so two signatures of the same input differ, and a failure is `RandomnessUnavailable`. There is no deterministic mode.
- **New dependency: RustCrypto `ml-dsa` 0.1.3**, with `module-lattice`, `shake`, `keccak` and `sponge-cursor`, default features off. It has no independent audit ([AUDITS.md](AUDITS.md)). polyjose tests it with the RFC 9964 Appendix A.1 examples, the Wycheproof ML-DSA suites, the NIST ACVP key generation vectors and a differential test against the independent `fips204` crate, which is a test-only dependency and never shipped.
- **Reusable key objects in JavaScript (`@polyjose/node`, `@polyjose/wasm`).** A key is parsed and checked once and then passed to the operations instead of JWK text, so repeated signing, verification and decryption skip the per-call JWK parse. `await Key.fromJwk(jwk, alg?)` and `await KeySet.fromJwks(jwks)` make one; every existing function that takes a `key` (or `decryptKey`, or a `jwks`) also accepts one, and so does the single recipient of `jweEncryptCompact`; anywhere else (a signer of `jwsSignFlattened` or `jwsSignGeneral`, the recipients of `jweEncryptJson`, `jwtEncryptNested` and a multi-recipient `jweEncryptCompact`, the JWK utilities) a key object is a `TypeError` that lists where one goes. No function was added or renamed. A key object returns public data only (`alg()`, `kty()`, `crv()`, `kid()`, `isPrivate()`, `publicJwk()`, `thumbprint()`), and an `alg` given at construction binds it to that one algorithm; verify and decrypt still need their allow-lists. Release it with `dispose()` or `using` (see Security).
- **Reusable key objects in Kotlin (Android, JVM) and Swift.** `Key.fromJwk(jwk, alg)` parses a JWK once (`alg`, optional, binds the key to one algorithm) and `KeySet.fromJwks(jwks)` a JWK Set; pass them to the new `jwsSignCompactWithKey`, `jwsVerifyCompactWithKey`, `jwsVerifyJsonWithKey`, `jweEncryptCompactWithKey` (one recipient, options in the new `JweEncryptWithKeyOptions`), `jweDecryptCompactWithKey`, `jweDecryptJsonWithKey`, `jwtSignWithKey`, `jwtVerifyWithKey`, `jwtVerifyWithKeySet`, `jwtDecryptNestedWithKey` and `jwtDecryptNestedWithKeySet` instead of JWK text, and each call skips the JWK parse and key checks. They take the same options and allow-lists and fail with the same codes as the JWK-text functions, which are unchanged. A key has the read-only members `alg()`, `kty()`, `crv()`, `kid()`, `isPrivate()`, `publicJwk()` and `thumbprint(hash)`, never returns private key material and prints none. `close()` (Kotlin `use {}` too) wipes the key as soon as no call is using it, and every later use throws `InvalidKey`, never crashes; a key may be used from several threads. The secret crosses into native memory once per key instead of once per call. On Kotlin, `Key`, `KeySet` and these functions are thin hand-written wrappers that keep the key alive through each call on every Android version; the generated `KeyHandle`, `KeySetHandle` and `…WithKeyHandle` names behind them are internal and not for use. Java calls the functions as static methods of `dev.polyjose.PolyjoseKeys`.
- **Reusable key objects on the Rust surface (`polyjose-surface`):** `key_from_jwk`, `key_set_from_jwks`, `KeyHandle` (with `share`, a second handle on the same key), the `…_with_key` and `…_with_key_set` operations, and `check_jwe_decrypt_options`, the decrypt options check alone.

### Changed

- **Rust: crypto dependencies are required by minimum version, not exact version** ([#47](https://github.com/bharathkontham/polyjose/issues/47)). The published crate now requires `sha2`, `hmac`, `p256`, `p384`, `p521`, `k256`, `ed25519-dalek`, `x25519-dalek`, `rsa`, `aes`, `aes-gcm`, `aes-kw`, `cbc` and `pbkdf2` as `x.y.z` instead of `=x.y.z`, with the same versions and features; the new `ml-dsa` and `curve25519-dalek` requirements follow the same rule. Cargo may therefore resolve newer compatible versions than the ones polyjose was tested with. A yanked patch release no longer stops a project without a lockfile from resolving polyjose, a Rust project can take an upstream security fix without waiting for a polyjose release, and an app that needs a newer compatible version of one of these crates can use polyjose alongside it. The versions in polyjose's own `Cargo.lock` are unchanged, so the prebuilt npm, Maven and Swift packages contain exactly the versions listed in `AUDITS.md`; a Rust project that wants exactly those versions locks them in its own `Cargo.lock`. polyjose 0.5.1 and earlier keep their exact requirements.
- **Rust: `SigningAlg::from("ML-DSA-44")` is no longer `SigningAlg::Unknown`.** `"ML-DSA-44"`, `"ML-DSA-65"` and `"ML-DSA-87"` now convert to the new variants, so code that matched them as `Unknown` must match the variants instead.
- **Rust: a single AKP JWK now imports.** `Jwk::from_json` and `Jwk::from_object` return an AKP key where they returned `UnsupportedAlgorithm` before.
- **Rust: a non-AKP JWK with `alg` `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` now fails import with `KeyAlgorithmMismatch`**, as any other `alg` its family cannot serve does (RFC 7517 §4.4). An `oct`, `RSA`, `EC` or `OKP` key with such an `alg` used to import, carrying the `alg` as an unknown value. The bindings behave the same way.
- **Faster EdDSA and ECDSA signing.** ES256, ES384, ES512, ES256K and EdDSA signing no longer derive the public key a second time: JWK import already derives it to check that the key pair matches, and polyjose now keeps the signing key built there instead of rebuilding it for every signature. EdDSA signatures are byte for byte the same, ECDSA signing still uses a hedged nonce and low S, and a mismatched key pair is still refused at import with the same error.
- **Faster repeated ML-DSA verification with one key.** An AKP key imported on its own (including a key object) decodes its public key at its first verification and keeps it for later ones. Keys taken from a JWK Set decode it on each attempt. Results and error codes are unchanged.
- **Package size.** ML-DSA makes the native libraries and the `.wasm` larger (the `.wasm` is about 900 KB raw, about 360 KB gzipped).

### Security

- **ML-DSA uses a crate without an independent audit.** RustCrypto `ml-dsa` 0.1.3 has not been independently audited (its own README says so, and [AUDITS.md](AUDITS.md) records it). polyjose's evidence for it is test evidence only (see Added), and polyjose has not measured its side-channel resistance. Weigh this before you rely on ML-DSA.
- **ML-DSA needs a large thread stack.** ML-DSA-87 needs about 345 KiB of free thread stack in a release build for key generation and private-key import, including a JWK or JWK Set member with an untrusted `priv`, which is expanded before a mismatch with `pub` rejects it; about 145 KiB to clone a private key, about 185 KiB to sign and about 145 KiB to verify. A debug build needs up to about 540 KiB. Parse untrusted JWK input and run ML-DSA operations only on a thread with at least that much free stack; these operations run on a 512 KiB thread in release builds. polyjose wipes the stack after each step that handles the seed or the expanded key; the wipe sizes are measured for the prebuilt packages' build profile (release with LTO and one codegen unit, opt-level `z` for the `.wasm`). A build from source with Cargo's default release profile has smaller margins, and one at `opt-level = 1` is not covered. The figures per parameter set are in the `AkpKey` API documentation and [SECURITY.md](SECURITY.md).
- **Behaviour change (hardening, Low, Rust applications only): EdDSA verification rejects a non-canonical S itself.** RFC 8032 §5.1.7 requires the S half of an Ed25519 signature to be below the group order L, so each valid signature has one encoding. polyjose relied on `ed25519-dalek` for that check, but if another crate in a Rust application enables `ed25519-dalek`'s `legacy_compatibility` feature, Cargo enables it for polyjose too, and `ed25519-dalek` then accepts S + L, a second encoding of a valid signature. That allowed no forgery and no change of content. polyjose now rejects S ≥ L with `InvalidSignature` in every feature set, using `curve25519-dalek` for the check: it was already in the dependency tree and is now also a direct dependency, required by minimum version (`5.1.0`). A token that such an application accepted before with a non-canonical S is now rejected. The prebuilt npm, Maven and Swift packages never enable that feature and are unaffected.
- **Key objects: release them explicitly to wipe the secret in time, especially on the JVM and in JavaScript.** A key object holds its parsed key, including any private key, until it is released. Call `close()` (Kotlin, Swift) or `dispose()` / `using` (JavaScript): the secret is wiped as soon as no operation in flight holds it, and every later use fails with `InvalidKey`. On the JVM, Android and in JavaScript, a key object that is never released is freed by the garbage collector at no predictable time (in JavaScript possibly never), and its secret stays in memory until then; in Swift it is freed when its last reference goes. A `KeySet` keeps the expanded signing key of any private ML-DSA member for as long as it lives, so build long-lived sets from public JWKs.
- **Private EdDSA and ECDSA signing keys** kept from import are held in a heap box, and polyjose wipes 16 KiB of dead stack after building or cloning one, so the stack copies made on the way are removed (best effort: a stack copy can remain; see [SECURITY.md](SECURITY.md)).

### API by platform

No existing function, type or signature was removed or renamed on any platform (`bindings/api-inventory.txt` only adds entries).

- **Rust (`polyjose`):** `jwa::SigningAlg::MlDsa44`, `SigningAlg::MlDsa65` and `SigningAlg::MlDsa87`; `jwk::KeyType::Akp`, `jwk::KeyMaterial::Akp` and `jwk::AkpKey` (with `alg`, `public_key` and `is_private`). The enums were already `#[non_exhaustive]`. Behaviour changes are listed under Changed and Security.
- **Node.js (`@polyjose/node`) and Web (`@polyjose/wasm`):** the `Key` and `KeySet` classes; the `key`, `decryptKey`, `verifyKey` and `jwks` arguments listed under Added also accept a key object. `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` and `AKP` keys in the existing functions.
- **Android and the JVM (`dev.polyjose:polyjose`, `polyjose-jvm`):** the `Key` and `KeySet` classes, the eleven `…WithKey` and `…WithKeySet` functions (static methods of `dev.polyjose.PolyjoseKeys` from Java) and the `JweEncryptWithKeyOptions` record. The generated `KeyHandle`, `KeySetHandle` and `…WithKeyHandle` / `…WithKeySetHandle` names are internal. ML-DSA and `AKP` keys in the existing functions.
- **Swift (`Polyjose`):** the `Key` and `KeySet` classes, the eleven `…WithKey` and `…WithKeySet` functions and the `JweEncryptWithKeyOptions` struct. ML-DSA and `AKP` keys in the existing functions. `Package.swift` points at the 0.6.0 XCFramework.

## [0.5.1] - 2026-12-16

A new Rust project can install polyjose again. RustCrypto yanked `p521` 0.14.0, which polyjose 0.5.0 and earlier pin exactly, so `cargo add polyjose` failed to resolve in a project without a lockfile; 0.5.1 pins `p521` 0.14.1. This release also updates dependencies for five advisories, none of which affects polyjose's prebuilt binaries, and adds `AndroidKeystoreKey.supports` on Android. No existing function, type or signature changed on any platform, and signing, verification, encryption and decryption return the same results as in 0.5.0.

### Added

- **Android: `AndroidKeystoreKey.supports(context, algorithm, strongBox, keySize)`** ([#38](https://github.com/bharathkontham/polyjose/issues/38), [#45](https://github.com/bharathkontham/polyjose/pull/45)). It answers whether `generate` would accept the algorithm, key size and StrongBox choice on this device's API level, without any Keystore operation. With `StrongBox.Required` it also checks that the device advertises StrongBox; with `StrongBox.Preferred` it allows the same fallback to the TEE as `generate`. `true` is no guarantee: the device can still refuse to generate the key, for example when StrongBox is busy. User authentication isn't checked, so `generate` can still refuse a `UserAuthentication` that the key kind or API level can't serve.

### Fixed

- **A project without a lockfile can resolve `polyjose` again** ([#47](https://github.com/bharathkontham/polyjose/issues/47)). RustCrypto yanked `p521` 0.14.0, which polyjose 0.5.0 and earlier pin exactly, so a fresh `cargo add polyjose` failed to resolve. Projects whose `Cargo.lock` already has `p521` 0.14.0 still resolve. polyjose now pins `p521` 0.14.1, which requires `ecdsa` 0.17.1. No API change, and ES256, ES384, ES512 and ES256K signing and verification behave as before.

### Security

- **Dependency updates for five advisories.** polyjose's prebuilt binaries (npm, Maven, Swift) are not affected. Rust users build polyjose from source, and such a build can be affected by RUSTSEC-2026-0620 when it enables AVX-512 IFMA (below). The lockfile now resolves `p521` 0.14.1, `ecdsa` 0.17.1, `serde` 1.0.230 and `pin-project-lite` 0.2.19, whose earlier versions were yanked, and `curve25519-dalek` 5.1.0 and `serde_json` 1.0.157 for the advisories below.
  - [RUSTSEC-2026-0662](https://rustsec.org/advisories/RUSTSEC-2026-0662) (`p521`/`ecdsa`): a P-521 key can leak when a prehash of 66 bytes or more is signed deterministically. polyjose never signs a caller-supplied prehash: ES512 hashes the signing input with SHA-512 (64 bytes) and hedges the RFC 6979 nonce with OS randomness. P-521 keys used only through polyjose don't need rotating for this advisory. If your own code, including a custom `PlatformKey`, signed with the same key, check the advisory.
  - [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620) (`curve25519-dalek` 5.0.0): its AVX-512 backend can give wrong results for attacker-chosen points. That backend is compiled in when the build enables AVX-512 IFMA (for example `-C target-cpu=native` on a CPU that has it) or selects it with a `--cfg`, and runs only on such a CPU; polyjose's prebuilt binaries enable neither. In an affected build, a valid Ed25519 signature could be rejected for a crafted public key, and such a key could be refused at JWK import; X25519 key agreement is unaffected. Fix: `cargo update -p curve25519-dalek`, which also works with polyjose 0.5.0.
  - [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649), [-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650) and [-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659) (`serde_json`): used only by polyjose's tests and build tools, never in a published library or package.

### API by platform

No existing function, type or signature changed on any platform (`bindings/api-inventory.txt` is unchanged).

- **Rust (`polyjose`):** unchanged. The `p521` requirement is now `=0.14.1` (see Fixed).
- **Node.js (`@polyjose/node`) and Web (`@polyjose/wasm`):** unchanged.
- **Android and the JVM (`dev.polyjose:polyjose`, `polyjose-jvm`):** the Android AAR adds `AndroidKeystoreKey.supports(context, algorithm, strongBox, keySize)`, which returns `Boolean`; `strongBox` defaults to `StrongBox.Off` and `keySize` to `null`. `polyjose-jvm` is unchanged.
- **Swift (`Polyjose`):** unchanged. `Package.swift` points at the 0.5.1 XCFramework.

## [0.5.0] - 2026-11-21

A new repository layout: every binding now lives under `bindings/` (ADR 0074). Nothing in the public API or in behaviour changed, and verification and decryption return the same results as in 0.4.0. This is a minor release because the layout of a source checkout changed, which is what SPM consumers and build-from-source scripts see; on 0.x, Cargo and npm treat a minor bump as the compatibility boundary, so a `^0.4.0` requirement stays on 0.4.0 until you change it.

### Changed

- **Repository layout; no API change.** Every binding now lives under `bindings/`:
  - `platforms/android` → `bindings/kotlin`, with the modules in `android/` (AAR), `jvm/` (jar) and `shared/`;
  - `platforms/swift` → `bindings/swift`;
  - `bindings/ffi` → `bindings/uniffi`;
  - `bindings/js` → `bindings/ts-common`, whose private, never-published package is renamed `@polyjose/ts-common`;
  - `conformance/schema.json` → `conformance/schema/vectors.schema.json`.

  New `ARCHITECTURE.md` and expanded `CONTRIBUTING.md`.

  No public API, behaviour, crate, npm package, Maven coordinate, Swift product or module changed. In the published artifacts:
  - the native libraries in the AAR, the JVM jar and the XCFramework embed source-file paths that now read `bindings/uniffi/…`;
  - comments in the npm packages' compiled facade and in the Maven sources jars name the new paths.

  If you build polyjose from source with your own scripts, update their paths.
- **Build guard (contributors only).** `scripts/check-no-cargo-config.sh`, which keeps any Cargo configuration out of the repository and its scripts, now also scans `bindings/kotlin` and `bindings/swift` and catches more spellings of a Cargo `--config` or rustc argument (quoted names, comments, argument lists and `@` argument files). It now reads argument lists by file: in a file that names both cargo and rustc, a quoted `--` or `@` argument fails, and `cargo rustc -- …` is caught under any name for cargo (`"$CARGO" rustc -- …`); it also no longer aborts under mawk on long lines. Nothing published changes.

### API by platform

No function, type, signature or error code changed on any platform (`bindings/api-inventory.txt` changes only in a comment).

- **Rust (`polyjose`):** unchanged.
- **Node.js (`@polyjose/node`) and Web (`@polyjose/wasm`):** unchanged.
- **Android and the JVM (`dev.polyjose:polyjose`, `polyjose-jvm`):** unchanged; the same Maven coordinates.
- **Swift (`Polyjose`):** unchanged; the same product and module. `Package.swift` points at the 0.5.0 XCFramework.

## [0.4.0] - 2026-11-16

Platform-held keys: sign and decrypt with a private key that the operating system holds and never exports, such as a Secure Enclave, Apple Keychain or Android Keystore key. This is a minor release because, on 0.x, a change to a binding's public API bumps the minor version: the Rust crate, Kotlin and Swift add the `PlatformKey` interface and its operations, and every binding adds three error codes. No existing function, type or signature changed, and verification and decryption with a JWK return the same results as in 0.3.0.

### Added

- **Platform-held keys** (ADR 0070, ADR 0071). `polyjose::PlatformKey` is an object-safe trait for a private key the operating system holds and never exports (the Secure Enclave, the Apple Keychain, the Android Keystore, a smart card or a KMS): the platform performs the private-key step, and polyjose does everything else. `PlatformKeyError` (`NotFound`, `UserAuthenticationRequired`, `Failed`) carries no payload. New siblings take `&dyn PlatformKey` where the existing functions take a private JWK: `jws::sign_compact_with_platform_key`, `jws::sign_flattened_with_platform_key` and `jws::sign_general_with_platform_key` (with `jws::PlatformSigner`), `jwt::sign_with_platform_key`, `jwe::decrypt_compact_with_platform_key`, `jwe::decrypt_json_with_platform_key` and `jwt::decrypt_nested_with_platform_key` (the inner JWT is verified with a JWK or a JWK Set, as before). A platform key serves ES256, ES384, ES512, RS256, RS384, RS512, PS256, PS384 and PS512 for signing, and ECDH-ES, ECDH-ES+A128KW/A192KW/A256KW on P-256, P-384 and P-521 and RSA-OAEP-256 for decryption; any other algorithm is `UnsupportedAlgorithm`. The allow-list and key binding run before the key is called, every signature is verified against the key's public JWK before it is returned, the `epk` is validated before ECDH, and the RSA-OAEP-256 substitute content key is drawn before the platform decrypts. The existing functions are unchanged.
- **Kotlin and Swift: the `PlatformKey` interface and six operations** (ADR 0071 §5). Kotlin code implements `interface PlatformKey` and Swift code `protocol PlatformKey` (`publicJwk()`, `algorithms()`, `sign(alg, signingInput)`, `agree(peerPublicKey)`, `decryptKey(alg, encryptedKey)`), throwing `PlatformKeyException` (Kotlin) or `PlatformKeyError` (Swift) with `NotFound`, `UserAuthenticationRequired` or `Failed`; any other exception counts as `Failed`, and its text is dropped. The new operations take such an object where the existing ones take a private JWK and reuse their option and result records: `jwsSignCompactWithPlatformKey`, `jwtSignWithPlatformKey`, `jweDecryptCompactWithPlatformKey`, `jweDecryptJsonWithPlatformKey`, `jwtDecryptNestedWithPlatformKey` and `jwtDecryptNestedWithPlatformKeyAndJwks`. Node and WASM don't have them. `bindings/api-inventory.txt` lists them as Kotlin and Swift only.
- **Swift: `AppleKey`** (ADR 0072 §1): a `PlatformKey` over a Secure Enclave or Apple Keychain key (Keychain keys are stored and protected by the OS, not hardware-bound).
- **Kotlin (Android): `AndroidKeystoreKey`** (ADR 0072 §2): a `PlatformKey` over an Android Keystore key, optionally in StrongBox.
- **Three error codes** (ADR 0071 §6), appended after `MultipleMatchingKeys` on every binding: `KeyNotFound` (no usable key, or the platform invalidated it), `UserAuthenticationRequired` (the user has not authenticated, cancelled, or can't: biometry locked out, not available or not enrolled, or no passcode set) and `PlatformKeyFailed` (any other platform-key failure while signing, including a signature that did not verify). Their messages are fixed text. Node and WASM list them and never raise them; `bindings/api-inventory.txt` and `conformance/schema.json` carry them.

### Changed

- **Documentation.** The `UserAuthenticationRequired` description now covers a user who can't authenticate (biometry locked out, not available or not enrolled, or no passcode set) as well as one who has not authenticated or cancelled, matching the code and the Swift README. The published guides on polyjose.dev follow once 0.4.0 is published (platform-key pages and install snippets).

### API by platform

No existing function, type or signature changed (`bindings/api-inventory.txt` only adds entries).

- **Rust (`polyjose`):** the `PlatformKey` trait and `PlatformKeyError`; `jws::sign_compact_with_platform_key`, `jws::sign_flattened_with_platform_key`, `jws::sign_general_with_platform_key` with `jws::PlatformSigner`; `jwt::sign_with_platform_key`; `jwe::decrypt_compact_with_platform_key`, `jwe::decrypt_json_with_platform_key` and `jwt::decrypt_nested_with_platform_key`. The error codes `KeyNotFound`, `UserAuthenticationRequired` and `PlatformKeyFailed`.
- **Node.js (`@polyjose/node`) and Web (`@polyjose/wasm`):** the three new error codes are listed and never raised. No new functions.
- **Android and the JVM (`dev.polyjose:polyjose`, `polyjose-jvm`):** `interface PlatformKey` and `PlatformKeyException`; `jwsSignCompactWithPlatformKey`, `jwtSignWithPlatformKey`, `jweDecryptCompactWithPlatformKey`, `jweDecryptJsonWithPlatformKey`, `jwtDecryptNestedWithPlatformKey` and `jwtDecryptNestedWithPlatformKeyAndJwks`; the three error codes. The Android AAR adds `AndroidKeystoreKey` (Android Keystore, optionally StrongBox).
- **Swift (`Polyjose`):** `protocol PlatformKey` and `PlatformKeyError`; the same six operations; the three error codes; `AppleKey` (Secure Enclave and Keychain keys). `Package.swift` points at the 0.4.0 XCFramework.

## [0.3.0] - 2026-11-16

Unverified decode utilities, and prebuilt Apple binaries for Apple silicon only. This is a minor release because, on 0.x, a breaking change bumps the minor version: every binding adds three functions and two types, and the Node.js, JVM and Swift packages no longer ship x86_64 macOS (and iOS Simulator) binaries. Nothing else in the public API changed, and verification and decryption return the same results as in 0.2.0.

### Added

- **Unverified decode utilities** (ADR 0069). `polyjose::util::decode_protected_header_unverified` reads the protected header of a compact JWS or JWE, `decode_jws_unverified` reads a compact JWS's protected header and payload, and `decode_jwt_unverified` reads a compact JWT's header and claims. They don't check the signature: anyone can write these values, so don't use them for authorization or trust decisions until you verify the token. They take only the token: no key, options or allow-list. They return `Header`, `UnverifiedJws` and `UnverifiedJwt`; the two structs are new types, not `jws::Verified` or `jwt::VerifiedJwt`, with no conversion between them. Parsing, the 1 MiB input limit and the error codes are verification's own up to the signature (ADR 0048 steps 1–5), so `none`, an unknown `alg` and an unknown `crit` entry are returned as data, and the JWT decode runs no `typ`, time or claim-value checks. The binding surface adds `decode_protected_header_unverified`, `decode_jws_unverified` and `decode_jwt_unverified` with the records `JwsUnverified` and `JwtUnverified`, and `bindings/api-inventory.txt` lists them. The conformance vectors add the operations `util.decode_protected_header`, `util.decode_jws` and `util.decode_jwt`.

### Changed

- **Security stance.** polyjose used to offer no way to read a token without verifying it. It now does, and the rule is that nothing unverified looks verified: the names say `unverified`, the results are their own types, and verification is unchanged (`none`, unknown `alg` and unknown `crit` are still refused there).

### Removed

Every prebuilt Apple binary is now arm64 (Apple silicon) only (ADR 0073). The Rust crates aren't changed for `x86_64-apple-darwin` and `x86_64-apple-ios`, but polyjose no longer builds or tests them.

- **Node: no `darwin-x64` addon** (ADR 0073 §2). `@polyjose/node` ships seven addons. On an Intel Mac, or with an x64 Node under Rosetta 2 on an Apple silicon Mac, loading fails with `ERR_POLYJOSE_ADDON_REFUSED`. Use `@polyjose/wasm` or an arm64 Node, or stay on 0.2.x.
- **JVM: no `darwin-x86-64` native** (ADR 0073 §2). `dev.polyjose:polyjose-jvm` carries four host natives, and its only macOS native is `darwin-aarch64`. An x86_64 JVM on macOS (an Intel Mac, or an x64 JDK under Rosetta 2) has no native in the jar. Stay on 0.2.x.
- **Swift: no x86_64 in the macOS and iOS Simulator libraries** (ADR 0073 §2). The XCFramework's libraries are now `macos-arm64` and `ios-arm64-simulator`, in place of `macos-arm64_x86_64` and `ios-arm64_x86_64-simulator`. A build that includes x86_64 (a universal macOS app, `swift build --arch x86_64`, or a generic `iOS Simulator` destination) fails to link with `Undefined symbols for architecture x86_64` (measured with Xcode 27.2). Set `EXCLUDED_ARCHS = x86_64` for macOS and `EXCLUDED_ARCHS[sdk=iphonesimulator*] = x86_64` for the iOS Simulator in your app target's build settings, or stay on 0.2.x. `rust-toolchain.toml` no longer installs the two x86_64 Apple targets.

### Fixed

- **JWE decryption no longer leaves copies of EC (P-256, P-384, P-521) or X25519 recipient private keys in memory** ([#31](https://github.com/bharathkontham/polyjose/issues/31)). The internal recipient key type is now boxed, so moving it copies no key bytes. The WASM memory tests found the copies, and they now also scan EC keys in their in-memory forms. In the release build of `@polyjose/wasm` no fragment of the recipient key remains. A debug build still shows one 8-byte fragment of an X25519 key, from `x25519-dalek`'s own Diffie-Hellman stack frames. The same change also removes the stray fragments of the A128KW key-encryption key that nested-JWT decryption (`jwtDecryptNested`, `jwtDecryptNestedWithJwks`) used to leave in the release build.

### API by platform

Every binding adds the three unverified decode functions and the two result types (`bindings/api-inventory.txt`). No existing function, type or signature changed.

- **Rust (`polyjose`):** `util::decode_protected_header_unverified`, `util::decode_jws_unverified` and `util::decode_jwt_unverified`, with the result types `util::UnverifiedJws` and `util::UnverifiedJwt`.
- **Node.js (`@polyjose/node`):** `decodeProtectedHeaderUnverified(token)`, `decodeJwsUnverified(jws)` and `decodeJwtUnverified(token)`, returning a header object, `JwsUnverified` and `JwtUnverified`. The package ships seven addons; `darwin-x64` is gone (see Removed).
- **Web (`@polyjose/wasm`):** the same three functions and two types as `@polyjose/node`.
- **Android and the JVM (`dev.polyjose:polyjose`, `polyjose-jvm`):** `decodeProtectedHeaderUnverified`, `decodeJwsUnverified` and `decodeJwtUnverified`, with the records `JwsUnverified` and `JwtUnverified`. `polyjose-jvm` has no `darwin-x86-64` native (see Removed).
- **Swift (`Polyjose`):** `decodeProtectedHeaderUnverified(token:)`, `decodeJwsUnverified(jws:)` and `decodeJwtUnverified(token:)`, with the structs `JwsUnverified` and `JwtUnverified`. The XCFramework's macOS and iOS Simulator libraries are arm64 only (see Removed). `Package.swift` points at the 0.3.0 XCFramework.

## [0.2.0] - 2026-11-11

RSA private keys: RSA signing, RSA-OAEP-256 decryption and RSA private-key import, in the Rust crate and in every binding. This is a minor release because, on 0.x, behaviour changes to the public API bump the minor version: inputs that 0.1 refused now work, some error codes changed, and the Rust RSA key type has a new name. No binding function, type or signature changed (`bindings/api-inventory.txt` is the same as in 0.1.2).

### Added

- **RSA signing:** `RS256`, `RS384`, `RS512`, `PS256`, `PS384` and `PS512` sign with an RSA private key, in compact and JSON JWS and when issuing a JWT (RFC 7518 §3.3, §3.5). `RS*` signatures are deterministic and match RFC 7515 Appendix A.2 exactly.
- **RSA-OAEP-256 decryption** (RFC 7518 §4.3), in compact and JSON JWE, with one or more recipients. A bad Encrypted Key is never reported as one: a random content key is used instead and the result is `DecryptionFailed`, like any other failure (RFC 7516 §11.5).
- **RSA private keys:** import from a JWK (all of `d`, `p`, `q`, `dp`, `dq` and `qi`; RFC 7518 §6.3.2), from PKCS#8 (`PRIVATE KEY`) and from PKCS#1 (`RSA PRIVATE KEY` and `KeyFormat::Pkcs1` DER); export as a JWK and as PKCS#8. The private members must belong to the key of `n` and `e`, the modulus must be 2048 to 8192 bits, and the key is wiped on drop and redacted in `Debug`. `RsaKey::is_private` tells a private RSA key from a public one, and `Jwk::to_public` drops the private members.
- **JWK Sets** keep an RSA private member as imported, as they already did for EC and OKP private keys, so a set can hold RSA-OAEP-256 decryption keys. Call `to_public` on each key before you publish a set.

### Changed

- **Behaviour change:** an RSA private JWK, PEM or DER key used to fail with `UnsupportedAlgorithm`; it now imports. A JWK Set with an RSA private member used to fail as a whole; it now keeps the member. Signing with RS*/PS* or decrypting RSA-OAEP-256 used to fail with `UnsupportedAlgorithm`; with a public key, both now fail with `KeyAlgorithmMismatch`.
- **Behaviour change:** a PKCS#1 RSAPrivateKey passed as PKCS#8 or SEC1 (by `KeyFormat` or by PEM label) is now `InvalidKey`, because the structure is wrong for the format. It used to be `UnsupportedAlgorithm`.
- **Behaviour change: PKCS#1 export of an RSA private key fails with `InvalidKey`**, in both DER and PEM, with the message "pkcs1 export writes the public key; call to_public first". PKCS#1 export always writes the RSAPublicKey (RFC 8017 Appendix A.1.1), so polyjose refuses rather than silently dropping the private part. A public key still exports as before. To export a private key, use PKCS#8 or a JWK.
- **Rust: `jwk::RsaPublicKey` is renamed `jwk::RsaKey`**, because it now also holds private keys. `RsaPublicKey` stays as a deprecated alias of `RsaKey` (`#[deprecated(since = "0.2.0")]`), so 0.1 code still compiles, with a warning.
  - **Migration:** replace `RsaPublicKey` with `RsaKey`.
- **Rust:** the `rsa` dependency is now `=0.10.0`, with only its `pkcs1v15` feature. `crypto-bigint` is now `0.7.11`.
- **Release builds:** every published artifact is the exact build that the release candidate run built and smoke-tested. The tag run no longer rebuilds anything: it signs, attests and drafts those bytes (ADR 0068).

### Security

- **Marvin (RUSTSEC-2023-0071) is patched.** `rsa` 0.10.0 is the first release the advisory lists as patched, and the `cargo deny` ignore for it is gone. RSA private-key operations go only through `rsa`'s blinded entry points, with randomness from the OS CSPRNG. Build checks (`check-deps.sh` and a symbol check on the compiled library) keep key generation, `RSA1_5`, unblinded paths and `rsa`'s `hazmat` API out, and they require `rsa`'s blinded core to be present wherever private-key code is.
- **Constant-time evidence:**
  - upstream's BINSEC verification (`cargo checkct`) of `rsa`'s constant-time code;
  - polyjose's own dudect-style Welch t-test, run natively and on wasm32. It compares valid with invalid RSA-OAEP-256 ciphertexts, and signing different messages, and has a positive control that must detect a known public-input difference.

  The signing test shows only that timing does not depend on the message. Both of its classes use the same key, so independence from the private key rests on `rsa`'s blinding. There is no Marvin-toolkit run, and the `rsa` 0.10 rewrite has no published independent audit.
- **Residual risk: zeroization inside `rsa` 0.10.0.** polyjose wipes its own copies of RSA private members, and `rsa`'s private key wipes itself on drop. But `rsa`'s big integers (`BoxedUint`) are `Zeroize`, not `ZeroizeOnDrop`. On the error paths of `PrivateKey::from_components` (a key that fails validation), and in some of its intermediate values, secret limbs may be freed without being wiped. This touches only rejected keys and transient values inside `rsa`. The fix belongs upstream.
- **Known deviations of `rsa` 0.10.0** (see SECURITY.md):
  - RSA-OAEP decryption does not check that the first octet of the encoded message is zero (RFC 8017 §7.1.2 step 3.g). This cannot help an attacker in JWE.
  - A private key whose two primes differ in size by more than the half-modulus width is refused on import with `InvalidKey`.
- **Bounded decryption cost:** each candidate RSA-OAEP-256 recipient costs one private-key build (validation and CRT precomputation) and one blinded private-key operation. A decrypt call tries at most `DecryptPolicy::max_recipients` of them, and there is no separate RSA budget. With keys of 4096 bits or more, give the key and the recipients a `kid`, which narrows the candidates (RFC 7516 §4.1.6), or lower `max_recipients`.
- Multi-prime RSA keys (`oth`, PKCS#1 version `multi`) are `UnsupportedAlgorithm`, and an RSA private JWK without its CRT members is `InvalidKey`. RSA key generation, `RSA-OAEP` (SHA-1) and `RSA1_5` are still not implemented, and no feature flag turns them on.

### API by platform

No binding adds, removes or changes a function, type or signature. In every binding, these existing entry points now accept RSA private keys, and their error codes change as described under Changed: key import and export, JWS and JWT signing, JWE decryption, and JWK Sets.

- **Rust (`polyjose`):** `jwk::RsaKey` is the new name of `jwk::RsaPublicKey`, which stays as a deprecated alias. `RsaKey::is_private` is new. RS*/PS* signing, RSA-OAEP-256 decryption and RSA private import work through the existing `jws`, `jwt`, `jwe` and `jwk` functions.
- **Node.js (`@polyjose/node`):** no change to `index.d.ts` or the `exports` map. Behaviour changes as above.
- **Web (`@polyjose/wasm`):** no change to the TypeScript declarations. Behaviour changes as above.
- **Android and the JVM (`dev.polyjose:polyjose`, `polyjose-jvm`):** no change to the Kotlin API. Behaviour changes as above.
- **Swift (`Polyjose`):** no change to the Swift API; only doc comments are regenerated. Behaviour changes as above. `Package.swift` points at the 0.2.0 XCFramework.

## [0.1.2] - 2026-11-10

A packaging and documentation release. The public API of every binding is unchanged from 0.1.1.

### Added

- **Rust:** the crate has its own crates.io README, with install, import and a quick start. Its examples are compiled and run as doctests, so they stay in step with the API.

### Changed

- **Node.js: `@polyjose/node` is now one package that contains the prebuilt addons for all 8 targets** (macOS arm64 and x64, Linux glibc and musl arm64 and x64, Windows arm64 and x64). It no longer has `optionalDependencies`, and the 8 `@polyjose/node-<platform>` packages are no longer published; they are deprecated on npm. The install now works with `--omit=optional` and in bundles built on one platform for another. The download is larger, about 23 MB unpacked instead of about 3 MB.
- **Node.js: the addon is loaded only from the package's own directory.** The loader resolves no module name and reads no environment variable. It loads `polyjose.<platform>.node` from its own package, checks the addon's SHA-256 against the pinned value, and refuses anything else with `ERR_POLYJOSE_ADDON_REFUSED`. `NODE_PATH`, ancestor `node_modules` directories and the `@polyjose/node-<platform>` packages no longer affect what loads.
- **Node.js, behaviour change: the `NAPI_RS_*` environment variables are ignored.** `NAPI_RS_NATIVE_LIBRARY_PATH` used to be accepted when it named the pinned addon, and `NAPI_RS_FORCE_WASI` and `NAPI_RS_WASI_FLAVOR` used to make the import throw. Now none of them has any effect, and the import never throws because of one.
  - **Migration:** remove `NAPI_RS_NATIVE_LIBRARY_PATH` from your environment; the bundled addon for your platform is always used. If you depended on `@polyjose/node-<platform>` directly, depend on `@polyjose/node` 0.1.2 instead. If you set `NAPI_RS_FORCE_WASI` to get a WebAssembly build, use `@polyjose/wasm`, which has the same API. Platforms outside the 8 targets are still refused, with a message that points at `@polyjose/wasm`.
- **Node.js on Windows embedders:** a host that napi-rs mapped to `win32-x64-gnu` (for example `node_target_type: shared_library`), which polyjose never shipped, now gets the `win32-x64-msvc` addon.
- **Docs:** every package README (crates.io, npm, Maven, Swift) is cut to install, import and a quick start, and links the full guide for its platform on polyjose.dev. The repository README links each platform's docs.
- **Swift:** `Package.swift` points at the 0.1.2 XCFramework, and its header no longer calls the binary target a placeholder.

### Security

- **Smaller Node.js loader surface.** The add-on loader no longer probes other packages, `NODE_PATH` or environment overrides, so nothing outside the installed `@polyjose/node` directory can influence which native code is loaded.
- **Publishing:** crates.io and npm packages are published by trusted publishing (GitHub OIDC) with provenance. No long-lived registry token is used.

### API by platform

- **Rust (`polyjose`):** no change.
- **Node.js (`@polyjose/node`):** no change to `index.d.ts` or the `exports` map. The internal `binding.cjs` backend, which was never a supported API, is no longer shipped.
- **Web (`@polyjose/wasm`):** no change.
- **Android and the JVM (`dev.polyjose:polyjose`, `polyjose-jvm`):** no change.
- **Swift (`Polyjose`):** no change.

## [0.1.1] - 2026-11-09

This is the first published release of polyjose; 0.1.0 was tagged but never published, because its release workflow did not create the draft release.

polyjose is a pure-Rust implementation of JOSE (JWS, JWE, JWK, JWT and JWA) for Rust, Node.js, the web (WebAssembly), Android and the JVM (Kotlin/Java), and Swift. All cryptography comes from RustCrypto and dalek crates, with no OpenSSL, `ring` or `aws-lc`. Every binding is built from the same Rust core and runs the same conformance vectors.

### Added

#### Algorithms (RFC 7518, RFC 8037, RFC 8812, RFC 9864)

- **JWS signing and verification:** `HS256`, `HS384`, `HS512`; `ES256` (P-256), `ES384` (P-384), `ES512` (P-521), `ES256K` (secp256k1); `Ed25519`, and `EdDSA` with Ed25519 keys.
- **JWS verification only:** `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` with RSA public keys of 2048 to 8192 bits.
- **JWE key management:** `dir`; `A128KW`, `A192KW`, `A256KW`; `A128GCMKW`, `A192GCMKW`, `A256GCMKW`; `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` on P-256, P-384, P-521 and X25519; `PBES2-HS256+A128KW`, `PBES2-HS384+A192KW`, `PBES2-HS512+A256KW`; `RSA-OAEP-256` for encryption only.
- **JWE content encryption:** `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512`, `A128GCM`, `A192GCM`, `A256GCM`.

#### JOSE features

- **JWS (RFC 7515):** compact, flattened JSON and general JSON serializations, including several signatures; detached payloads; unencoded payloads (`b64: false`, RFC 7797).
- **JWE (RFC 7516):** compact, flattened JSON and general JSON serializations, including several recipients; additional authenticated data; protected, shared unprotected and per-recipient headers.
- **JWT (RFC 7519):** signed tokens and nested (signed, then encrypted) tokens. Validation covers `exp`, `nbf`, `iat` with leeway and maximum age, issuer, audience, subject, required claims and `typ`, plus the RFC 9068 access-token profile (`at+jwt`). Verification can select its key from a JWK Set.
- **JWK (RFC 7517):** `oct`, `EC` (P-256, P-384, P-521, secp256k1), `OKP` (Ed25519, X25519) and `RSA` public keys; JWK Sets with key selection by `kid`, `alg` and `use`; public-key extraction; RFC 7638 thumbprints (SHA-256, SHA-384, SHA-512) and RFC 9278 thumbprint URIs.
- **Key generation** of `oct`, EC and OKP keys from the operating system's random number generator, by key type or by algorithm.
- **PEM and DER import and export:** PKCS#8 and SEC1 private keys and SubjectPublicKeyInfo public keys for EC and OKP; SubjectPublicKeyInfo and PKCS#1 public keys for RSA.
- **base64url** encoding and decoding (RFC 4648 §5).
- **Rust only:** JWE compression (`zip: DEF`) behind the opt-in `deflate` cargo feature, off by default. The bindings are built without it.

#### Platforms and API

- **Rust:** the `polyjose` crate on crates.io. MSRV 1.89, edition 2024, no `unsafe` code.
- **Node.js:** `@polyjose/node` on npm, a native addon with prebuilt binaries for macOS (arm64, x64), Linux glibc 2.28+ and musl (arm64, x64), and Windows (arm64, x64), published as eight `@polyjose/node-*` platform packages. ESM only (CommonJS can load it through `require(esm)`), Node.js 22.12 or later, TypeScript types included. Every operation returns a Promise and runs off the event loop. The package loads only the addon whose SHA-256 it was built with.
- **Web (WebAssembly):** `@polyjose/wasm` on npm, with the same API and TypeScript types as `@polyjose/node`. Entries for browsers (including Web Workers), Node.js 22.12 or later and Cloudflare Workers. It is tested on Node.js, headless Chrome and Cloudflare Workers (workerd). The module is integrity-checked before it is instantiated.
- **Android and the JVM (Kotlin and Java):** on Maven Central under the group `dev.polyjose`. `polyjose` is the Android AAR (minSdk 23; arm64-v8a, armeabi-v7a, x86_64, x86). `polyjose-jvm` is the desktop JVM jar (Java 17 bytecode) with native libraries for macOS (arm64, x64), Linux (arm64, x64) and Windows (x64). Consuming the Kotlin API needs a Kotlin 2.4 compiler.
- **Swift:** the Swift package `Polyjose` (SwiftPM, from this repository's `Package.swift`) with a prebuilt XCFramework, for iOS 16, macOS 13 and watchOS 9. Tests run on macOS and the iOS Simulator; for watchOS the package is build- and link-checked only.
- **One API on every binding:** utilities (`version`, `errorCodes`, `base64urlEncode`, `base64urlDecode`); JWK (`jwkParse`, `jwkToPublic`, `jwkThumbprint`, `jwkThumbprintUri`, `jwksSelect`, `jwkGenerateOct`, `jwkGenerateEc`, `jwkGenerateOkp`, `jwkGenerateForAlg`, `jwkFromPem`, `jwkFromDer`, `jwkToPem`, `jwkToDer`); JWS (`jwsSignCompact`, `jwsSignFlattened`, `jwsSignGeneral`, `jwsVerifyCompact`, `jwsVerifyJson`); JWE (`jweEncryptCompact`, `jweEncryptJson`, `jweDecryptCompact`, `jweDecryptJson`); JWT (`jwtSign`, `jwtVerify`, `jwtVerifyWithJwks`, `jwtEncryptNested`, `jwtDecryptNested`, `jwtDecryptNestedWithJwks`). Names are camelCase in JavaScript, Kotlin and Swift, and snake_case in Rust. Errors carry one of 17 stable codes, such as `InvalidSignature`, `AlgorithmNotAllowed` and `TokenExpired`.

### Fixed

- **Release workflow:** the `attest` and `draft` jobs of `release.yml`, and the `spm` check of `publish.yml`, now run when a job further up their chain was skipped by design (the Apple build is skipped in tag mode). For 0.1.0 both jobs were skipped, so the tag run created no build attestations and no draft release.

### Security

- **Explicit algorithm allow-lists.** Verify and decrypt always take the allowed algorithms (and, for JWE, the allowed `enc` values); the header's `alg` is never trusted on its own. `alg: none` is never accepted. Keys are bound to their algorithm family (RFC 8725).
- **Bounded inputs.** Limits on input length, signature and recipient count, JWK Set key candidates and, by default, the PBES2 iteration count (`p2c` at most 10,000 per token on decrypt). Unknown `crit` header parameters are rejected.
- **ECDH-ES:** the ephemeral public key must be on the recipient's curve and is validated before any key agreement.
- **Secrets:** key material is zeroized when dropped and is never put into `Debug` output or error messages. Kotlin and Swift records print their secret fields redacted.
- **Randomness** comes only from the operating system's random number generator.
- **Testing:** the RFCs' own test vectors (RFC 7515, 7516, 7517, 7518, 7519, the RFC 7520 cookbook, 7638, 7797, 8037, 9278), Wycheproof where it applies, one shared conformance suite run by every binding, two-way interop tests against panva/jose, and fuzzing of the parsers.
- **Audits:** polyjose itself has not been independently audited. [AUDITS.md](https://github.com/bharathkontham/polyjose/blob/main/AUDITS.md) lists which of the primitive crates have a published third-party audit, and which version line it covered.
- **Release integrity:** every release asset is listed in `SHA256SUMS`, signed with the release key in [`.github/keys/`](https://github.com/bharathkontham/polyjose/tree/main/.github/keys), and has a GitHub build attestation. The Maven artifacts are GPG-signed.

### Not supported in 0.1.1

- **RSA private-key operations.** There is no RS*/PS* signing, no RSA-OAEP-256 decryption and no RSA key generation, and RSA private keys are rejected on import (JWK, PEM and DER). The `rsa` crate's private-key operations are affected by [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) (the Marvin timing attack), which has no patched release. RSA private-key support is planned for a later release, once a stable `rsa` 0.10 is marked patched.
- **`RSA1_5` and `RSA-OAEP` (SHA-1)** key management, and SHA-1 thumbprints.
- **Ed448 and X448** keys.
- **JWE compression (`zip: DEF`) in the bindings.** It is a Rust-only, opt-in feature.
- **Encrypt-only JWTs.** A nested JWT must be signed, then encrypted.
- **Encrypted PKCS#8** keys and BER encodings in PEM/DER import.
- **Deno and Bun** are not tested for `@polyjose/wasm`.

## [0.1.0] - 2026-11-09

Tagged but not published (the release workflow created no draft release); superseded by 0.1.1.
