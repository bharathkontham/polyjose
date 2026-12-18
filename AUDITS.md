# Audits

This is polyjose's audit register. It records which of the cryptographic primitive crates
polyjose builds on have a published, independent third-party audit, and how that audit relates to
the version polyjose uses.

## polyjose itself

**polyjose itself has not been independently audited.** No third party has reviewed its JOSE
layer: its JSON, base64url and DER/PEM code, the Concat KDF, its key handling, or the way it
composes the primitives below. polyjose plans to seek a funded independent audit before 1.0.

polyjose's maintainers run internal security reviews during development. These are internal
reviews, not audits, and polyjose does not present them as audits.

## Primitive crates

One row per primitive crate: every crate that `crates/polyjose` depends on directly, plus the
arithmetic crates beneath the curves and RSA (`curve25519-dalek`, `crypto-bigint`).
`curve25519-dalek` is also a direct dependency, used only for the EdDSA s < L check
(`Scalar::from_canonical_bytes`, RFC 8032 §5.1.7). The version is the one `Cargo.lock` resolves: the version polyjose tests and ships in its prebuilt packages (npm,
Maven, Swift). A Rust project that builds polyjose from source can resolve a later compatible
release (see below). "None known" means that no published independent audit of the crate was
found. An audit of an earlier release line does not cover the version polyjose uses; the
notes say where that applies. Every other crate in the tree is listed in [CREDITS.md](CREDITS.md).

| Crate | Version | Third-party audit | Notes |
|---|---|---|---|
| `aes` | 0.9.4 | None known | |
| `aes-gcm` | 0.11.1 | [NCC Group, 2020](https://www.nccgroup.com/research/public-report-rustcrypto-aesgcm-and-chacha20pluspoly1305-implementation-review/) (for MobileCoin) | No significant findings. The review covered the 0.8 line; polyjose uses a later line. |
| `aes-kw` | 0.3.1 | None known | |
| `cbc` | 0.2.1 | None known | |
| `crypto-bigint` | 0.7.11 | [NCC Group, 2023](https://www.nccgroup.com/media/bq2gfxb3/_ncc_group_entropycryptography_e008526_report_2023-08-25_v10.pdf) (for Entropy) | Reviewed with `k256`. The review covered the 0.5 line (commits fde0661 and ad08a7e); polyjose uses a later line, which has diverged significantly since. |
| `curve25519-dalek` | 5.1.0 | [Quarkslab, 2019](https://blog.quarkslab.com/security-audit-of-dalek-libraries.html) (for Tari) | Minor issues only. A Scalar timing fix ([RUSTSEC-2024-0344](https://rustsec.org/advisories/RUSTSEC-2024-0344.html)) came later; polyjose uses a later line. |
| `ed25519-dalek` | 3.0.0 | None known | Quarkslab's 2019 dalek review covered this crate only marginally. [RUSTSEC-2022-0093](https://rustsec.org/advisories/RUSTSEC-2022-0093.html) (1.x line) was fixed after it. |
| `getrandom` | 0.4.3 | None known | |
| `hmac` | 0.13.0 | None known | |
| `k256` | 0.14.0 | [NCC Group, 2023](https://www.nccgroup.com/media/bq2gfxb3/_ncc_group_entropycryptography_e008526_report_2023-08-25_v10.pdf) (for Entropy) | Two high-severity findings, both fixed. The review covered the 0.13 line (commits 0f27814 and 5c829a4); polyjose uses a later line. |
| `ml-dsa` | 0.1.3 | None known | No independent audit (its README says so). GHSA-hcp2-x6j4-29j7 / [RUSTSEC-2025-0144](https://rustsec.org/advisories/RUSTSEC-2025-0144.html), GHSA-5x2r-hc65-25f9 and GHSA-h37v-hp6w-2pp8 affected only versions before 0.1.0 (pre-releases and release candidates); none affects 0.1.3. polyjose runs Wycheproof, RFC 9964 and ACVP keyGen vectors and a differential test against `fips204` (ADR 0077). |
| `p256` | 0.14.0 | None known | |
| `p384` | 0.14.0 | None known | |
| `p521` | 0.14.1 | None known | |
| `pbkdf2` | 0.13.0 | None known | |
| `rsa` | 0.10.0 | [Include Security, 2019](https://public.opentech.fund/documents/1907_OTF_DeltaChat_RPGP_RustRSA_GB_Report_v1.pdf) | One minor finding. The review predates [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) (the Marvin timing attack on private-key operations), which 0.10.0 is the first release to patch; the 0.10 rewrite has no published audit. Upstream checks its constant-time code with BINSEC; polyjose adds a dudect-style timing test of its RSA signing and RSA-OAEP-256 decryption. No Marvin-toolkit run. |
| `sha2` | 0.11.1 | None known | |
| `subtle` | 2.6.1 | [Quarkslab, 2019](https://blog.quarkslab.com/security-audit-of-dalek-libraries.html) (for Tari) | Part of the dalek review, which found no trivial time leak in the source or its compiled assembly at the time. polyjose uses a later release. |
| `x25519-dalek` | 3.0.0 | None known | Quarkslab's 2019 dalek review covered this crate only marginally. |
| `zeroize` | 1.9.1 | None known | |

## Platform key services

With a platform-held key (`PlatformKey`, ADR 0070), the operating system's key service performs
the private-key operation: a signature, an ECDH agreement or an RSA-OAEP-256 decryption. These
services are the Apple Security framework with the Secure Enclave, and the Android Keystore with
StrongBox, or any key service an app wraps itself (a smart card, a KMS).

**polyjose has not reviewed them**, and the audit rule for primitive crates above can't be applied
to them. Their constant-time and side-channel behaviour is the platform's. What the vendors
publish:

- **Apple:** [Apple Platform Security: Secure Enclave](https://support.apple.com/guide/security/sec59b0b31ff/web)
  and [Protecting keys with the Secure Enclave](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave).
- **Android:** [Hardware-backed Keystore](https://source.android.com/docs/security/features/keystore)
  and the [Android keystore system](https://developer.android.com/privacy-and-security/keystore).

What polyjose does instead (ADR 0070 §5): it verifies every signature a platform key returns
against the key's public JWK, in pure Rust, before it returns a token; a wrong Z or content key
fails the pure-Rust key unwrap or tag check and never yields a plaintext; and it reports where a
key lives only from the platform's own answer.

## How polyjose closes the gaps

- It runs the RFC test vectors, and Wycheproof where it applies, against the exact versions above,
  through its own JOSE layer.
- `cargo deny` checks the dependency tree against the RustSec advisory database.
- `Cargo.lock` fixes the exact version of every crate, so the prebuilt packages contain the
  versions listed above. A change to a crypto crate in the lockfile re-runs the full test suite and
  updates this file.
- The published crate requires each crypto crate it depends on directly by a tested minimum version
  (`x.y.z`, not `=x.y.z`), so a Rust project can pick up a later compatible release, such as a
  security fix or the replacement of a yanked version, without waiting for a polyjose release.
  Before each release, polyjose also runs its test suite and its minimum Rust version check against
  the newest compatible versions of that day; a version published upstream after that has not been
  tested by polyjose. A project that wants exactly the versions listed above locks them in its own
  `Cargo.lock`, for example with `cargo update -p <crate> --precise <version>`.
