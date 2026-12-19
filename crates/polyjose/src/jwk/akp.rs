//! `kty` `AKP` (Algorithm Key Pair, RFC 9964 §3–§4): ML-DSA-44, ML-DSA-65
//! and ML-DSA-87 keys (FIPS 204), ADR 0078 §2 and §6.
//!
//! An AKP key's structure depends on its `alg` (RFC 9964 §3: "The `alg` …
//! parameter is REQUIRED for all AKP keys"), so `alg` selects the parameter
//! set the way `crv` selects a curve for `EC` and `OKP`. The public key
//! `pub` is the FIPS 204 pkEncode output (Algorithm 22) and the private key
//! `priv` is the 32-octet seed ξ (RFC 9964 §4: "MUST be the seed and MUST
//! have a length of 32 bytes"). Expanded private keys are not accepted in
//! any form (RFC 9964 §4).
//!
//! A private key holds the seed, for export, and the `ml-dsa` crate's
//! `ExpandedSigningKey` built from it once, at import, where its public key
//! is compared with `pub` (RFC 9964 §7.4; ADR 0043 §3 applied to AKP,
//! ADR 0078 §6). Signing uses that key and never expands the seed again.
//!
//! A key imported on its own decodes `pub` (FIPS 204 Algorithm 23) at its
//! first verification and keeps the decoded key for later ones; a JWK Set
//! member decodes it for every verification (ADR 0081).

use std::sync::{Arc, Mutex};

use ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed,
    Signature, VerifyingKey,
};
use p256::elliptic_curve::rand_core::TryCryptoRng;
use subtle::ConstantTimeEq as _;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{REDACTED, SecretBox, optional_secret, required_str};
use crate::error::{Error, Result};
use crate::json::Object;
use crate::jwa::SigningAlg;
use crate::util::b64url_decode;

/// The parameter set an AKP key's `alg` names (RFC 9964 §3, §5).
///
/// RFC 9964 registers three `alg` values for AKP; any other `alg` on an AKP
/// key is well-formed but not supported (ADR 0078 §2 step 1, option C1),
/// including another family's name such as `ES256`, so a JWK Set that also
/// publishes a later AKP algorithm (SLH-DSA, FN-DSA) skips that member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum AkpAlg {
    /// `ML-DSA-44` (RFC 9964 §5; FIPS 204 Table 1, security category 2).
    MlDsa44,
    /// `ML-DSA-65` (RFC 9964 §5; FIPS 204 Table 1, security category 3).
    MlDsa65,
    /// `ML-DSA-87` (RFC 9964 §5; FIPS 204 Table 1, security category 5).
    MlDsa87,
}

impl AkpAlg {
    /// The parameter set whose registered name is exactly `alg`
    /// (case-sensitive, RFC 9964 §5 and the IANA JOSE registry).
    pub(crate) fn from_name(alg: &str) -> Option<AkpAlg> {
        match alg {
            "ML-DSA-44" => Some(AkpAlg::MlDsa44),
            "ML-DSA-65" => Some(AkpAlg::MlDsa65),
            "ML-DSA-87" => Some(AkpAlg::MlDsa87),
            _ => None,
        }
    }

    /// The `alg` string, exactly as registered (RFC 9964 §8.1).
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            AkpAlg::MlDsa44 => "ML-DSA-44",
            AkpAlg::MlDsa65 => "ML-DSA-65",
            AkpAlg::MlDsa87 => "ML-DSA-87",
        }
    }

    /// The JWS algorithm this parameter set is (RFC 9964 §5).
    pub(crate) fn signing_alg(self) -> SigningAlg {
        match self {
            AkpAlg::MlDsa44 => SigningAlg::MlDsa44,
            AkpAlg::MlDsa65 => SigningAlg::MlDsa65,
            AkpAlg::MlDsa87 => SigningAlg::MlDsa87,
        }
    }

    /// The length of `pub` in octets: the FIPS 204 public key size
    /// (Table 2: 1312, 1952 and 2592 bytes), 32 + 32·k·10 for k = 4, 6, 8.
    /// Every string of exactly this length decodes under pkDecode
    /// (FIPS 204 Algorithm 23: `rho` and ten-bit `t1` coefficients, all in
    /// range), so the length is the whole structural check of `pub`
    /// (RFC 9964 §7.3).
    pub(crate) fn public_key_len(self) -> usize {
        match self {
            AkpAlg::MlDsa44 => 1312,
            AkpAlg::MlDsa65 => 1952,
            AkpAlg::MlDsa87 => 2592,
        }
    }
}

/// The length of `priv`, the seed ξ, in octets (RFC 9964 §4; FIPS 204
/// Algorithm 1 draws ξ ∈ B³²).
pub(crate) const SEED_LEN: usize = 32;

/// An Algorithm Key Pair key (`kty` `AKP`, RFC 9964 §3) for ML-DSA: the
/// parameter set its `alg` names, the public key `pub` and, for a private
/// key, the seed `priv` with the signing key expanded from it.
///
/// Import has checked that `alg` is `ML-DSA-44`, `ML-DSA-65` or
/// `ML-DSA-87`, that `pub` has that parameter set's length, and that a
/// `priv` is 32 octets whose public key is `pub` (RFC 9964 §4, §7.3, §7.4;
/// ADR 0078 §2).
///
/// A private key also holds the `ml-dsa` crate's `ExpandedSigningKey`
/// (FIPS 204 Algorithm 6, ML-DSA.KeyGen_internal), built once at import,
/// whose public key import compared with `pub` (ADR 0078 §6). ML-DSA
/// signing uses that key, so no signature expands the seed again. The seed
/// stays for export.
///
/// The seed is held in a buffer that is wiped on drop, the expanded key is
/// wiped on drop by the crate's `zeroize` feature (ADR 0077 §1), and
/// `Debug` prints `"<redacted>"` instead of either.
///
/// # Verification
///
/// A key imported on its own ([`Jwk::from_json`](super::Jwk::from_json),
/// [`Jwk::from_object`](super::Jwk::from_object)) decodes `pub` (FIPS 204
/// Algorithm 23) once, at its first ML-DSA verification, and keeps the
/// decoded key for every later one; concurrent first verifications decode
/// once (ADR 0081 §1–§2). The decoded key is public, so it is not wiped
/// (ADR 0081 §3). A member of a [`JwkSet`](super::JwkSet) never keeps it
/// and decodes `pub` at each verification (ADR 0081 §4). A clone, and the
/// public part of a private key, start without it (ADR 0081 §5).
///
/// **Memory.** Once it has verified, a key holds the decoded public key
/// as well: about 24.7 / 43.2 / 73.9 KB more for ML-DSA-44 / ML-DSA-65 /
/// ML-DSA-87, on top of the 1.7 / 2.4 / 3.0 KB a public key holds before
/// (ADR 0081 Consequences).
///
/// # Stack
///
/// The `ml-dsa` crate builds the expanded key and signs with stack
/// temporaries of up to tens of kilobytes, and polyjose overwrites the
/// stack each such step used as soon as it returns, so that no copy of the
/// secret is left there (best-effort; see the `wipe` sizes in this
/// module's source). These steps need this much free stack below the
/// caller, for ML-DSA-44 / ML-DSA-65 / ML-DSA-87: the real depth reached
/// (not a requested thread size), the deeper of aarch64-apple-darwin and
/// wasm32, rounded up to 5 KiB, measured on 2026-12-18 (verification on
/// 2026-12-19, the first verification of a key, which decodes `pub`;
/// ADR 0081 §6). Release is the
/// optimized build (aarch64 with LTO, wasm32 at opt-level `z`), debug the
/// dev profile:
///
/// | Operation | Release build | Debug build |
/// |---|---|---|
/// | Private-key import (a JWK, or a JWK Set member, with `priv`) | 185 / 245 / 345 KiB | 320 / 415 / 540 KiB |
/// | Key generation (`keys::generate_for`) | 185 / 245 / 345 KiB | 315 / 410 / 540 KiB |
/// | Cloning a private key (`Clone` of [`Jwk`](super::Jwk), [`JwkSet`](super::JwkSet), [`KeyMaterial`](super::KeyMaterial) or `AkpKey`) | 85 / 115 / 145 KiB | 135 / 165 / 215 KiB |
/// | Signing (JWS, JWT) | 120 / 150 / 185 KiB | 240 / 320 / 400 KiB |
/// | Verification | 105 / 115 / 145 KiB | 115 / 150 / 185 KiB |
///
/// Verification and public keys hold no secret, so they wipe nothing:
/// importing a public key needs a few KiB, and verification only what the
/// crate's own computation uses. A verification after the first skips the
/// decode of `pub` and reaches no deeper than the first. Debug builds (with
/// `debug_assertions`) run unoptimized code and take larger wipes, so they
/// need more than the 512 KiB default of Apple's secondary threads.
///
/// The wipe sizes are measured for the prebuilt packages' build profile
/// (release with LTO and one codegen unit, opt-level `z` for wasm32): a
/// build from source with Cargo's default release profile has smaller
/// margins, and one at `opt-level = 1` is not covered (see the `wipe`
/// module's source).
///
/// **Untrusted input.** A JWK, or a JWK Set member, that carries `priv`
/// is expanded, and the stack wiped, before its derived public key is
/// compared with `pub` (RFC 9964 §7.4), so a forged or mismatched private
/// key costs the full private-key import above before it is rejected (or
/// skipped in a set). Do not parse JWK or JWK Set input from an untrusted
/// source on a thread with less free stack than that.
#[derive(Clone)]
pub struct AkpKey {
    alg: AkpAlg,
    public: Vec<u8>,
    private: Option<AkpPrivate>,
    /// `pub`, decoded at the first verification (ADR 0081 §1).
    decoded: DecodedPublic,
}

/// The decoded public key of an [`AkpKey`] (FIPS 204 Algorithm 23,
/// pkDecode of `pub`), one variant per parameter set: the key's `alg`
/// (ADR 0081 §1). Public material, so nothing to wipe (ADR 0081 §3).
enum MlDsaVerifyingKey {
    /// ML-DSA-44.
    MlDsa44(VerifyingKey<MlDsa44>),
    /// ML-DSA-65.
    MlDsa65(VerifyingKey<MlDsa65>),
    /// ML-DSA-87.
    MlDsa87(VerifyingKey<MlDsa87>),
}

/// Where an [`AkpKey`] keeps its decoded public key (ADR 0081 §1–§5).
///
/// - `slot` is empty until the key's first ML-DSA verification fills it.
///   That verification decodes `pub` while it holds the lock, so
///   concurrent first verifications decode once (ADR 0081 §2). Every
///   verification takes a reference-counted handle to the decoded key and
///   releases the lock before it checks the signature, so no lock is held
///   during signature verification.
/// - **Why a per-key lock and not a once-cell.** polyjose's core holds no
///   once-cell and no static at all, so nothing in it can carry
///   process-wide state that could switch the RNG (ADR 0005), and its
///   source scan bans them outright. A [`Mutex`] owned by each key is not
///   such state and needs no exemption from that scan.
/// - A poisoned lock is treated as an empty slot: the verification decodes
///   for itself, stores nothing and returns its normal result, never a
///   panic. Nothing panics while the lock is held (pkDecode, FIPS 204
///   Algorithm 23, accepts every `pub` of the length import checked).
/// - `set_member` is set for a member of a [`JwkSet`](super::JwkSet) at
///   its import, and such a key never fills `slot` (ADR 0081 §4).
/// - `Clone` gives an empty `slot` with the same `set_member`
///   (ADR 0081 §5), so a clone decodes again at its own first
///   verification.
/// - Neither is printed by `Debug` (ADR 0081 §5).
struct DecodedPublic {
    slot: Mutex<Option<Arc<MlDsaVerifyingKey>>>,
    set_member: bool,
}

impl DecodedPublic {
    /// An empty slot for a key imported on its own.
    fn new() -> DecodedPublic {
        DecodedPublic {
            slot: Mutex::new(None),
            set_member: false,
        }
    }
}

/// ADR 0081 §5: a clone starts with an empty slot and keeps the mark.
impl Clone for DecodedPublic {
    fn clone(&self) -> DecodedPublic {
        DecodedPublic {
            slot: Mutex::new(None),
            set_member: self.set_member,
        }
    }
}

/// A parameter set whose decoded public key [`MlDsaVerifyingKey`] holds.
trait KeptParams: MlDsaParams {
    /// `key` as the variant of this parameter set.
    fn wrap(key: VerifyingKey<Self>) -> MlDsaVerifyingKey;
    /// The key in `kept`, if it is this parameter set's variant.
    fn unwrap(kept: &MlDsaVerifyingKey) -> Option<&VerifyingKey<Self>>;
}

impl KeptParams for MlDsa44 {
    fn wrap(key: VerifyingKey<Self>) -> MlDsaVerifyingKey {
        MlDsaVerifyingKey::MlDsa44(key)
    }
    fn unwrap(kept: &MlDsaVerifyingKey) -> Option<&VerifyingKey<Self>> {
        match kept {
            MlDsaVerifyingKey::MlDsa44(key) => Some(key),
            _ => None,
        }
    }
}

impl KeptParams for MlDsa65 {
    fn wrap(key: VerifyingKey<Self>) -> MlDsaVerifyingKey {
        MlDsaVerifyingKey::MlDsa65(key)
    }
    fn unwrap(kept: &MlDsaVerifyingKey) -> Option<&VerifyingKey<Self>> {
        match kept {
            MlDsaVerifyingKey::MlDsa65(key) => Some(key),
            _ => None,
        }
    }
}

impl KeptParams for MlDsa87 {
    fn wrap(key: VerifyingKey<Self>) -> MlDsaVerifyingKey {
        MlDsaVerifyingKey::MlDsa87(key)
    }
    fn unwrap(kept: &MlDsaVerifyingKey) -> Option<&VerifyingKey<Self>> {
        match kept {
            MlDsaVerifyingKey::MlDsa87(key) => Some(key),
            _ => None,
        }
    }
}

/// The private part of an [`AkpKey`]: the seed and the signing key expanded
/// from it at import. Both exist together or not at all, so a private key
/// without its signing key cannot be represented.
#[derive(Clone)]
struct AkpPrivate {
    /// `priv`, the 32-octet seed ξ (RFC 9964 §4), for export. On the heap,
    /// so moving the key never copies it.
    seed: Zeroizing<Vec<u8>>,
    /// The expanded signing key of `seed`, whose public key import checked
    /// to be `pub` (ADR 0078 §6), on the heap ([`SecretBox`]).
    signing_key: MlDsaSigningKey,
}

/// How much dead stack is wiped after an ML-DSA expanded signing key is
/// built (at import and for a generated key's `pub`), after it is cloned,
/// and after it signs, per parameter set, in 8-octet words (see
/// [`SecretBox`] and `jwk::wipe_stack`).
///
/// FIPS 204 key generation (Algorithm 6) keeps its secret polynomial
/// vectors (s1, s2, t0 and their NTT forms: 24–47 KB for the three
/// parameter sets) and the expanded key it returns by value in stack frames
/// below the caller, far more than the 16 KiB that covers an EC or Ed25519
/// key; signing (Algorithm 7) keeps the mask y and its NTT form, c·s2 and
/// the rejected candidates there; a clone passes one by-value copy of the
/// expanded key through the stack on its way into the new box. Each of
/// these steps runs in an `#[inline(never)]` frame of its own for each
/// parameter set, so how deep it reaches does not depend on what the
/// optimiser merges across parameter sets.
///
/// **Measured** on 2026-12-18 with `ml-dsa` 0.1.3 and rustc 1.99.1, by
/// painting 900 KiB of stack below a probe frame, running one operation
/// through polyjose's public API and reading the stack back. The
/// operations: `Jwk::from_json` of a private key and `JwkSet::from_json`
/// of a set with a forged private member (key building),
/// `keys::generate_for` (key building, twice), `jws::sign_compact` and
/// `jwt::sign` (signing), and `Clone` of a `Jwk` and of a `JwkSet`
/// (cloning). The binaries: an aarch64-apple-darwin test binary in the
/// release profile (LTO, one codegen unit: the shipped native build) and
/// in the dev profile, and wasm32 under Node at opt-level `z` (the shipped
/// `.wasm` before wasm-opt) and in the dev profile. A step's depth is its
/// deepest write with every ML-DSA wipe set to zero, less the depth the
/// wipe starts at (the deepest write with the wipe on, less its size).
/// Each size is the smallest multiple of 16 KiB at least a third over the
/// deepest of the two optimized, or the two unoptimized, binaries; the
/// figures are next to each constant (aarch64 / wasm32, in KiB). With
/// these sizes, none of the following was found on the stack after any of
/// those operations, in full or as any 64-octet run: the seed, ρ′, K, s1,
/// s2, t0 and the NTT forms of the last three, and after signing y
/// (recomputed as z − c·s1 from the seed and the signature), its NTT form,
/// c·s1 and c·s2. Without the wipes, the same scan finds K, s1, s2, t0
/// and their NTT forms after building and cloning, and y and c·s2 after
/// signing, in every one of those binaries. On wasm32 the WASM memory test
/// (`bindings/wasm/tests/memory.rs`) checks the seed, ρ′, K and, after
/// signing, y, in the dev profile and at the shipped opt-level.
///
/// Builds without optimization use far more stack, so they get their own
/// figures, selected by `debug_assertions` (on in the dev and test
/// profiles), not by the optimization level: a release build with debug
/// assertions on takes the large unoptimized wipes, and a build at
/// opt-level 0 with debug assertions off takes the optimized ones, which
/// do not cover its deeper frames, so it may leave secret temporaries on
/// the stack. The free stack each operation needs, listed on [`AkpKey`],
/// is set by the wipes.
///
/// **Which builds the margins hold for.** The margins are measured for the
/// prebuilt packages' build profile: release with `lto = true` and
/// `codegen-units = 1` (the workspace `Cargo.toml`), and opt-level `z` for
/// the `.wasm`. An independent re-measurement of that profile (2026-12-18)
/// found every wipe at least 31% deeper than its step in the six native
/// libraries, from the static worst-case depth of each step's call tree in
/// their disassembly, and at least 51% in the `.wasm`, from the static
/// worst-case shadow-stack depth of the optimized module. Other profiles
/// leave less: Cargo's default release profile (no LTO, 16 codegen units)
/// leaves 21–33% on aarch64-apple-darwin (painted, as above), and about 8%
/// for ML-DSA-65 key building on x86_64 (static worst case); a build at
/// `opt-level = 1` is not covered, as key building there reaches 3–6 KiB
/// below its wipe. No secret was found on the stack after any operation in
/// any of these profiles. The release checklist runs
/// `scripts/check-mldsa-stack-depth.sh`, which fails when a step's static
/// depth in a shipped native library exceeds 75% of its wipe.
mod wipe {
    /// KiB to words.
    const fn words(kib: usize) -> usize {
        kib * 1024 / 8
    }

    /// The size for this build: `unoptimized` with `debug_assertions`,
    /// `optimized` otherwise.
    const fn pick(unoptimized: usize, optimized: usize) -> usize {
        if cfg!(debug_assertions) {
            words(unoptimized)
        } else {
            words(optimized)
        }
    }

    /// Building an ML-DSA-44 key: measured 126.4 / 106.6 KiB optimized
    /// (wipe margin 39%), 218.0 / 199.6 KiB unoptimized (39%).
    pub(super) const ML_DSA_44: usize = pick(304, 176);
    /// Building an ML-DSA-65 key: 171.3 / 149.9 KiB (40%), 300.7 / 277.4
    /// KiB (33%).
    pub(super) const ML_DSA_65: usize = pick(400, 240);
    /// Building an ML-DSA-87 key: 245.5 / 199.2 KiB (37%), 395.3 / 366.3
    /// KiB (34%).
    pub(super) const ML_DSA_87: usize = pick(528, 336);
    /// Cloning an ML-DSA-44 key: 52.6 / 34.1 KiB (52%), 86.8 / 83.9 KiB
    /// (47%).
    pub(super) const CLONE_ML_DSA_44: usize = pick(128, 80);
    /// Cloning an ML-DSA-65 key: 73.4 / 52.2 KiB (53%), 112.9 / 110.8 KiB
    /// (42%).
    pub(super) const CLONE_ML_DSA_65: usize = pick(160, 112);
    /// Cloning an ML-DSA-87 key: 99.7 / 70.2 KiB (44%), 149.5 / 148.7 KiB
    /// (39%).
    pub(super) const CLONE_ML_DSA_87: usize = pick(208, 144);
    /// Signing with an ML-DSA-44 key: 73.5 / 66.3 KiB (52%), 163.4 / 145.0
    /// KiB (37%).
    pub(super) const SIGN_ML_DSA_44: usize = pick(224, 112);
    /// Signing with an ML-DSA-65 key: 98.5 / 90.3 KiB (46%), 220.5 / 197.1
    /// KiB (38%).
    pub(super) const SIGN_ML_DSA_65: usize = pick(304, 144);
    /// Signing with an ML-DSA-87 key: 124.8 / 118.6 KiB (41%), 286.8 /
    /// 257.4 KiB (34%).
    pub(super) const SIGN_ML_DSA_87: usize = pick(384, 176);
}

/// The expanded signing key of a private [`AkpKey`], one variant per
/// parameter set, always the key's own (only [`parse_akp`] builds one).
/// Each wipes its secret polynomials on drop (`ml-dsa` 0.1.3
/// `impl Drop for ExpandedSigningKey` with the `zeroize` feature).
#[derive(Clone)]
enum MlDsaSigningKey {
    /// ML-DSA-44.
    MlDsa44(SecretBox<ExpandedSigningKey<MlDsa44>, { wipe::ML_DSA_44 }, { wipe::CLONE_ML_DSA_44 }>),
    /// ML-DSA-65.
    MlDsa65(SecretBox<ExpandedSigningKey<MlDsa65>, { wipe::ML_DSA_65 }, { wipe::CLONE_ML_DSA_65 }>),
    /// ML-DSA-87.
    MlDsa87(SecretBox<ExpandedSigningKey<MlDsa87>, { wipe::ML_DSA_87 }, { wipe::CLONE_ML_DSA_87 }>),
}

/// Every variant's `ExpandedSigningKey` wipes its secret on drop (`ml-dsa`
/// 0.1.3 with the `zeroize` feature implements `ZeroizeOnDrop` for it; the
/// compile-time check is in this module's tests).
impl ZeroizeOnDrop for MlDsaSigningKey {}

impl AkpKey {
    /// The JWS algorithm the key is for, its `alg` member (RFC 9964 §3,
    /// §5): [`SigningAlg::MlDsa44`], [`SigningAlg::MlDsa65`] or
    /// [`SigningAlg::MlDsa87`].
    pub fn alg(&self) -> SigningAlg {
        self.alg.signing_alg()
    }

    /// `pub`: the public key, the FIPS 204 pkEncode octets (Algorithm 22),
    /// 1312, 1952 or 2592 octets (RFC 9964 §3).
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Whether the private key `priv` is present (RFC 9964 §3: it "MUST NOT
    /// be present in public keys").
    pub fn is_private(&self) -> bool {
        self.private.is_some()
    }

    /// The parameter set.
    pub(crate) fn akp_alg(&self) -> AkpAlg {
        self.alg
    }

    /// `priv`, the 32-octet seed, if present (RFC 9964 §4).
    pub(crate) fn seed(&self) -> Option<&[u8]> {
        self.private.as_ref().map(|private| private.seed.as_slice())
    }

    /// Signs `message` with the expanded signing key built at import, the
    /// key of the seed whose public key is `pub` (ADR 0078 §6), with `rnd`
    /// from `rng` (FIPS 204 Algorithm 2, empty context, RFC 9964 §5;
    /// [`MlDsaSigningKey::sign`]). The seed is never expanded again.
    ///
    /// # Errors
    ///
    /// [`Error::KeyAlgorithmMismatch`] for a public key (key binding
    /// refuses one first), [`Error::RandomnessUnavailable`] if `rng` fails.
    pub(crate) fn sign<R: TryCryptoRng + ?Sized>(
        &self,
        message: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        let private = self.private.as_ref().ok_or(Error::KeyAlgorithmMismatch)?;
        private.signing_key.sign(message, rng)
    }

    /// Validates an ML-DSA signature over `message` with this key's `pub`
    /// (FIPS 204 Algorithm 3, ML-DSA.Verify, with the empty context,
    /// RFC 9964 §5).
    ///
    /// In order: the length of `pub` ([`Error::InvalidKey`]; import has
    /// checked it, so this cannot fail for an imported key), pkDecode of
    /// `pub` (FIPS 204 Algorithm 23, which every string of that length
    /// passes) or the decoded key kept from an earlier verification
    /// (ADR 0081 §1), sigDecode of `signature` (Algorithm 27), then
    /// ML-DSA.Verify. A key imported on its own decodes `pub` at its first
    /// verification and keeps it; a JWK Set member decodes it every time
    /// (ADR 0081 §4).
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidKey`] if `pub` is not the parameter set's length.
    /// - [`Error::InvalidSignature`] if the signature is not the parameter
    ///   set's length, does not decode (FIPS 204 Algorithm 27: a malformed
    ///   hint, Algorithm 21), fails the ‖z‖∞ < γ1 − β check (Algorithm 8;
    ///   the `ml-dsa` crate makes it when it decodes the signature), or
    ///   does not validate.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        match self.alg {
            AkpAlg::MlDsa44 => self.verify_with::<MlDsa44>(message, signature),
            AkpAlg::MlDsa65 => self.verify_with::<MlDsa65>(message, signature),
            AkpAlg::MlDsa87 => self.verify_with::<MlDsa87>(message, signature),
        }
    }

    /// [`AkpKey::verify`] on parameter set `P`, the key's `alg`.
    fn verify_with<P: KeptParams>(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let encoded = EncodedVerifyingKey::<P>::try_from(self.public.as_slice())
            .map_err(|_| Error::InvalidKey(PUBLIC_LEN))?;
        let decoded;
        let kept;
        let public = match self.kept::<P>(&encoded) {
            Some(handle) => {
                kept = handle;
                // `P` is the key's `alg`, so the slot only ever holds `P`'s
                // variant; any other would be a broken invariant, refused
                // without a panic.
                P::unwrap(&kept).ok_or(Error::KeyAlgorithmMismatch)?
            }
            None => {
                decoded = decode::<P>(&encoded);
                &decoded
            }
        };
        let signature = Signature::<P>::try_from(signature).map_err(|_| Error::InvalidSignature)?;
        if public.verify_with_context(message, &[], &signature) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }

    /// The decoded key kept in the slot, decoding and storing it first if
    /// the slot is empty (ADR 0081 §1–§2); the lock is released when this
    /// returns. `None` for a JWK Set member (ADR 0081 §4) and for a
    /// poisoned lock: the caller then decodes for this verification only.
    fn kept<P: KeptParams>(
        &self,
        encoded: &EncodedVerifyingKey<P>,
    ) -> Option<Arc<MlDsaVerifyingKey>> {
        if self.decoded.set_member {
            return None;
        }
        let mut slot = self.decoded.slot.lock().ok()?;
        let kept = slot.get_or_insert_with(|| Arc::new(P::wrap(decode::<P>(encoded))));
        Some(Arc::clone(kept))
    }

    /// The public part: the same `alg` and `pub` without the seed and its
    /// signing key (RFC 9964 §3; ADR 0078 §2), with no decoded public key
    /// and the same JWK Set mark (ADR 0081 §5).
    pub(crate) fn to_public(&self) -> AkpKey {
        AkpKey {
            alg: self.alg,
            public: self.public.clone(),
            private: None,
            decoded: self.decoded.clone(),
        }
    }

    /// Marks the key as a JWK Set member, which never keeps its decoded
    /// public key (ADR 0081 §4).
    pub(crate) fn mark_set_member(&mut self) {
        self.decoded.set_member = true;
    }
}

/// pkDecode of `encoded` (FIPS 204 Algorithm 23), with the expansion of
/// the public matrix that the `ml-dsa` crate does there.
fn decode<P: MlDsaParams>(encoded: &EncodedVerifyingKey<P>) -> VerifyingKey<P> {
    #[cfg(test)]
    crate::test_counters::ml_dsa_public_decodes::tick();
    VerifyingKey::<P>::decode(encoded)
}

impl core::fmt::Debug for AkpKey {
    /// `alg`, the length of `pub` (its value is public but 1312 to 2592
    /// octets long) and, for a private key, `priv` as `"<redacted>"`.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut s = f.debug_struct("AkpKey");
        s.field("alg", &self.alg.as_str())
            .field("pub_len", &self.public.len());
        if self.private.is_some() {
            s.field("priv", &REDACTED);
        }
        s.finish()
    }
}

/// The only secrets, the seed and the expanded signing key, are a
/// [`Zeroizing`] buffer and an `ExpandedSigningKey`, which wipes itself on
/// drop.
impl ZeroizeOnDrop for AkpKey {}

/// Detail for an AKP `pub` of the wrong length for its `alg`.
const PUBLIC_LEN: &str = "pub has the wrong length for alg";
/// Detail for an AKP `priv` that is not 32 octets.
const SEED_LEN_WRONG: &str = "priv must be 32 octets";
/// Detail for an AKP `priv` whose public key is not `pub`.
pub(crate) const PRIVATE_MISMATCH: &str = "AKP private key priv does not match pub";

/// `kty` `AKP` (RFC 9964 §3–§4) with `alg` already resolved to `alg`
/// ([`super::key_kind`], ADR 0078 §2 step 1).
///
/// The checks run in this order, each with its own detail (ADR 0078 §2
/// steps 2–3):
///
/// 1. `pub` is present and a string ([`Error::InvalidKey`]), canonical
///    unpadded base64url ([`Error::InvalidBase64`], RFC 7515 §2), and
///    exactly [`AkpAlg::public_key_len`] octets ([`Error::InvalidKey`],
///    RFC 9964 §7.3: "all algorithm-related key parameters MUST be
///    validated").
/// 2. `priv`, if present, is a string ([`Error::InvalidKey`]), canonical
///    base64url ([`Error::InvalidBase64`]) and exactly 32 octets
///    ([`Error::InvalidKey`]; RFC 9964 §4, §7.3: "the seed length check
///    MUST be performed").
/// 3. Last, the public key derived from `priv` (FIPS 204 Algorithm 6) must
///    be `pub`, compared in constant time ([`Error::InvalidKey`];
///    RFC 9964 §7.4 warns that mismatched parameters can lead "to private
///    key compromise"; ADR 0043 §3, ADR 0078 §2 option D1).
///
/// **A private key is expanded once, here.** The expansion that derives
/// the public key for step 3 is the signing key the [`AkpKey`] keeps
/// (ADR 0078 §6).
pub(crate) fn parse_akp(object: &Object, alg: AkpAlg) -> Result<AkpKey> {
    let public = b64url_decode(required_str(
        object,
        "pub",
        "pub is missing",
        "pub must be a string",
    )?)?;
    if public.len() != alg.public_key_len() {
        return Err(Error::InvalidKey(PUBLIC_LEN));
    }
    // RFC 9964 §3: `priv` is present for private keys only.
    let seed = optional_secret(object, "priv", "priv must be a string")?;
    if seed.as_ref().is_some_and(|seed| seed.len() != SEED_LEN) {
        return Err(Error::InvalidKey(SEED_LEN_WRONG));
    }
    let private = match seed {
        None => None,
        Some(seed) => {
            let signing_key = MlDsaSigningKey::new(alg, &seed, &public)
                .ok_or(Error::InvalidKey(PRIVATE_MISMATCH))?;
            Some(AkpPrivate { seed, signing_key })
        }
    };
    Ok(AkpKey {
        alg,
        public,
        private,
        decoded: DecodedPublic::new(),
    })
}

impl MlDsaSigningKey {
    /// The expanded signing key of the 32-octet `seed` on `alg`'s parameter
    /// set (FIPS 204 Algorithm 6, ML-DSA.KeyGen_internal), if its public key
    /// is `public` (RFC 9964 §7.4, ADR 0043 §3); `None` otherwise, or for a
    /// seed that is not 32 octets.
    ///
    /// The public key is derived from the expanded key
    /// (`ExpandedSigningKey::verifying_key`, then pkEncode, FIPS 204
    /// Algorithm 22) and compared with `public` with `subtle`'s
    /// constant-time equality, since it is computed from the secret.
    ///
    /// # Secrets (best-effort)
    ///
    /// `seed` is borrowed, so polyjose makes no copy of it. The `ml-dsa`
    /// crate builds the expanded key, and its secret polynomial vectors, by
    /// value on the stack; [`SecretBox::new_boxed`] boxes the key and then
    /// wipes the stack the expansion used ([`wipe`] sizes it per parameter
    /// set). A refused key is dropped, and so wiped, before that. The boxed
    /// key wipes its secrets on drop.
    fn new(alg: AkpAlg, seed: &[u8], public: &[u8]) -> Option<MlDsaSigningKey> {
        let seed = <&Seed>::try_from(seed).ok()?;
        #[cfg(test)]
        crate::test_counters::ml_dsa_expansions::tick();
        Some(match alg {
            AkpAlg::MlDsa44 => {
                MlDsaSigningKey::MlDsa44(SecretBox::new_boxed(|| expand(seed, public))?)
            }
            AkpAlg::MlDsa65 => {
                MlDsaSigningKey::MlDsa65(SecretBox::new_boxed(|| expand(seed, public))?)
            }
            AkpAlg::MlDsa87 => {
                MlDsaSigningKey::MlDsa87(SecretBox::new_boxed(|| expand(seed, public))?)
            }
        })
    }
}

impl MlDsaSigningKey {
    /// Signs `message` with this key (FIPS 204 Algorithm 2, ML-DSA.Sign,
    /// with the empty context string, RFC 9964 §5), the 32-octet `rnd`
    /// drawn from `rng` (the hedged variant; ADR 0078 §5), and returns the
    /// encoded signature (Algorithm 26, sigEncode).
    ///
    /// # Secrets (best-effort)
    ///
    /// The `ml-dsa` crate keeps the signing intermediates by value on the
    /// stack and does not wipe them: the private seed ρ'' (derived from the
    /// secret K), the masking vectors y, c·s1, c·s2 and every rejected
    /// candidate z, any of which with the signature can reveal s1. The
    /// signature is computed in an `#[inline(never)]` frame and the stack
    /// it used is wiped as soon as that frame returns, as at import
    /// ([`wipe`]). Each parameter set signs in a frame of its own
    /// ([`signed`]), so the wipe that follows covers that parameter set's
    /// frames, whatever the optimiser inlines.
    ///
    /// # Errors
    ///
    /// [`Error::RandomnessUnavailable`] if `rng` fails. The crate's
    /// randomized signer fails only then: the context is empty, never over
    /// its 255-octet limit, and its rejection-sampling loop has no other
    /// failure that can occur in practice (FIPS 204 §3.4, Appendix C: the
    /// loop runs a few times on average and its nonce space allows
    /// thousands of iterations).
    fn sign<R: TryCryptoRng + ?Sized>(&self, message: &[u8], rng: &mut R) -> Result<Vec<u8>> {
        match self {
            MlDsaSigningKey::MlDsa44(key) => {
                let signature = signed(key, message, rng);
                super::wipe_stack::<{ wipe::SIGN_ML_DSA_44 }>();
                signature
            }
            MlDsaSigningKey::MlDsa65(key) => {
                let signature = signed(key, message, rng);
                super::wipe_stack::<{ wipe::SIGN_ML_DSA_65 }>();
                signature
            }
            MlDsaSigningKey::MlDsa87(key) => {
                let signature = signed(key, message, rng);
                super::wipe_stack::<{ wipe::SIGN_ML_DSA_87 }>();
                signature
            }
        }
    }
}

/// [`MlDsaSigningKey::sign`]'s signing step on one parameter set (FIPS 204
/// Algorithm 2 with the empty context, RFC 9964 §5), in a frame of its own
/// so that every temporary lies in stack the caller then wipes. Not inlined
/// and generic over `P`, so each parameter set has a frame of its own: one
/// function that matched on the parameter set would be optimised into a
/// single frame as deep as the deepest parameter set's, below a wipe sized
/// for the smaller one (delta audit M1, 0036).
#[inline(never)]
fn signed<P: MlDsaParams, R: TryCryptoRng + ?Sized>(
    key: &ExpandedSigningKey<P>,
    message: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>> {
    key.sign_randomized(message, &[], rng)
        .map(|signature| signature.encode().to_vec())
        .map_err(|_| Error::RandomnessUnavailable)
}

/// [`MlDsaSigningKey::new`]'s expansion, run inside
/// [`SecretBox::new_boxed`]: the expanded key of `seed`, boxed as soon as
/// the crate returns it, if its encoded public key is `public`. A refused
/// key is dropped, and so wiped, here.
fn expand<P: MlDsaParams>(seed: &Seed, public: &[u8]) -> Option<Box<ExpandedSigningKey<P>>> {
    let key = Box::new(ExpandedSigningKey::<P>::from_seed(seed));
    let derived = key.verifying_key().encode();
    bool::from(derived.as_slice().ct_eq(public)).then_some(key)
}

/// The FIPS 204 public key (pkEncode, Algorithm 22) of the 32-octet `seed`
/// on `alg`'s parameter set: the AKP `pub` of a generated key (RFC 9964
/// §3; ADR 0078 §7).
///
/// # Secrets (best-effort)
///
/// The expanded key is built and dropped (and so wiped) inside an
/// `#[inline(never)]` frame of its own per parameter set ([`encoded`]),
/// and the stack it used is wiped as soon as that frame returns, as
/// [`SecretBox::new`] does at import.
pub(crate) fn public_key_of_seed(alg: AkpAlg, seed: &[u8; SEED_LEN]) -> Vec<u8> {
    let seed = Seed::cast_from_core(seed);
    match alg {
        AkpAlg::MlDsa44 => {
            let public = encoded::<MlDsa44>(seed);
            super::wipe_stack::<{ wipe::ML_DSA_44 }>();
            public
        }
        AkpAlg::MlDsa65 => {
            let public = encoded::<MlDsa65>(seed);
            super::wipe_stack::<{ wipe::ML_DSA_65 }>();
            public
        }
        AkpAlg::MlDsa87 => {
            let public = encoded::<MlDsa87>(seed);
            super::wipe_stack::<{ wipe::ML_DSA_87 }>();
            public
        }
    }
}

/// [`public_key_of_seed`]'s expansion on one parameter set (FIPS 204
/// Algorithm 6, then pkEncode, Algorithm 22), in a frame of its own so that
/// every temporary lies in stack the caller then wipes: not inlined, and
/// one per parameter set, like [`signed`].
#[inline(never)]
fn encoded<P: MlDsaParams>(seed: &Seed) -> Vec<u8> {
    ExpandedSigningKey::<P>::from_seed(seed)
        .verifying_key()
        .encode()
        .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR 0078 §6: the type that holds the expanded
    /// key wipes it on drop. A compile-time check: it does not build if
    /// `ml-dsa`'s `zeroize` feature is off (ADR 0077 §1).
    #[test]
    fn expanded_keys_are_zeroize_on_drop() {
        fn zeroize_on_drop<T: ZeroizeOnDrop>() {}
        zeroize_on_drop::<ExpandedSigningKey<MlDsa44>>();
        zeroize_on_drop::<ExpandedSigningKey<MlDsa65>>();
        zeroize_on_drop::<ExpandedSigningKey<MlDsa87>>();
        zeroize_on_drop::<MlDsaSigningKey>();
        zeroize_on_drop::<AkpKey>();
    }

    /// ADR 0081 §6: the kept decoded public key leaves an [`AkpKey`]
    /// shareable across threads and unwind boundaries. A compile-time
    /// check.
    const _: fn() = || {
        fn assert_shareable<
            T: Send + Sync + core::panic::UnwindSafe + core::panic::RefUnwindSafe,
        >() {
        }
        assert_shareable::<AkpKey>();
    };

    /// The decoded-key slot's lock poisoned by a panic while it is held
    /// (provoked here, without `unsafe`; nothing in polyjose panics there)
    /// is a miss: each verification decodes for itself, stores nothing and
    /// returns its normal result, never a panic (ADR 0081 §1). A clone
    /// starts with a fresh slot (ADR 0081 §5).
    #[test]
    fn a_poisoned_slot_is_a_miss() {
        use crate::rng::CryptoRngAdapter;
        use crate::test_counters::ml_dsa_public_decodes as decodes;

        let seed = [16u8; SEED_LEN];
        for alg in [AkpAlg::MlDsa44, AkpAlg::MlDsa65, AkpAlg::MlDsa87] {
            let public = public_key_of_seed(alg, &seed);
            let e = crate::util::b64url_encode;
            let json = format!(
                r#"{{"kty":"AKP","alg":"{}","pub":"{}","priv":"{}"}}"#,
                alg.as_str(),
                e(&public),
                e(&seed)
            );
            let jwk = super::super::Jwk::from_json(json.as_bytes()).expect("a valid AKP JWK");
            let super::super::KeyMaterial::Akp(key) = jwk.material() else {
                unreachable!("an AKP JWK has AKP material")
            };
            let sig = key
                .sign(b"input", &mut CryptoRngAdapter::os())
                .expect("the OS RNG works");
            let poisoned = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
                let _guard = key.decoded.slot.lock();
                std::panic::resume_unwind(Box::new("poison the slot"));
            }));
            assert!(poisoned.is_err());
            assert!(key.decoded.slot.is_poisoned(), "{alg:?}");
            let (results, n) = decodes::count(|| {
                [
                    key.verify(b"input", &sig),
                    key.verify(b"input", &sig),
                    key.verify(b"inpuT", &sig),
                ]
            });
            assert_eq!(results, [Ok(()), Ok(()), Err(Error::InvalidSignature)]);
            assert_eq!(n, 3, "{alg:?}: one decode per verification, none stored");
            let copy = key.clone();
            let (results, n) =
                decodes::count(|| [copy.verify(b"input", &sig), copy.verify(b"input", &sig)]);
            assert_eq!(results, [Ok(()), Ok(())]);
            assert_eq!(n, 1, "{alg:?}: the clone keeps its own decoded key");
        }
    }

    #[test]
    fn alg_names_and_lengths() {
        for (alg, name, len, signing) in [
            (AkpAlg::MlDsa44, "ML-DSA-44", 1312, SigningAlg::MlDsa44),
            (AkpAlg::MlDsa65, "ML-DSA-65", 1952, SigningAlg::MlDsa65),
            (AkpAlg::MlDsa87, "ML-DSA-87", 2592, SigningAlg::MlDsa87),
        ] {
            assert_eq!(AkpAlg::from_name(name), Some(alg));
            assert_eq!(alg.as_str(), name);
            assert_eq!(alg.public_key_len(), len);
            assert_eq!(alg.signing_alg(), signing);
        }
        for other in [
            "ml-dsa-44",
            "ML-DSA-44 ",
            "HashML-DSA-44",
            "SLH-DSA-SHA2-128s",
            "ES256",
            "",
        ] {
            assert_eq!(AkpAlg::from_name(other), None, "{other:?}");
        }
    }

    #[test]
    fn public_key_of_seed_has_the_fips_204_length() {
        for alg in [AkpAlg::MlDsa44, AkpAlg::MlDsa65, AkpAlg::MlDsa87] {
            let public = public_key_of_seed(alg, &[7; SEED_LEN]);
            assert_eq!(public.len(), alg.public_key_len());
            // The key whose public key it is: its expansion matches.
            assert!(MlDsaSigningKey::new(alg, &[7; SEED_LEN], &public).is_some());
            let mut other = public.clone();
            other[0] ^= 1;
            assert!(MlDsaSigningKey::new(alg, &[7; SEED_LEN], &other).is_none());
            assert!(MlDsaSigningKey::new(alg, &[7; 31], &public).is_none());
        }
    }
}
