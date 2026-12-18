//! ML-DSA on small thread stacks.
//!
//! An ML-DSA-87 key generation, compact sign and verify through polyjose,
//! and the import of a JWK Set whose ML-DSA-87 member has a forged `priv`
//! (expanded and wiped before it is skipped), must run on a thread with a
//! 512 KiB stack in release builds, the smallest default thread stack
//! among polyjose's platforms (secondary threads on Apple platforms). Run
//! it with
//! `cargo test --release --locked -p polyjose --test mldsa_stack -- --nocapture`.
//!
//! **How much stack.** In a release build ML-DSA-87 needs about 345 KiB:
//! key generation and private-key import reach 337–341 KiB below the
//! caller, measured by painting the stack (2026-12-18; aarch64-apple-darwin
//! with LTO and wasm32 at opt-level `z`), most of it the wipe after the key
//! is built. The smallest passing thread size this test prints, 324 KiB for
//! ML-DSA-87 (164 and 228 KiB for ML-DSA-44 and ML-DSA-65), is the size
//! requested from the OS, which rounds it up (macOS) and puts the thread's
//! own frames above it, so it is lower than the real depth. Debug builds
//! keep the operations' locals unoptimized and wipe more stack after each
//! secret-handling step: ML-DSA-87 reaches about 540 KiB (smallest passing
//! thread 532 KiB; 308 and 404 KiB for ML-DSA-44 and ML-DSA-65), so a debug
//! build needs a larger thread than 512 KiB. Debug runs print their minima
//! and must pass on Rust's default 2 MiB test-thread stack. The per
//! operation figures are on `jwk::AkpKey`.
//!
//! A stack overflow aborts the whole process, so every attempt runs in a
//! child process: this test binary re-runs itself with only
//! [`child_probe`] selected and the operation, algorithm and stack size in
//! the environment, and the child's exit status is the result. The search
//! also prints, for ML-DSA-44/65/87, the smallest stack that passes (by
//! halving the interval to 4 KiB; the OS rounds a thread's stack up to
//! its page size).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a panic is a failed assertion

use std::process::{Command, Stdio};

use polyjose::header::Header;
use polyjose::jwa::SigningAlg;
use polyjose::jwk::JwkSet;
use polyjose::jws::{ProtectedHeader, SignOptions, VerifyOptions, sign_compact, verify_compact};
use polyjose::keys::generate_for;

const KIB: usize = 1024;
/// The environment variable that turns [`child_probe`] on:
/// `<operation>:<alg>:<bytes>`, the operation being [`EXERCISE`] or
/// [`FORGED_SET`].
const PROBE: &str = "POLYJOSE_MLDSA_STACK_PROBE";
/// Search resolution.
const STEP: usize = 4 * KIB;
/// [`exercise`]: generate, sign and verify.
const EXERCISE: &str = "exercise";
/// [`import_forged_set`]: a JWK Set with a forged private AKP member.
const FORGED_SET: &str = "forged-set";
const ALGS: [SigningAlg; 3] = [
    SigningAlg::MlDsa44,
    SigningAlg::MlDsa65,
    SigningAlg::MlDsa87,
];

/// The stack every build must pass on: 512 KiB in release, Rust's default
/// 2 MiB test-thread stack in debug.
fn required_stack() -> usize {
    if cfg!(debug_assertions) {
        2048 * KIB
    } else {
        512 * KIB
    }
}

/// Generate a key, sign a compact JWS and verify it with the public key
/// (RFC 9964 §5), on the current thread.
fn exercise(alg: &SigningAlg) {
    let key = generate_for(alg.clone()).unwrap();
    let mut header = Header::new();
    header.alg = Some(alg.as_str().to_owned());
    let protected = ProtectedHeader::new(header).unwrap();
    let jws = sign_compact(&protected, b"stack probe", &key, &SignOptions::new()).unwrap();
    let allow = [alg.clone()];
    let verified = verify_compact(
        &jws,
        &key.to_public().unwrap(),
        &VerifyOptions::new(&allow).unwrap(),
    )
    .unwrap();
    assert_eq!(*verified.payload, *b"stack probe");
}

/// A JWK Set (RFC 7517 §5) of two members: an AKP private key on `alg`'s
/// parameter set whose `priv` has the valid 32 octets but is another key's
/// seed, so it does not derive `pub`, and a valid `oct` key. Built before
/// the small thread starts.
fn forged_set_text(alg: &SigningAlg) -> String {
    let seed = |key: &polyjose::jwk::Jwk| {
        key.to_object()
            .get("priv")
            .and_then(|priv_| priv_.as_str().map(str::to_owned))
            .unwrap()
    };
    let victim = generate_for(alg.clone()).unwrap();
    let other = generate_for(alg.clone()).unwrap();
    let forged = victim.to_json().replace(&seed(&victim), &seed(&other));
    assert_ne!(forged, *victim.to_json());
    format!(
        r#"{{"keys":[{forged},{{"kty":"oct","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}]}}"#
    )
}

/// Imports [`forged_set_text`] on the current thread: the AKP member is
/// expanded (FIPS 204 Algorithm 6) and wiped before its derived public key
/// is found not to be `pub` (RFC 9964 §7.4), so it is skipped (RFC 7517
/// §5) and the `oct` member stays.
fn import_forged_set(text: &str) {
    let set = JwkSet::from_json(text.as_bytes()).unwrap();
    assert_eq!((set.len(), set.skipped()), (1, 1));
}

/// Whether [`exercise`] passes for `alg` on a thread with `stack` bytes,
/// in a child process.
fn passes(alg: &SigningAlg, stack: usize) -> bool {
    passes_op(EXERCISE, alg, stack)
}

/// Whether `operation` ([`EXERCISE`] or [`FORGED_SET`]) passes for `alg`
/// on a thread with `stack` bytes, in a child process.
fn passes_op(operation: &str, alg: &SigningAlg, stack: usize) -> bool {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_probe", "--test-threads=1", "--quiet"])
        .env(PROBE, format!("{operation}:{}:{stack}", alg.as_str()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    status.success()
}

/// The child side: does nothing unless [`PROBE`] is set.
#[test]
fn child_probe() {
    let Ok(probe) = std::env::var(PROBE) else {
        return;
    };
    let mut parts = probe.split(':');
    let (operation, alg, stack) = (
        parts.next().unwrap(),
        SigningAlg::from(parts.next().unwrap()),
        parts.next().unwrap().parse::<usize>().unwrap(),
    );
    let thread = std::thread::Builder::new().stack_size(stack);
    let handle = match operation {
        EXERCISE => thread.spawn(move || exercise(&alg)),
        FORGED_SET => {
            let text = forged_set_text(&alg);
            thread.spawn(move || import_forged_set(&text))
        }
        other => panic!("unknown probe operation {other}"),
    };
    handle.unwrap().join().unwrap();
}

/// ML-DSA-87 generate, sign and verify on a 512 KiB thread in a release
/// build.
#[test]
fn ml_dsa_87_passes_on_the_required_stack() {
    let stack = required_stack();
    assert!(
        passes(&SigningAlg::MlDsa87, stack),
        "ML-DSA-87 overflows a {} KiB stack",
        stack / KIB
    );
    // The probe is not vacuous: a 16 KiB stack overflows, and the child
    // reports it.
    assert!(!passes(&SigningAlg::MlDsa87, 16 * KIB));
}

/// A JWK Set from an untrusted source with a forged private ML-DSA-87
/// member (valid lengths, a seed that does not derive `pub`) imports on
/// the required stack with that member skipped: the expansion and the
/// wipe that run before the member is refused fit (RFC 7517 §5,
/// RFC 9964 §7.4).
#[test]
fn a_forged_private_ml_dsa_87_set_member_is_skipped_on_the_required_stack() {
    let stack = required_stack();
    assert!(
        passes_op(FORGED_SET, &SigningAlg::MlDsa87, stack),
        "importing the forged ML-DSA-87 set member overflows a {} KiB stack",
        stack / KIB
    );
    // Not vacuous: on 16 KiB the same import overflows.
    assert!(!passes_op(FORGED_SET, &SigningAlg::MlDsa87, 16 * KIB));
}

/// The smallest passing stack per parameter set, by halving the interval
/// between a size that fails and one that passes. Printed, not asserted:
/// the bound is [`ml_dsa_87_passes_on_the_required_stack`].
#[test]
fn smallest_passing_stacks() {
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    for alg in &ALGS {
        let mut pass = required_stack();
        assert!(passes(alg, pass), "{alg:?} fails on {} KiB", pass / KIB);
        let mut fail = 16 * KIB;
        if passes(alg, fail) {
            println!("{profile} {}: passes on {} KiB", alg.as_str(), fail / KIB);
            continue;
        }
        while pass - fail > STEP {
            let mid = (fail + pass) / 2 / STEP * STEP;
            if passes(alg, mid) {
                pass = mid;
            } else {
                fail = mid;
            }
        }
        println!(
            "{profile} {}: smallest passing stack {} KiB (fails at {} KiB)",
            alg.as_str(),
            pass / KIB,
            fail / KIB
        );
    }
}
