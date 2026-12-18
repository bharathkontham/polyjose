//! ML-DSA on small thread stacks.
//!
//! An ML-DSA-87 key generation, compact sign and verify through polyjose
//! must run on a thread with a 512 KiB stack in release builds, the
//! smallest default thread stack among polyjose's platforms (secondary
//! threads on Apple platforms). Run it with
//! `cargo test --release -p polyjose --test mldsa_stack -- --nocapture`.
//!
//! A stack overflow aborts the whole process, so every attempt runs in a
//! child process: this test binary re-runs itself with only
//! [`child_probe`] selected and the algorithm and stack size in the
//! environment, and the child's exit status is the result. The search
//! also prints, for ML-DSA-44/65/87, the smallest stack that passes (by
//! halving the interval to 4 KiB; the OS rounds a thread's stack up to
//! its page size). Debug builds keep the operations' locals unoptimized
//! and wipe more stack after each secret-handling step, so they need
//! more: they print their minima and must pass on Rust's default 2 MiB
//! test-thread stack. The 512 KiB bound applies to release builds.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a panic is a failed assertion

use std::process::{Command, Stdio};

use polyjose::header::Header;
use polyjose::jwa::SigningAlg;
use polyjose::jws::{ProtectedHeader, SignOptions, VerifyOptions, sign_compact, verify_compact};
use polyjose::keys::generate_for;

const KIB: usize = 1024;
/// The environment variable that turns [`child_probe`] on: `<alg>:<bytes>`.
const PROBE: &str = "POLYJOSE_MLDSA_STACK_PROBE";
/// Search resolution.
const STEP: usize = 4 * KIB;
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

/// Whether [`exercise`] passes for `alg` on a thread with `stack` bytes,
/// in a child process.
fn passes(alg: &SigningAlg, stack: usize) -> bool {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_probe", "--test-threads=1", "--quiet"])
        .env(PROBE, format!("{}:{stack}", alg.as_str()))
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
    let (alg, stack) = probe.split_once(':').unwrap();
    let alg = SigningAlg::from(alg);
    let stack: usize = stack.parse().unwrap();
    std::thread::Builder::new()
        .stack_size(stack)
        .spawn(move || exercise(&alg))
        .unwrap()
        .join()
        .unwrap();
}

/// PRD acceptance: ML-DSA-87 generate, sign and verify on a 512 KiB
/// thread in a release build.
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
