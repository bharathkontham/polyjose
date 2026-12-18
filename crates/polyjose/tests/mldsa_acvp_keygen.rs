//! NIST ACVP `ML-DSA-keyGen-FIPS204` through AKP JWK import (ADR 0008
//! layer 1; RFC 9964 §3–§4, §7.3).
//!
//! Every test of the vendored `internalProjection.json` gives a seed ξ and
//! the public key `pk` that FIPS 204 ML-DSA.KeyGen_internal (Algorithm 6)
//! derives from it. Importing `{"kty":"AKP","alg":…,"pub":pk,"priv":ξ}`
//! succeeds only if polyjose derives the same `pk` from ξ (RFC 9964 §4: the
//! seed must derive `pub`), and with one bit of `pub` flipped the import
//! fails with `InvalidKey`. The file and its provenance are in
//! `tests/third_party/acvp/README.md`, whose checksum table is checked
//! before the file is parsed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a panic is a failed assertion

use polyjose::jwk::Jwk;
use polyjose::util::b64url_encode;
use serde::Deserialize;
use sha2::{Digest, Sha256};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/third_party/acvp");
const FILE: &str = "ML-DSA-keyGen-FIPS204-internalProjection.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct VectorSet {
    vs_id: u32,
    algorithm: String,
    mode: String,
    revision: String,
    is_sample: bool,
    test_groups: Vec<TestGroup>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TestGroup {
    tg_id: u32,
    test_type: String,
    parameter_set: String,
    tests: Vec<TestCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TestCase {
    tc_id: u32,
    deferred: bool,
    seed: String,
    pk: String,
    // The FIPS 204 expanded secret key: RFC 9964 §4 gives it no JWK form.
    #[serde(rename = "sk")]
    _sk: serde::de::IgnoredAny,
}

/// Decodes hex (either case, even length).
fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd-length hex");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The `| `file` | bytes | `sha256` |` rows of the README.
fn manifest() -> Vec<(String, usize, String)> {
    let readme = std::fs::read_to_string(format!("{DIR}/README.md")).unwrap();
    readme
        .lines()
        .filter(|l| l.starts_with("| `"))
        .map(|line| {
            let cells: Vec<&str> = line
                .trim_matches('|')
                .split('|')
                .map(|c| c.trim().trim_matches('`'))
                .collect();
            let [file, size, sha256] = cells[..] else {
                panic!("row needs 3 cells: {line}");
            };
            (file.to_owned(), size.parse().unwrap(), sha256.to_owned())
        })
        .collect()
}

fn lower_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every file in the directory (but the README) is in the README table,
/// with its size and SHA-256.
#[test]
fn vendored_files_match_the_readme() {
    let rows = manifest();
    let mut on_disk: Vec<String> = std::fs::read_dir(DIR)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|f| f != "README.md")
        .collect();
    on_disk.sort();
    let mut listed: Vec<String> = rows.iter().map(|(f, _, _)| f.clone()).collect();
    listed.sort();
    assert_eq!(on_disk, listed);
    for (file, size, sha256) in rows {
        let bytes = std::fs::read(format!("{DIR}/{file}")).unwrap();
        assert_eq!(bytes.len(), size, "{file}");
        assert_eq!(lower_hex(&Sha256::digest(&bytes)), sha256, "{file}");
    }
}

fn load() -> VectorSet {
    let (_, size, sha256) = manifest()
        .into_iter()
        .find(|(f, _, _)| f == FILE)
        .expect("in the README table");
    let bytes = std::fs::read(format!("{DIR}/{FILE}")).unwrap();
    assert_eq!(bytes.len(), size);
    assert_eq!(lower_hex(&Sha256::digest(&bytes)), sha256);
    let set: VectorSet = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        (
            set.algorithm.as_str(),
            set.mode.as_str(),
            set.revision.as_str()
        ),
        ("ML-DSA", "keyGen", "FIPS204")
    );
    assert!(!set.is_sample, "vsId {}", set.vs_id);
    set
}

fn akp(alg: &str, public: &[u8], seed: &[u8]) -> polyjose::Result<Jwk> {
    let json = format!(
        r#"{{"kty":"AKP","alg":"{alg}","pub":"{}","priv":"{}"}}"#,
        b64url_encode(public),
        b64url_encode(seed)
    );
    Jwk::from_json(json.as_bytes())
}

/// FIPS 204 Table 2: the public key length of each parameter set.
fn public_len(alg: &str) -> usize {
    match alg {
        "ML-DSA-44" => 1312,
        "ML-DSA-65" => 1952,
        "ML-DSA-87" => 2592,
        other => panic!("{other}"),
    }
}

#[test]
fn every_acvp_seed_imports_with_its_public_key() {
    let set = load();
    let mut per_set = Vec::new();
    for group in &set.test_groups {
        assert_eq!(group.test_type, "AFT", "tgId {}", group.tg_id);
        let alg = group.parameter_set.as_str();
        for test in &group.tests {
            let id = test.tc_id;
            assert!(!test.deferred, "tcId {id}");
            let (seed, pk) = (hex(&test.seed), hex(&test.pk));
            assert_eq!((seed.len(), pk.len()), (32, public_len(alg)), "tcId {id}");
            let key = akp(alg, &pk, &seed).unwrap_or_else(|e| panic!("tcId {id}: {e:?}"));
            assert!(!key.is_public(), "tcId {id}");
            // The exported key carries exactly the ACVP values.
            let exported = key.to_json();
            assert!(exported.contains(&b64url_encode(&pk)), "tcId {id}");
            assert!(exported.contains(&b64url_encode(&seed)), "tcId {id}");
        }
        per_set.push((group.parameter_set.clone(), group.tests.len()));
    }
    assert_eq!(
        per_set,
        [
            ("ML-DSA-44".to_owned(), 25),
            ("ML-DSA-65".to_owned(), 25),
            ("ML-DSA-87".to_owned(), 25)
        ]
    );
}

/// RFC 9964 §4, §7.3: a seed that doesn't derive `pub` is `InvalidKey`.
/// The flipped bit moves through the key, test by test.
#[test]
fn one_flipped_public_key_bit_fails_import() {
    let set = load();
    let mut checked = 0;
    for group in &set.test_groups {
        let alg = group.parameter_set.as_str();
        for (i, test) in group.tests.iter().enumerate() {
            let (seed, mut pk) = (hex(&test.seed), hex(&test.pk));
            let bit = (i * 997 + 13) % (pk.len() * 8);
            pk[bit / 8] ^= 1 << (bit % 8);
            let err = akp(alg, &pk, &seed).expect_err("flipped pub imported");
            assert_eq!(err.code(), "InvalidKey", "tcId {}", test.tc_id);
            checked += 1;
        }
    }
    assert_eq!(checked, 75);
}
