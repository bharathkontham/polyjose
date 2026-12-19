//! Bad keys fail at construction (ADR 0075 §1, §3): every conformance vector that expects a failure
//! and gives its key as a JSON object is checked, and each key that the JWK-text import refuses is
//! refused by `key_from_jwk` with the same error and with the vector's expected code. The AKP
//! rejections (RFC 9964 §3, ADR 0078 §2) must be among them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a panic is a failed assertion

use std::path::{Path, PathBuf};

use polyjose::json::{self, Value};
use polyjose_surface::jwk;
use polyjose_surface::key_object::key_from_jwk;

fn collect(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(&path, files);
        } else if path.extension().is_some_and(|e| e == "json") {
            files.push(path);
        }
    }
}

#[test]
fn every_import_rejection_vector_fails_at_construction_with_its_code() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/vectors");
    let mut files = Vec::new();
    collect(&root, &mut files);
    files.sort();
    let mut refused = Vec::new();
    let mut failures = Vec::new();
    for path in files {
        let mut limits = json::Limits::DEFAULT;
        limits.max_input_len = 4 * 1024 * 1024;
        let vector = json::parse_with_limits(&std::fs::read(&path).unwrap(), &limits).unwrap();
        let (Some(input), Some(expect)) = (
            vector.get("input").and_then(Value::as_object),
            vector.get("expect").and_then(Value::as_object),
        ) else {
            continue;
        };
        if expect.get("ok").and_then(Value::as_bool) != Some(false) {
            continue;
        }
        let Some(code) = expect.get("error").and_then(Value::as_str) else {
            continue;
        };
        let name = path.strip_prefix(&root).unwrap().display().to_string();
        let op = vector
            .get("operation")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !matches!(op, "jws.sign" | "jws.verify" | "jwk.thumbprint") {
            continue;
        }
        let Some(key) = input
            .get("key")
            .or_else(|| input.get("jwk"))
            .filter(|v| v.as_object().is_some())
        else {
            continue;
        };
        let text = key.to_json();
        let Err(text_error) = jwk::jwk_parse(&text) else {
            continue; // the key imports; the vector fails later, in the operation
        };
        match key_from_jwk(&text, None) {
            Ok(_) => failures.push(format!("{name}: the key was built")),
            Err(e) if e != text_error => {
                failures.push(format!(
                    "{name}: {} but the text path gives {}",
                    e.code(),
                    text_error.code()
                ));
            }
            Err(e) if e.code() != code => {
                failures.push(format!(
                    "{name}: {} but the vector expects {code}",
                    e.code()
                ));
            }
            Err(_) => refused.push(name),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(
        refused.len() >= 30,
        "only {} vectors checked",
        refused.len()
    );
    // The AKP rejections: a seed that does not derive `pub`, `pub` of the wrong length, an `alg`
    // outside the three.
    for needle in [
        "priv-mismatched-seed",
        "akp-pub-ml-dsa-44-length",
        "akp-pub-ml-dsa-65-length",
        "akp-alg-unknown",
        "akp-alg-missing",
    ] {
        assert!(
            refused.iter().any(|n| n.contains(needle)),
            "no AKP rejection vector `{needle}` was checked: {refused:?}"
        );
    }
}
