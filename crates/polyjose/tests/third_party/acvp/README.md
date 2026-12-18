# NIST ACVP ML-DSA keyGen (vendored)

- Upstream: https://github.com/usnistgov/ACVP-Server
- Commit: `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01, "RELEASE/v1.1.0.44"), the last
  commit that changed the file.
- Vendored: `gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json`, byte for byte, as
  `ML-DSA-keyGen-FIPS204-internalProjection.json`, on 2026-12-18, from
  `https://raw.githubusercontent.com/usnistgov/ACVP-Server/<commit>/<path>`. The file is unmodified.
- What it is: the FIPS 204 ML-DSA.KeyGen_internal (Algorithm 6) answers of ACVP vector set 42, three
  groups of 25 tests (ML-DSA-44, ML-DSA-65, ML-DSA-87), each with the 32-octet `seed` ξ, the encoded
  public key `pk` and the expanded secret key `sk`, as uppercase hex.
- License: the repository README's notice, reproduced here as it asks ("keep intact this entire
  notice"). The data was produced by NIST, the National Institute of Standards and Technology,
  which is its source; it was not changed. Work by NIST employees is not subject to copyright
  protection within the United States.

> NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.

These are ADR 0008 layer 1 (Rust) vectors, run by `crates/polyjose/tests/mldsa_acvp_keygen.rs`:
every seed imports as the private AKP JWK `{"kty":"AKP","alg":…,"pub":pk,"priv":seed}`
(RFC 9964 §3–§4), which checks that the seed derives `pk`, and the same JWK with one `pub` bit
flipped fails with `InvalidKey`. `sk` is not used: RFC 9964 §4 has no expanded private key form.
The bindings don't run them, and they are not part of `conformance/vectors/`. Like everything
under `tests/third_party/`, they are left out of the published crate (`exclude` in
`crates/polyjose/Cargo.toml`) and run from the repository.

The test checks the table below before it parses the file: every file in this directory except
this README is listed, and every listed file has this size and SHA-256.

| File | Bytes | SHA-256 |
|---|---|---|
| `ML-DSA-keyGen-FIPS204-internalProjection.json` | 882437 | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` |

To update: download the file at a newer commit into an empty directory, check that it is valid JSON
with `"algorithm": "ML-DSA"`, `"mode": "keyGen"` and `"revision": "FIPS204"`, replace it, and update
the commit, date and table above.
