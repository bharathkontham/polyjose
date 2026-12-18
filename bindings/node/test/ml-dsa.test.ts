// ML-DSA through @polyjose/node (RFC 9964; feature 0036 T03, PRD 0011 R9), run with `node --test`
// against the compiled package (ADR 0047). The surface is algorithm-agnostic (ADR 0078 §8), so these
// are the existing exports with the three new `alg` names:
//   - for each of ML-DSA-44/65/87: jwkGenerateForAlg -> jwsSignCompact -> jwsVerifyCompact with the
//     public JWK; a flipped signature bit is InvalidSignature; the name missing from the allow-list
//     is AlgorithmNotAllowed (RFC 8725 §3.1); jwtSign -> jwtVerifyWithJwks with a mixed JWK Set
//     (RSA, EC, OKP and AKP keys, RFC 7517 §5) reports the key's keyIndex (ADR 0029 §4); a priv of
//     31 or 33 octets is InvalidKey (RFC 9964 §4);
//   - the RFC 7638 thumbprints of the RFC 9964 Appendix A.1 keys are their printed kid (RFC 9964 §6);
//   - eight concurrent ML-DSA-87 signatures (each an napi AsyncTask on the libuv pool, ADR 0031 §2)
//     resolve and verify.
// No assertion reads a clock (pipeline rule 8).
import { assert, fs, path, test } from "../../ts-common/dist/node/builtins.js";
import {
  PolyjoseError,
  base64urlDecode,
  base64urlEncode,
  jwkGenerateEc,
  jwkGenerateForAlg,
  jwkGenerateOkp,
  jwkParse,
  jwkThumbprint,
  jwkToPublic,
  jwsSignCompact,
  jwsVerifyCompact,
  jwtSign,
  jwtVerifyWithJwks,
} from "@polyjose/node";
import type { ERROR_CODES, JwkObject } from "@polyjose/node";

interface NodeUrl {
  fileURLToPath(url: string): string;
}
const host = (globalThis as unknown as { process: { getBuiltinModule(id: "node:url"): NodeUrl } }).process;
const thisFile = host.getBuiltinModule("node:url").fileURLToPath((import.meta as unknown as { url: string }).url);
/** The repository root: this file is bindings/node/dist/ml-dsa.test.js. */
const repo = path.resolve(path.dirname(thisFile), "..", "..", "..");

const ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
/** The `pub` octets per parameter set (FIPS 204 Table 2; RFC 9964 §3). */
const PUB_OCTETS: Record<(typeof ALGS)[number], number> = { "ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592 };
/** A fixed `now` for the JWT checks (RFC 7519 §4.1.4), so no assertion reads the clock. */
const NOW = 1_700_000_000;

const ascii = (s: string): Uint8Array => Uint8Array.from(s, (c) => c.charCodeAt(0));

/** The input of a conformance vector, by its path under conformance/vectors. */
function vectorInput(...parts: string[]): Record<string, unknown> {
  const file = path.join(repo, "conformance", "vectors", ...parts);
  return (JSON.parse(fs.readFileSync(file, "utf8")) as { input: Record<string, unknown> }).input;
}

/** RFC 7515 Appendix A.2's RSA public key, from the RFC 7519 A.2 JWK Set vector. */
function rsaPublic(): JwkObject {
  const jwks = vectorInput("jwt", "rfc7519", "a2-rs256-jwks.json")["jwks"] as { keys: JwkObject[] };
  const key = jwks.keys[0];
  assert.ok(key !== undefined && key["kty"] === "RSA", "the A.2 RSA public key");
  return key;
}

async function rejectsWith(what: string, code: (typeof ERROR_CODES)[number], call: () => Promise<unknown>): Promise<void> {
  await assert.rejects(call, (e: unknown) => e instanceof PolyjoseError && e.code === code, `${what}: ${code}`);
}

/** `token` with the lowest bit of its signature's first octet flipped (RFC 7515 §7.1). */
async function flipSignatureBit(token: string): Promise<string> {
  const [h, p, s] = token.split(".");
  const sig = await base64urlDecode(s ?? "");
  sig[0] = (sig[0] ?? 0) ^ 1;
  return `${h}.${p}.${await base64urlEncode(sig)}`;
}

for (const [i, alg] of ALGS.entries()) {
  test(`${alg}: generate, sign compact, verify with the public JWK; a flipped bit and a missing allow-list entry fail`, async () => {
    const jwk = await jwkGenerateForAlg(alg);
    assert.deepEqual(Object.keys(jwk).sort(), ["alg", "kty", "priv", "pub"], "RFC 9964 §3-§4 members, nothing else");
    assert.equal(jwk["kty"], "AKP");
    assert.equal(jwk["alg"], alg);
    assert.equal((await base64urlDecode(String(jwk["pub"]))).length, PUB_OCTETS[alg], "pub length");
    assert.equal((await base64urlDecode(String(jwk["priv"]))).length, 32, "priv is the 32-octet seed");
    const pub = await jwkToPublic(jwk);
    assert.deepEqual(Object.keys(pub).sort(), ["alg", "kty", "pub"], "the public form drops priv");

    const payload = ascii(`RFC 9964 payload for ${alg}`);
    const token = await jwsSignCompact(payload, jwk, { protectedHeader: { alg } });
    const verified = await jwsVerifyCompact(token, pub, { allowedAlgs: [alg] });
    assert.deepEqual(verified.payload, payload);
    assert.equal(verified.alg, alg);
    await rejectsWith("flipped signature bit", "InvalidSignature", async () => jwsVerifyCompact(await flipSignatureBit(token), pub, { allowedAlgs: [alg] }));
    const others = ALGS.filter((a) => a !== alg);
    await rejectsWith(`${alg} not allowed`, "AlgorithmNotAllowed", () => jwsVerifyCompact(token, pub, { allowedAlgs: [...others, "ES256"] }));
  });

  test(`${alg}: jwtSign, then jwtVerifyWithJwks with a mixed set (RSA, EC, OKP, AKP) reports the key's keyIndex`, async () => {
    const jwk = await jwkGenerateForAlg(alg);
    const other = ALGS[(i + 1) % ALGS.length] ?? alg;
    const keys: JwkObject[] = [
      rsaPublic(),
      await jwkToPublic(await jwkGenerateEc("P-256")),
      await jwkToPublic(await jwkGenerateForAlg(other)),
      await jwkToPublic(await jwkGenerateOkp("Ed25519")),
    ];
    const index = 2 * i;
    keys.splice(index, 0, await jwkToPublic(jwk));
    const jwt = await jwtSign({ sub: "alice", aud: "polyjose", exp: NOW + 3600 }, jwk, { alg });
    const verified = await jwtVerifyWithJwks(jwt, { keys }, { allowedAlgs: ["RS256", "ES256", "EdDSA", ...ALGS], audiences: ["polyjose"], now: NOW });
    assert.equal(verified.keyIndex, index);
    assert.equal(verified.alg, alg);
    assert.equal(verified.claims["sub"], "alice");
  });

  test(`${alg}: a priv of 31 or 33 octets is InvalidKey (RFC 9964 §4)`, async () => {
    const jwk = await jwkGenerateForAlg(alg);
    for (const n of [31, 33]) {
      const priv = await base64urlEncode(new Uint8Array(n).fill(7));
      await rejectsWith(`jwkParse priv of ${n}`, "InvalidKey", () => jwkParse({ ...jwk, priv }));
      await rejectsWith(`jwsSignCompact priv of ${n}`, "InvalidKey", () => jwsSignCompact(ascii("x"), { ...jwk, priv }, { protectedHeader: { alg } }));
    }
  });
}

test("the thumbprints of the RFC 9964 Appendix A.1 keys are their printed kid, private and public (RFC 9964 §6)", async () => {
  for (const n of ["44", "65", "87"]) {
    const jwk = vectorInput("jwk-thumbprint", `rfc9964-a1-ml-dsa-${n}.json`)["jwk"] as JwkObject;
    assert.equal(jwk["alg"], `ML-DSA-${n}`);
    assert.equal(typeof jwk["priv"], "string", "the A.1 key is private");
    assert.equal(await jwkThumbprint(jwk), jwk["kid"], `ML-DSA-${n} private`);
    assert.equal(await jwkThumbprint(await jwkToPublic(jwk)), jwk["kid"], `ML-DSA-${n} public`);
  }
});

test("eight concurrent ML-DSA-87 jwsSignCompact calls (AsyncTask, libuv pool) resolve and verify", async () => {
  const jwk = await jwkGenerateForAlg("ML-DSA-87");
  const pub = await jwkToPublic(jwk);
  const payloads = Array.from({ length: 8 }, (_, n) => ascii(`concurrent ML-DSA-87 payload ${n}`));
  // All eight are started before any is awaited, so they run on the pool together.
  const pending = payloads.map((p) => jwsSignCompact(p, jwk, { protectedHeader: { alg: "ML-DSA-87" } }));
  const tokens = await Promise.all(pending);
  assert.equal(new Set(tokens).size, 8, "eight distinct tokens");
  const verified = await Promise.all(tokens.map((t) => jwsVerifyCompact(t, pub, { allowedAlgs: ["ML-DSA-87"] })));
  verified.forEach((v, n) => assert.deepEqual(v.payload, payloads[n], `payload ${n}`));
});
