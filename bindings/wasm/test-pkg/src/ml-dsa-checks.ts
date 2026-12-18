/**
 * The package's ML-DSA checks (RFC 9964; feature 0036 T03, PRD 0011 R9), shared by every runtime
 * under test like `security-checks.ts`: `ml-dsa.test.ts` runs them in Node (wasm-pkg-node), and
 * {@link securityReport} adds them to the report of the Chrome page (wasm-pkg-chrome) and the
 * worker (wasm-pkg-workerd). No Node imports: it runs in browsers and workerd, on the default
 * 1 MiB wasm shadow stack (no stack option exists in the package).
 *
 * For each of `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` (RFC 9964 §2), through the existing API
 * (ADR 0078 §8: the surface is algorithm-agnostic):
 * - `jwkGenerateForAlg` gives a private AKP JWK with exactly `kty`, `alg`, `pub`, `priv`
 *   (RFC 9964 §3-§4, ADR 0078 §7), whose public form has no `priv`;
 * - `jwsSignCompact` then `jwsVerifyCompact` with the public JWK and the allow-list `[alg]`
 *   (RFC 7515 §5.1-§5.2) gives back the payload; a flipped signature bit is `InvalidSignature`;
 * - the token is `AlgorithmNotAllowed` when `alg` is missing from the allow-list (RFC 8725 §3.1);
 * - `jwtSign`, then `jwtVerifyWithJwks` with a mixed JWK Set (RFC 7517 §5: RSA, EC and OKP keys,
 *   an AKP key of another parameter set, and the key) reports the key's `keyIndex` (ADR 0029 §4);
 * - a `priv` of 31 or 33 octets is `InvalidKey` (RFC 9964 §4: the seed is 32 octets).
 */
import type { JwkObject, PolyjoseApi } from "../js/src/api.js";
import type { ProbeCheck } from "./results.js";

export const ML_DSA_ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;

/** RFC 7515 Appendix A.2's RSA public key (also in conformance/vectors/jwt/rfc7519/a2-rs256-jwks.json). */
const RFC7515_A2_PUBLIC: JwkObject = {
  kty: "RSA",
  n:
    "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_" +
    "YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwK" +
    "h9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
  e: "AQAB",
};

const enc = new TextEncoder();
/** A fixed `now` for the JWT checks (RFC 7519 §4.1.4), so no assertion reads the clock. */
const NOW = 1_700_000_000;

function describe(e: unknown): string {
  return e instanceof Error ? `${e.name} code=${String((e as { code?: unknown }).code)}` : String(e);
}

/** Runs `body`; the check passes if it returns without throwing, with the detail it returns. */
async function probe(what: string, body: () => Promise<string>): Promise<ProbeCheck> {
  try {
    return { what, ok: true, detail: await body() };
  } catch (e) {
    return { what, ok: false, detail: e instanceof Error ? `${describe(e)}: ${e.message}` : String(e) };
  }
}

/** Throws unless `call` rejects with a PolyjoseError of `code`. */
async function rejects(api: PolyjoseApi, code: string, call: () => Promise<unknown>): Promise<void> {
  try {
    await call();
  } catch (e) {
    if (e instanceof api.PolyjoseError && e.code === code) return;
    throw new Error(`expected ${code}, got ${describe(e)}`);
  }
  throw new Error(`resolved; expected ${code}`);
}

function need(ok: boolean, what: string): void {
  if (!ok) throw new Error(what);
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** `token` with the lowest bit of its signature's first octet flipped (RFC 7515 §7.1). */
async function flipSignatureBit(api: PolyjoseApi, token: string): Promise<string> {
  const [h, p, s] = token.split(".");
  const sig = await api.base64urlDecode(s ?? "");
  sig[0] = (sig[0] ?? 0) ^ 1;
  return `${h}.${p}.${await api.base64urlEncode(sig)}`;
}

/** The checks of the module doc for one parameter set; `other` names another one for the mixed set. */
async function checksFor(api: PolyjoseApi, alg: string, other: string, index: number): Promise<ProbeCheck[]> {
  const checks: ProbeCheck[] = [];
  let jwk: JwkObject | undefined;
  let pub: JwkObject | undefined;
  checks.push(
    await probe(`${alg}: jwkGenerateForAlg gives a private AKP JWK of kty, alg, pub, priv`, async () => {
      jwk = await api.jwkGenerateForAlg(alg);
      const names = Object.keys(jwk).sort().join(",");
      need(names === "alg,kty,priv,pub" && jwk["kty"] === "AKP" && jwk["alg"] === alg, `members ${names}, kty ${String(jwk["kty"])}`);
      pub = await api.jwkToPublic(jwk);
      need(Object.keys(pub).sort().join(",") === "alg,kty,pub" && pub["pub"] === jwk["pub"], "the public form is not kty, alg, pub");
      return "kty AKP, alg, pub, priv; public form kty, alg, pub";
    }),
  );
  if (jwk === undefined || pub === undefined) return checks;
  const key = jwk;
  const publicKey = pub;
  const payload = enc.encode(`RFC 9964 payload for ${alg}`);

  let token = "";
  checks.push(
    await probe(`${alg}: jwsSignCompact, jwsVerifyCompact with the public JWK; a flipped bit is InvalidSignature`, async () => {
      token = await api.jwsSignCompact(payload, key, { protectedHeader: { alg } });
      const verified = await api.jwsVerifyCompact(token, publicKey, { allowedAlgs: [alg] });
      need(sameBytes(verified.payload, payload), "the verified payload differs");
      need(verified.alg === alg, "the verified alg differs");
      await rejects(api, "InvalidSignature", async () => api.jwsVerifyCompact(await flipSignatureBit(api, token), publicKey, { allowedAlgs: [alg] }));
      return "verified; flipped bit InvalidSignature";
    }),
  );
  checks.push(
    await probe(`${alg}: a token whose alg is missing from allowedAlgs is AlgorithmNotAllowed`, async () => {
      const others = ML_DSA_ALGS.filter((a) => a !== alg);
      await rejects(api, "AlgorithmNotAllowed", () => api.jwsVerifyCompact(token, publicKey, { allowedAlgs: [...others, "ES256"] }));
      return `allowedAlgs ${JSON.stringify([...others, "ES256"])}: AlgorithmNotAllowed`;
    }),
  );
  checks.push(
    await probe(`${alg}: jwtSign, jwtVerifyWithJwks with a mixed set (RSA, EC, OKP, AKP) gives the key's keyIndex`, async () => {
      const jwt = await api.jwtSign({ sub: "alice", aud: "polyjose", exp: NOW + 3600 }, key, { alg });
      const keys: JwkObject[] = [
        RFC7515_A2_PUBLIC,
        await api.jwkToPublic(await api.jwkGenerateEc("P-256")),
        await api.jwkToPublic(await api.jwkGenerateForAlg(other)),
        await api.jwkToPublic(await api.jwkGenerateOkp("Ed25519")),
      ];
      keys.splice(index, 0, publicKey);
      const verified = await api.jwtVerifyWithJwks(jwt, { keys }, {
        allowedAlgs: ["RS256", "ES256", "EdDSA", ...ML_DSA_ALGS],
        audiences: ["polyjose"],
        now: NOW,
      });
      need(verified.keyIndex === index, `keyIndex ${String(verified.keyIndex)}, expected ${index}`);
      need(verified.alg === alg && verified.header["alg"] === alg, "the verified alg differs");
      return `keyIndex ${index} of ${keys.length}`;
    }),
  );
  checks.push(
    await probe(`${alg}: a priv of 31 or 33 octets is InvalidKey`, async () => {
      for (const n of [31, 33]) {
        const priv = await api.base64urlEncode(new Uint8Array(n).fill(7));
        await rejects(api, "InvalidKey", () => api.jwkParse({ ...key, priv }));
        await rejects(api, "InvalidKey", () => api.jwsSignCompact(payload, { ...key, priv }, { protectedHeader: { alg } }));
      }
      return "jwkParse and jwsSignCompact: InvalidKey";
    }),
  );
  return checks;
}

/** Every check of the module doc, for each parameter set (`ML-DSA-87` included: the deepest stack). */
export async function mlDsaChecks(api: PolyjoseApi): Promise<ProbeCheck[]> {
  const checks: ProbeCheck[] = [];
  for (const [i, alg] of ML_DSA_ALGS.entries()) {
    const other = ML_DSA_ALGS[(i + 1) % ML_DSA_ALGS.length] ?? alg;
    checks.push(...(await checksFor(api, alg, other, 2 * i)));
  }
  return checks;
}
