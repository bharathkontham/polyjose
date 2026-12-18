/**
 * The package's key object checks (ADR 0075, ADR 0076), shared by every runtime under test like
 * `ml-dsa-checks.ts`: `key-object.test.ts` runs them in Node (wasm-pkg-node), and
 * {@link securityReport} adds them to the report of the Chrome page (wasm-pkg-chrome) and the worker
 * (wasm-pkg-workerd). No Node imports: it runs in browsers and workerd, on the default 1 MiB wasm
 * shadow stack.
 *
 * - **Small stacks (ADR 0078 §6, §8):** a private ML-DSA-87 key object is built, signs a JWS and a
 *   JWT, verifies twice, is disposed, and is then refused with `InvalidKey`.
 * - **Release (ADR 0076 §3):** `dispose()` and `[Symbol.dispose]()` are idempotent; afterwards every
 *   member and operation is `InvalidKey`. The facade never shows the glue's `free()`.
 * - **The JWK path's results (ADR 0075 §2):** an ES256 and an EdDSA key object sign and verify with
 *   the JWK path's outcomes, a key object encrypts and decrypts a compact JWE, and an AKP key is
 *   refused for JWE with the JWK path's code (RFC 9964 §3). The allow-list still decides
 *   (RFC 8725 §3.1).
 * - **No secret out (ADR 0076 §5, §6):** with an `oct` `k`, an EC `d` and an AKP `priv`,
 *   `JSON.stringify`, `String`, own property names and the errors' messages, stacks and
 *   `JSON.stringify` hold no secret.
 * - **Not this package's key (ADR 0076 §3):** an object made from `Key.prototype` without a key is
 *   `InvalidKey`, never a crash.
 */
import type { JwkObject, PolyjoseApi } from "../js/src/api.js";
import type { ProbeCheck } from "./results.js";

const PAYLOAD = Uint8Array.from("polyjose key objects", (c) => c.charCodeAt(0));

function describe(e: unknown): string {
  return e instanceof Error ? `${e.name}${"code" in e ? ` ${String((e as { code?: unknown }).code)}` : ""}` : String(e);
}

async function probe(what: string, body: () => Promise<string>): Promise<ProbeCheck> {
  try {
    return { what, ok: true, detail: await body() };
  } catch (e) {
    return { what, ok: false, detail: e instanceof Error ? `${describe(e)}: ${e.message}` : String(e) };
  }
}

/** The PolyjoseError `call` rejects with, or throws unless it rejects with one of `code`. */
async function rejects(api: PolyjoseApi, code: string, call: () => Promise<unknown>): Promise<Error> {
  try {
    await call();
  } catch (e) {
    if (e instanceof api.PolyjoseError && e.code === code) return e;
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

/** Every check of the module doc. */
export async function keyObjectChecks(api: PolyjoseApi): Promise<ProbeCheck[]> {
  const checks: ProbeCheck[] = [];

  checks.push(
    await probe("ML-DSA-87 key object on the default stack: build, jwsSignCompact, jwtSign, verify twice, dispose, InvalidKey", async () => {
      const jwk = await api.jwkGenerateForAlg("ML-DSA-87");
      const key = await api.Key.fromJwk(jwk);
      need(key.kty() === "AKP" && key.alg() === "ML-DSA-87" && key.isPrivate(), "the key's metadata differs");
      const jws = await api.jwsSignCompact(PAYLOAD, key, { protectedHeader: { alg: "ML-DSA-87" } });
      const jwt = await api.jwtSign({ sub: "k" }, key, { alg: "ML-DSA-87" });
      need(jwt.split(".").length === 3, "the JWT is not three parts");
      for (let i = 0; i < 2; i++) {
        const verified = await api.jwsVerifyCompact(jws, key, { allowedAlgs: ["ML-DSA-87"] });
        need(sameBytes(verified.payload, PAYLOAD), "the verified payload differs");
      }
      const publicJwk = await key.publicJwk();
      need(!("priv" in publicJwk), "the public JWK has priv");
      need(sameBytes((await api.jwsVerifyCompact(jws, publicJwk, { allowedAlgs: ["ML-DSA-87"] })).payload, PAYLOAD), "the JWK path does not verify it");
      key.dispose();
      await rejects(api, "InvalidKey", () => api.jwsSignCompact(PAYLOAD, key, { protectedHeader: { alg: "ML-DSA-87" } }));
      return "signed, verified twice, released, then InvalidKey";
    }),
  );

  checks.push(
    await probe("dispose and Symbol.dispose are idempotent; every later use is InvalidKey; no free() is shown", async () => {
      const key = await api.Key.fromJwk(await api.jwkGenerateForAlg("ES256"));
      const set = await api.KeySet.fromJwks({ keys: [await api.jwkToPublic(await api.jwkGenerateForAlg("ES256"))] });
      for (const o of [key, set]) {
        need(!("free" in o), "the key object shows the glue's free()");
      }
      key.dispose();
      key.dispose();
      key[Symbol.dispose]();
      set.dispose();
      set[Symbol.dispose]();
      const e = await rejects(api, "InvalidKey", () => api.jwtSign({}, key, { alg: "ES256" }));
      need(e.message === "invalid key: key was released", `message ${e.message}`);
      let thrown: unknown;
      try {
        key.kty();
      } catch (x) {
        thrown = x;
      }
      need(thrown instanceof api.PolyjoseError && thrown.code === "InvalidKey", `kty after dispose: ${describe(thrown)}`);
      await rejects(api, "InvalidKey", () => key.thumbprint());
      await rejects(api, "InvalidKey", () => api.jwtVerifyWithJwks("a.b.c", set, { allowedAlgs: ["ES256"], now: 0 }));
      return "released twice each, then InvalidKey";
    }),
  );

  checks.push(
    await probe("ES256, EdDSA and A128KW key objects give the JWK path's results; the allow-list decides", async () => {
      for (const alg of ["ES256", "EdDSA"]) {
        const jwk = await api.jwkGenerateForAlg(alg);
        const publicJwk = await api.jwkToPublic(jwk);
        using key = await api.Key.fromJwk(jwk, alg);
        using publicKey = await api.Key.fromJwk(publicJwk);
        need(key.alg() === alg, `bound to ${String(key.alg())}`);
        const token = await api.jwsSignCompact(PAYLOAD, key, { protectedHeader: { alg } });
        const viaText = await api.jwsVerifyCompact(token, publicJwk, { allowedAlgs: [alg] });
        const viaKey = await api.jwsVerifyCompact(token, publicKey, { allowedAlgs: [alg] });
        need(JSON.stringify({ ...viaKey, payload: [...viaKey.payload] }) === JSON.stringify({ ...viaText, payload: [...viaText.payload] }), `${alg}: the results differ`);
        await rejects(api, "AlgorithmNotAllowed", () => api.jwsVerifyCompact(token, publicKey, { allowedAlgs: [] }));
        await rejects(api, "AlgorithmNotAllowed", () => api.jwsVerifyCompact(token, publicKey, { allowedAlgs: ["none"] }));
        await rejects(api, "KeyAlgorithmMismatch", () => api.jwsSignCompact(PAYLOAD, key, { protectedHeader: { alg: "ES384" } }));
      }
      using kek = await api.Key.fromJwk(await api.jwkGenerateForAlg("A128KW"));
      const jwe = await api.jweEncryptCompact(PAYLOAD, { enc: "A128GCM", recipients: [{ alg: "A128KW", key: kek }] });
      const decrypted = await api.jweDecryptCompact(jwe, kek, { allowedAlgs: ["A128KW"], allowedEnc: ["A128GCM"] });
      need(sameBytes(decrypted.plaintext, PAYLOAD), "the JWE round trip differs");
      const akp = await api.jwkGenerateForAlg("ML-DSA-44");
      let textCode = "";
      try {
        await api.jweEncryptCompact(PAYLOAD, { enc: "A128GCM", recipients: [{ alg: "ECDH-ES", key: akp }] });
      } catch (e) {
        textCode = e instanceof api.PolyjoseError ? e.code : describe(e);
      }
      using akpKey = await api.Key.fromJwk(akp);
      await rejects(api, textCode, () => api.jweEncryptCompact(PAYLOAD, { enc: "A128GCM", recipients: [{ alg: "ECDH-ES", key: akpKey }] }));
      return `JWS equal; JWE round trip; AKP for JWE: ${textCode}`;
    }),
  );

  checks.push(
    await probe("no oct k, EC d or AKP priv in JSON.stringify, String, own names or the errors of a key object", async () => {
      const cases: [JwkObject, string][] = [
        [await api.jwkGenerateOct(32), "k"],
        [await api.jwkGenerateEc("P-256"), "d"],
        [await api.jwkGenerateForAlg("ML-DSA-44"), "priv"],
      ];
      for (const [jwk, member] of cases) {
        const marker = jwk[member];
        need(typeof marker === "string", `${member} missing`);
        const key = await api.Key.fromJwk(jwk);
        const shown = [JSON.stringify(key), String(key), JSON.stringify(Object.getOwnPropertyNames(key))];
        const errors: unknown[] = [];
        for (const call of [
          () => api.jwsVerifyCompact("a.b.c", key, { allowedAlgs: [] }),
          () => api.jwsSignCompact(PAYLOAD, key, { protectedHeader: { alg: "PS256" } }),
          () => api.Key.fromJwk(jwk, "RS256"),
          () => key.thumbprint("sha-1" as never),
        ]) {
          try {
            await call();
          } catch (e) {
            errors.push(e);
          }
        }
        key.dispose();
        for (const e of errors) {
          need(e instanceof api.PolyjoseError, `${member}: ${describe(e)}`);
          const err = e as Error & { code: string };
          shown.push(err.message, err.code, String(err.stack), JSON.stringify(err));
        }
        need(errors.length === 4, `${member}: ${errors.length} errors`);
        need(JSON.stringify(key) === "{}", "JSON.stringify(key) is not {}");
        for (const text of shown) need(!text.includes(marker as string), `${member}: the secret appears`);
      }
      return "k, d, priv: none shown";
    }),
  );

  checks.push(
    await probe("an object made from Key.prototype without a key is InvalidKey, never a crash", async () => {
      const notAKey = Object.create(api.Key.prototype) as Parameters<typeof api.jwtVerify>[1];
      await rejects(api, "InvalidKey", () => api.jwtVerify("a.b.c", notAKey, { allowedAlgs: ["HS256"], now: 0 }));
      return "InvalidKey";
    }),
  );
  return checks;
}
