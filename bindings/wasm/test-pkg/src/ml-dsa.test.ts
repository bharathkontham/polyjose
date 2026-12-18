/**
 * [WASM-pkg-node] ML-DSA through the installed `@polyjose/wasm` (RFC 9964; feature 0036 T03,
 * PRD 0011 R9):
 * - the engine-independent checks of `ml-dsa-checks.ts` (generate, sign, verify, allow-list,
 *   mixed JWK Set `keyIndex`, wrong-length `priv`), which the Chrome page and the worker also run;
 * - the RFC 7638 thumbprints of the RFC 9964 Appendix A.1 keys equal their printed `kid`
 *   (RFC 9964 §6), private and public form, read from the conformance vectors;
 * - an AKP `priv` that holds a marker is in no error's message, `String`, stack, `util.inspect`
 *   or `JSON.stringify` (ADR 0030 §5; ADR 0078 §6).
 */
import * as api from "@polyjose/wasm";
import { assert, fs, path, process, repoRoot, test } from "./node.js";
import type { JwkObject } from "../js/src/api.js";
import { ML_DSA_ALGS, mlDsaChecks } from "./ml-dsa-checks.js";

interface NodeUtil {
  inspect(value: unknown): string;
}
const util = (process as unknown as { getBuiltinModule(id: "node:util"): NodeUtil }).getBuiltinModule("node:util");

await test("ML-DSA-44/65/87: generate, sign, verify, allow-list, mixed-set keyIndex and wrong-length priv (RFC 9964)", async () => {
  const checks = await mlDsaChecks(api);
  assert.equal(checks.length, 5 * ML_DSA_ALGS.length, "every check ran");
  for (const c of checks) assert.ok(c.ok, `${c.what}: ${c.detail}`);
});

await test("the thumbprints of the RFC 9964 Appendix A.1 keys are their printed kid (RFC 9964 §6)", async () => {
  for (const n of ["44", "65", "87"]) {
    const file = path.join(repoRoot(), "conformance", "vectors", "jwk-thumbprint", `rfc9964-a1-ml-dsa-${n}.json`);
    const vector = JSON.parse(fs.readFileSync(file, "utf8")) as { input: { jwk: JwkObject } };
    const jwk = vector.input.jwk;
    assert.equal(jwk["alg"], `ML-DSA-${n}`);
    assert.equal(typeof jwk["priv"], "string", "the A.1 key is private");
    assert.equal(await api.jwkThumbprint(jwk), jwk["kid"], `ML-DSA-${n} private`);
    assert.equal(await api.jwkThumbprint(await api.jwkToPublic(jwk)), jwk["kid"], `ML-DSA-${n} public`);
  }
});

await test("an AKP priv that holds a marker is in no error text, util.inspect or JSON.stringify (ADR 0030 §5)", async () => {
  const marker = "pjAkpSeedMarker0";
  // 43 base64url characters (32 octets, a seed) and 22 (16 octets, a wrong length), both holding the marker.
  const seed = `${marker}${marker}pjAkpSeedQA`;
  const short = `${marker}pjAkpQ`;
  const key = await api.jwkGenerateForAlg("ML-DSA-65");
  const payload = new TextEncoder().encode(`payload ${marker}`);
  for (const priv of [seed, short, `${marker}!`]) {
    const bad = { ...key, priv };
    for (const [what, call] of [
      ["jwkParse", () => api.jwkParse(bad)],
      ["jwkThumbprint", () => api.jwkThumbprint(bad)],
      ["jwsSignCompact", () => api.jwsSignCompact(payload, bad, { protectedHeader: { alg: "ML-DSA-65" } })],
      ["jwtSign", () => api.jwtSign({ sub: marker }, bad, { alg: "ML-DSA-65" })],
      ["jwksSelect", () => api.jwksSelect({ keys: [{ ...bad, kid: "a" }] }, { kid: "a" })],
    ] as const) {
      let caught: unknown;
      try {
        await call();
      } catch (e) {
        caught = e;
      }
      assert.ok(caught instanceof api.PolyjoseError, `${what} (priv ${priv.length} chars): rejects with a PolyjoseError`);
      const views = [caught.message, String(caught), caught.stack ?? "", util.inspect(caught), JSON.stringify(caught)];
      for (const [i, text] of views.entries()) assert.ok(!text.includes(marker), `${what} (priv ${priv.length} chars): view ${i} holds the marker`);
    }
  }
});
