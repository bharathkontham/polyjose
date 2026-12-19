/**
 * [WASM-pkg-node] Key objects through the installed `@polyjose/wasm` (ADR 0075, ADR 0076):
 * - the engine-independent checks of `key-object-checks.ts` (the ML-DSA-87 sequence on the default
 *   stack, release, the JWK path's results, no secret shown, a key object that is not this
 *   package's, a dispose in flight in the mixed nested decrypts), which the Chrome page and the
 *   worker also run;
 * - the RFC 9964 Appendix A.1 keys as key objects verify the RFC's example JWS, as the JWK path does;
 * - `util.inspect` of a key object shows no secret (ADR 0076 §6).
 */
import * as api from "@polyjose/wasm";
import { assert, fs, path, process, repoRoot, test } from "./node.js";
import { keyObjectChecks } from "./key-object-checks.js";

interface NodeUtil {
  inspect(value: unknown, options?: { showHidden?: boolean; depth?: number }): string;
}
const util = (process as unknown as { getBuiltinModule(id: "node:util"): NodeUtil }).getBuiltinModule("node:util");

await test("key objects: ML-DSA-87 sequence, release, JWK-path results, no secret shown, not this package's key", async () => {
  const checks = await keyObjectChecks(api);
  assert.equal(checks.length, 6, "every check ran");
  for (const c of checks) assert.ok(c.ok, `${c.what}: ${c.detail}`);
});

await test("the RFC 9964 Appendix A.1 keys as key objects verify the RFC's example JWS, as the JWK path does", async () => {
  for (const n of ["44", "65", "87"]) {
    const read = (rel: string): { input: Record<string, unknown> } =>
      JSON.parse(fs.readFileSync(path.join(repoRoot(), "conformance", "vectors", rel), "utf8")) as { input: Record<string, unknown> };
    const alg = `ML-DSA-${n}`;
    const example = read(`jws-rfc9964/a1-ml-dsa-${n}-verify.json`).input;
    const jws = example["jws"] as string;
    const publicJwk = JSON.stringify(example["key"]);
    using key = await api.Key.fromJwk(JSON.stringify(read(`jwk-thumbprint/rfc9964-a1-ml-dsa-${n}.json`).input["jwk"]));
    const viaText = await api.jwsVerifyCompact(jws, publicJwk, { allowedAlgs: [alg] });
    const viaKey = await api.jwsVerifyCompact(jws, key, { allowedAlgs: [alg] });
    assert.deepEqual(viaKey, viaText, alg);
  }
});

await test("util.inspect of a key object shows no secret (ADR 0076 §6)", async () => {
  for (const [jwk, member] of [
    [await api.jwkGenerateOct(32), "k"],
    [await api.jwkGenerateEc("P-256"), "d"],
    [await api.jwkGenerateForAlg("ML-DSA-44"), "priv"],
  ] as const) {
    using key = await api.Key.fromJwk(jwk);
    const shown = util.inspect(key, { showHidden: true, depth: 10 });
    assert.ok(!shown.includes(jwk[member] as string), `${member}: ${shown}`);
  }
});
