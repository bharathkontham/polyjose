// Key objects through the built @polyjose/node (ADR 0075, ADR 0076), run with `node --test` against
// the compiled package (ADR 0047):
//   - the RFC 9964 Appendix A.1 ML-DSA-44/65/87 keys as key objects verify the RFC's example
//     signatures and round-trip jwsSignCompact and jwtSign, with the JWK path's results; an AKP key
//     is refused for JWE as on the JWK path (RFC 9964 §3);
//   - dispose() and [Symbol.dispose]() are idempotent, use after release is InvalidKey, and a
//     dispose() while a jwsSignCompact is pending lets it resolve with a valid token (ADR 0076 §3);
//   - `using` (downlevelled by tsc, and native on Node 24);
//   - no secret marker (oct `k`, EC `d`, AKP `priv`) in util.inspect, JSON.stringify, String, error
//     messages or PolyjoseError fields (ADR 0076 §6);
//   - the ML-DSA-87 sequence inside a worker_threads Worker with default resourceLimits
//     (test/key-object-worker.ts; ADR 0078 §6, §8).
// No assertion reads a clock (pipeline rule 8).
import { assert, fs, path, test } from "../../ts-common/dist/node/builtins.js";
import {
  Key,
  KeySet,
  PolyjoseError,
  jweEncryptCompact,
  jwkGenerateEc,
  jwkGenerateForAlg,
  jwkGenerateOct,
  jwkToPublic,
  jwsSignCompact,
  jwsVerifyCompact,
  jwtSign,
  jwtVerify,
  jwtVerifyWithJwks,
} from "@polyjose/node";
import type { JwkObject } from "@polyjose/node";

interface NodeUrl {
  fileURLToPath(url: string): string;
}
interface NodeUtil {
  inspect(value: unknown, options?: { showHidden?: boolean; depth?: number }): string;
}
interface WorkerLike {
  once(event: "message", listener: (value: unknown) => void): void;
  once(event: "error", listener: (error: unknown) => void): void;
  terminate(): Promise<number>;
}
interface WorkerThreads {
  Worker: new (file: string, options: { workerData: unknown }) => WorkerLike;
}
const host = (
  globalThis as unknown as {
    process: {
      readonly versions: { readonly node: string };
      getBuiltinModule(id: "node:url"): NodeUrl;
      getBuiltinModule(id: "node:util"): NodeUtil;
      getBuiltinModule(id: "node:worker_threads"): WorkerThreads;
    };
  }
).process;
const thisFile = host.getBuiltinModule("node:url").fileURLToPath((import.meta as unknown as { url: string }).url);
/** The repository root: this file is bindings/node/dist/key-object.test.js. */
const repo = path.resolve(path.dirname(thisFile), "..", "..", "..");
const util = host.getBuiltinModule("node:util");

const ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
const PAYLOAD = Uint8Array.from("polyjose key objects", (c) => c.charCodeAt(0));

interface VectorFile {
  input: Record<string, unknown>;
}
const vector = (rel: string): VectorFile => JSON.parse(fs.readFileSync(path.join(repo, "conformance", "vectors", rel), "utf8")) as VectorFile;
/** The RFC 9964 Appendix A.1 private key of `alg` (kty, alg, pub, priv, kid as printed). */
const rfcKey = (alg: (typeof ALGS)[number]): string => JSON.stringify(vector(`jwk-thumbprint/rfc9964-a1-${alg.toLowerCase()}.json`).input["jwk"]);

async function rejectsWith(p: Promise<unknown>, code: string): Promise<InstanceType<typeof PolyjoseError>> {
  let thrown: unknown;
  try {
    await p;
  } catch (e) {
    thrown = e;
  }
  assert.ok(thrown instanceof PolyjoseError, `a PolyjoseError with ${code}, got ${String(thrown)}`);
  assert.equal(thrown.code, code);
  return thrown;
}

for (const alg of ALGS) {
  test(`${alg}: the RFC 9964 A.1 key as a key object verifies the RFC's example JWS and round-trips, as the JWK path does`, async () => {
    const example = vector(`jws-rfc9964/a1-${alg.toLowerCase()}-verify.json`).input;
    const jws = example["jws"] as string;
    const publicJwk = JSON.stringify(example["key"]);
    using key = await Key.fromJwk(rfcKey(alg));
    using publicKey = await Key.fromJwk(publicJwk);
    assert.equal(key.kty(), "AKP");
    assert.equal(key.alg(), alg);
    assert.equal(key.isPrivate(), true);
    assert.equal(publicKey.isPrivate(), false);
    assert.deepEqual(await key.publicJwk(), await jwkToPublic(rfcKey(alg)));
    // RFC 9964 §6: the printed kid is the thumbprint.
    assert.equal(await key.thumbprint(), JSON.parse(rfcKey(alg)).kid);

    const viaText = await jwsVerifyCompact(jws, publicJwk, { allowedAlgs: [alg] });
    for (const k of [key, publicKey]) {
      const viaKey = await jwsVerifyCompact(jws, k, { allowedAlgs: [alg] });
      assert.deepEqual(viaKey, viaText, "the key object's result equals the JWK path's");
    }
    // The allow-list still decides (RFC 8725 §3.1); a key never adds its algorithm.
    await rejectsWith(jwsVerifyCompact(jws, key, { allowedAlgs: ["ES256"] }), "AlgorithmNotAllowed");
    await rejectsWith(jwsVerifyCompact(jws, key, { allowedAlgs: ["none"] }), "AlgorithmNotAllowed");

    // Sign with the key object, verify with JWK text, and the other way round.
    const signed = await jwsSignCompact(PAYLOAD, key, { protectedHeader: { alg } });
    assert.deepEqual((await jwsVerifyCompact(signed, publicJwk, { allowedAlgs: [alg] })).payload, PAYLOAD);
    const signedByText = await jwsSignCompact(PAYLOAD, rfcKey(alg), { protectedHeader: { alg } });
    assert.deepEqual((await jwsVerifyCompact(signedByText, publicKey, { allowedAlgs: [alg] })).payload, PAYLOAD);
    const jwt = await jwtSign({ sub: "k" }, key, { alg });
    const verified = await jwtVerify(jwt, publicKey, { allowedAlgs: [alg], allowMissingExp: true });
    assert.deepEqual(verified.claims, { sub: "k" });
    assert.deepEqual(await jwtVerify(jwt, publicJwk, { allowedAlgs: [alg], allowMissingExp: true }), verified);
  });

  test(`${alg}: an AKP key object is refused for JWE with the JWK path's code (RFC 9964 §3)`, async () => {
    using key = await Key.fromJwk(rfcKey(alg));
    let textCode: string | undefined;
    try {
      await jweEncryptCompact(PAYLOAD, { enc: "A128GCM", recipients: [{ alg: "ECDH-ES", key: rfcKey(alg) }] });
    } catch (e) {
      textCode = e instanceof PolyjoseError ? e.code : String(e);
    }
    assert.ok(textCode !== undefined, "the JWK path refuses an AKP key for JWE");
    await rejectsWith(jweEncryptCompact(PAYLOAD, { enc: "A128GCM", recipients: [{ alg: "ECDH-ES", key }] }), textCode);
  });
}

test("dispose() and [Symbol.dispose]() are idempotent; use after release is InvalidKey, members included", async () => {
  const key = await Key.fromJwk(await jwkGenerateForAlg("ES256"));
  const set = await KeySet.fromJwks({ keys: [await jwkToPublic(await jwkGenerateForAlg("ES256"))] });
  key.dispose();
  key.dispose();
  key[Symbol.dispose]();
  set.dispose();
  set[Symbol.dispose]();
  const e = await rejectsWith(jwsSignCompact(PAYLOAD, key, { protectedHeader: { alg: "ES256" } }), "InvalidKey");
  assert.equal(e.message, "invalid key: key was released");
  assert.throws(() => key.kty(), (x: unknown) => x instanceof PolyjoseError && x.code === "InvalidKey");
  await rejectsWith(key.publicJwk(), "InvalidKey");
  await rejectsWith(key.thumbprint(), "InvalidKey");
  await rejectsWith(jwtVerifyWithJwks("a.b.c", set, { allowedAlgs: ["ES256"] }), "InvalidKey");
});

test("a dispose() while jwsSignCompact is pending lets it resolve with a valid token (ADR 0076 §3)", async () => {
  const jwk = await jwkGenerateForAlg("ML-DSA-87");
  const key = await Key.fromJwk(jwk);
  // The backend takes its reference when the call is made, on the JS thread, before queueing.
  const pending = jwsSignCompact(PAYLOAD, key, { protectedHeader: { alg: "ML-DSA-87" } });
  key.dispose();
  const token = await pending;
  assert.deepEqual((await jwsVerifyCompact(token, await jwkToPublic(jwk), { allowedAlgs: ["ML-DSA-87"] })).payload, PAYLOAD);
  await rejectsWith(jwsSignCompact(PAYLOAD, key, { protectedHeader: { alg: "ML-DSA-87" } }), "InvalidKey");
});

test("using releases the key at the end of its block; Symbol.dispose exists on the engines floor", async () => {
  assert.equal(typeof Symbol.dispose, "symbol", "Node >= 22.12 defines Symbol.dispose");
  let escaped: Key | undefined;
  {
    using key = await Key.fromJwk(await jwkGenerateOct(32));
    escaped = key;
    assert.equal(key.kty(), "oct");
  }
  assert.throws(() => escaped.kty(), PolyjoseError);
  // Native `using` (no tsc downlevelling) where the engine has it: Node 24 ships it.
  const major = Number(host.versions.node.split(".")[0]);
  if (major >= 24) {
    const AsyncFunction = (async () => {}).constructor as new (...args: string[]) => (...a: unknown[]) => Promise<unknown>;
    const body = "let k; { using key = await Key.fromJwk(jwk); k = key; if (key.kty() !== 'oct') throw new Error('kty'); } return k;";
    const k = (await new AsyncFunction("Key", "jwk", body)(Key, await jwkGenerateOct(32))) as Key;
    assert.throws(() => k.kty(), PolyjoseError, "native using disposed the key");
  }
});

test("no secret marker in util.inspect, JSON.stringify, String, errors or PolyjoseError fields (ADR 0076 §6)", async () => {
  const cases: { jwk: JwkObject; member: string }[] = [
    { jwk: await jwkGenerateOct(32), member: "k" },
    { jwk: await jwkGenerateEc("P-256"), member: "d" },
    { jwk: await jwkGenerateForAlg("ML-DSA-44"), member: "priv" },
  ];
  for (const { jwk, member } of cases) {
    const marker = jwk[member] as string;
    assert.equal(typeof marker, "string");
    const key = await Key.fromJwk(jwk);
    const shown = [
      util.inspect(key),
      util.inspect(key, { showHidden: true, depth: 10 }),
      JSON.stringify(key),
      String(key),
      JSON.stringify(Object.getOwnPropertyNames(key)),
    ];
    const errors: unknown[] = [];
    const collect = async (p: Promise<unknown>): Promise<void> => {
      try {
        await p;
      } catch (e) {
        errors.push(e);
      }
    };
    await collect(jwsVerifyCompact("a.b.c", key, { allowedAlgs: [] }));
    await collect(jwsSignCompact(PAYLOAD, key, { protectedHeader: { alg: "PS256" } }));
    await collect(Key.fromJwk(jwk, "RS256"));
    await collect(key.thumbprint("sha-1" as never));
    if (member === "k") await collect(key.publicJwk());
    key.dispose();
    await collect(jwsSignCompact(PAYLOAD, key, { protectedHeader: { alg: "HS256" } }));
    assert.ok(errors.length >= 5, `${member}: the error cases ran`);
    for (const e of errors) {
      assert.ok(e instanceof PolyjoseError, `${member}: ${String(e)}`);
      shown.push(e.message, e.code, String(e.stack), util.inspect(e, { showHidden: true, depth: 10 }), JSON.stringify(e));
    }
    for (const text of shown) assert.ok(!text.includes(marker), `${member}: the marker appears in ${text.slice(0, 120)}`);
    assert.equal(JSON.stringify(key), "{}");
  }
});

test("ML-DSA-87 in a worker_threads Worker with default resourceLimits: build, sign, verify twice, dispose, InvalidKey (ADR 0078 §6, §8)", async () => {
  const { Worker } = host.getBuiltinModule("node:worker_threads");
  const worker = new Worker(path.join(path.dirname(thisFile), "key-object-worker.js"), { workerData: rfcKey("ML-DSA-87") });
  const result = await new Promise<unknown>((resolve, reject) => {
    worker.once("message", resolve);
    worker.once("error", reject);
  });
  await worker.terminate();
  assert.deepEqual(result, {
    ok: true,
    threadId: (result as { threadId: number }).threadId,
    steps: [
      "fromJwk AKP ML-DSA-87",
      "jwsSignCompact",
      "jwtSign 3 parts",
      "jwsVerifyCompact 1",
      "jwsVerifyCompact 2",
      "dispose",
      "use after dispose InvalidKey",
    ],
  });
  assert.notEqual((result as { threadId: number }).threadId, 0, "it ran in a worker, not on the main thread");
});
