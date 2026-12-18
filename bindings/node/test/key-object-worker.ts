// The small-stack case of test/key-object.test.ts (ADR 0078 §6, §8), run inside a worker_threads
// Worker with Node's default resourceLimits: a private ML-DSA-87 key object is built, signs a JWS
// and a JWT, verifies twice, is disposed, and is then refused with InvalidKey. Each operation is an
// napi AsyncTask (ADR 0031 §2): its Rust work runs on the libuv pool, not on this thread; the key
// object's synchronous members and its release run on this worker's own thread.
import { Key, PolyjoseError, jwsSignCompact, jwsVerifyCompact, jwtSign } from "@polyjose/node";

interface WorkerThreads {
  readonly parentPort: { postMessage(value: unknown): void } | null;
  readonly workerData: unknown;
  readonly threadId: number;
}
const host = (globalThis as unknown as { process: { getBuiltinModule(id: "node:worker_threads"): WorkerThreads } }).process;
const { parentPort, workerData, threadId } = host.getBuiltinModule("node:worker_threads");

const steps: string[] = [];
try {
  const jwk = workerData as string;
  const key = await Key.fromJwk(jwk);
  steps.push(`fromJwk ${key.kty()} ${String(key.alg())}`);
  const payload = Uint8Array.from("small stacks", (c) => c.charCodeAt(0));
  const jws = await jwsSignCompact(payload, key, { protectedHeader: { alg: "ML-DSA-87" } });
  steps.push("jwsSignCompact");
  const jwt = await jwtSign({ sub: "worker" }, key, { alg: "ML-DSA-87" });
  steps.push(`jwtSign ${jwt.split(".").length} parts`);
  // Twice: the second verification reuses whatever the first kept (ADR 0081).
  for (let i = 0; i < 2; i++) {
    const verified = await jwsVerifyCompact(jws, key, { allowedAlgs: ["ML-DSA-87"] });
    if (String.fromCharCode(...verified.payload) !== "small stacks") throw new Error("the verified payload differs");
    steps.push(`jwsVerifyCompact ${i + 1}`);
  }
  key.dispose();
  steps.push("dispose");
  try {
    await jwsSignCompact(payload, key, { protectedHeader: { alg: "ML-DSA-87" } });
    steps.push("use after dispose resolved");
  } catch (e) {
    steps.push(e instanceof PolyjoseError ? `use after dispose ${e.code}` : `use after dispose threw ${String(e)}`);
  }
  parentPort?.postMessage({ ok: true, threadId, steps });
} catch (e) {
  parentPort?.postMessage({ ok: false, threadId, steps, error: e instanceof Error ? `${e.name}: ${e.message}` : String(e) });
}
