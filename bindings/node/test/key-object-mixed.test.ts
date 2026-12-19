// Key objects beside JWKs and hostile arguments, through the built @polyjose/node (ADR 0075 §2,
// ADR 0076 §3, RFC 8725 §3.1): a nested JWT call with a key object on one side and a JWK on the
// other gives the text path's result and error, and a hostile key argument (a proxy, a revoked
// proxy, an object carrying only the key mark) is refused or rejected, never a crash and never an
// accepted key. No assertion reads a clock (pipeline rule 8).
import { assert, test } from "../../ts-common/dist/node/builtins.js";
import {
  Key,
  KeySet,
  PolyjoseError,
  base64urlEncode,
  jwkGenerateEc,
  jwkGenerateOct,
  jwkToPublic,
  jwsSignCompact,
  jwsVerifyCompact,
  jwtDecryptNested,
  jwtDecryptNestedWithJwks,
  jwtEncryptNested,
  jwtSign,
} from "@polyjose/node";
import type { JwkObject } from "@polyjose/node";

const PAYLOAD = Uint8Array.from("mixed key objects", (c) => c.charCodeAt(0));
const NOW = 1_700_000_000;

async function codeOf(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    return e instanceof PolyjoseError ? e.code : `non-PolyjoseError: ${String(e)}`;
  }
  return "resolved";
}

async function nested(): Promise<{ token: string; sigPrivate: JwkObject; sigPublic: JwkObject; encKey: JwkObject }> {
  const sigPrivate = await jwkGenerateEc("P-256");
  const sigPublic = await jwkToPublic(sigPrivate);
  const encKey = await jwkGenerateOct(16);
  const jwt = await jwtSign({ sub: "mixed", exp: NOW + 600 }, sigPrivate, { alg: "ES256" });
  const token = await jwtEncryptNested(jwt, { enc: "A128GCM", recipients: [{ alg: "dir", key: encKey }] });
  return { token, sigPrivate, sigPublic, encKey };
}
const decrypt = { allowedAlgs: ["dir"], allowedEnc: ["A128GCM"] };
const verify = { allowedAlgs: ["ES256"], now: NOW };

test("jwtDecryptNested with a key object on one side and a JWK on the other equals the text path", async () => {
  const { token, sigPublic, encKey } = await nested();
  const viaText = await jwtDecryptNested(token, encKey, decrypt, sigPublic, verify);
  using dk = await Key.fromJwk(encKey);
  using vk = await Key.fromJwk(sigPublic);
  assert.deepEqual(await jwtDecryptNested(token, dk, decrypt, sigPublic, verify), viaText);
  assert.deepEqual(await jwtDecryptNested(token, encKey, decrypt, vk, verify), viaText);
  assert.deepEqual(await jwtDecryptNested(token, dk, decrypt, vk, verify), viaText);
  using set = await KeySet.fromJwks({ keys: [sigPublic] });
  const setText = await jwtDecryptNestedWithJwks(token, encKey, decrypt, { keys: [sigPublic] }, verify);
  assert.deepEqual(await jwtDecryptNestedWithJwks(token, dk, decrypt, { keys: [sigPublic] }, verify), setText);
  assert.deepEqual(await jwtDecryptNestedWithJwks(token, encKey, decrypt, set, verify), setText);
  // The caller's key objects survive the mixed calls (only temporaries are released).
  assert.equal(dk.kty(), "oct");
});

test("a mixed nested call fails with the text path's code, for each way it can fail", async () => {
  const { token, sigPublic, encKey } = await nested();
  const wrongSig = await jwkToPublic(await jwkGenerateEc("P-256"));
  const wrongEnc = await jwkGenerateOct(16);
  using dk = await Key.fromJwk(encKey);
  using wdk = await Key.fromJwk(wrongEnc);
  using vk = await Key.fromJwk(sigPublic);
  using wvk = await Key.fromJwk(wrongSig);
  const cases: [string, () => Promise<unknown>, () => Promise<unknown>][] = [
    ["wrong verify key", () => jwtDecryptNested(token, dk, decrypt, wrongSig, verify), () => jwtDecryptNested(token, encKey, decrypt, wrongSig, verify)],
    ["wrong verify key object", () => jwtDecryptNested(token, encKey, decrypt, wvk, verify), () => jwtDecryptNested(token, encKey, decrypt, wrongSig, verify)],
    ["wrong decrypt key", () => jwtDecryptNested(token, wdk, decrypt, sigPublic, verify), () => jwtDecryptNested(token, wrongEnc, decrypt, sigPublic, verify)],
    ["bad JWK beside a key object", () => jwtDecryptNested(token, dk, decrypt, { kty: "bogus" }, verify), () => jwtDecryptNested(token, encKey, decrypt, { kty: "bogus" }, verify)],
    ["alg not allowed", () => jwtDecryptNested(token, dk, decrypt, sigPublic, { allowedAlgs: ["ES384"], now: NOW }), () => jwtDecryptNested(token, encKey, decrypt, sigPublic, { allowedAlgs: ["ES384"], now: NOW })],
    ["no allowed alg", () => jwtDecryptNested(token, dk, decrypt, vk, { allowedAlgs: [], now: NOW }), () => jwtDecryptNested(token, encKey, decrypt, sigPublic, { allowedAlgs: [], now: NOW })],
    ["none", () => jwtDecryptNested(token, dk, decrypt, vk, { allowedAlgs: ["none"], now: NOW }), () => jwtDecryptNested(token, encKey, decrypt, sigPublic, { allowedAlgs: ["none"], now: NOW })],
    ["not a token", () => jwtDecryptNested("a.b.c.d.e", dk, decrypt, sigPublic, verify), () => jwtDecryptNested("a.b.c.d.e", encKey, decrypt, sigPublic, verify)],
    ["expired", () => jwtDecryptNested(token, dk, decrypt, sigPublic, { allowedAlgs: ["ES256"], now: NOW + 100_000 }), () => jwtDecryptNested(token, encKey, decrypt, sigPublic, { allowedAlgs: ["ES256"], now: NOW + 100_000 })],
    // Two invalid inputs: the JWE policy is built before the verify key is read (conformance
    // "Step order"), so an empty decrypt allow-list wins over a bogus verify JWK on both paths.
    ["empty decrypt allow-list and a bogus verify JWK", () => jwtDecryptNested(token, dk, { allowedAlgs: [], allowedEnc: ["A128GCM"] }, { kty: "bogus" }, verify), () => jwtDecryptNested(token, encKey, { allowedAlgs: [], allowedEnc: ["A128GCM"] }, { kty: "bogus" }, verify)],
    ["empty decrypt enc list and a bogus JWK Set", () => jwtDecryptNestedWithJwks(token, dk, { allowedAlgs: ["dir"], allowedEnc: [] }, { keys: "bogus" } as never, verify), () => jwtDecryptNestedWithJwks(token, encKey, { allowedAlgs: ["dir"], allowedEnc: [] }, { keys: "bogus" } as never, verify)],
  ];
  for (const [name, mixed, text] of cases) {
    const want = await codeOf(text());
    assert.notEqual(want, "resolved", `${name}: the text path fails`);
    assert.equal(await codeOf(mixed()), want, name);
  }
  assert.equal(await codeOf(jwtDecryptNested(token, encKey, { allowedAlgs: [], allowedEnc: ["A128GCM"] }, { kty: "bogus" }, verify)), "AlgorithmNotAllowed");
  // A released key object in a mixed call is InvalidKey, and the temporary does not leak a failure.
  const released = await Key.fromJwk(encKey);
  released.dispose();
  assert.equal(await codeOf(jwtDecryptNested(token, released, decrypt, sigPublic, verify)), "InvalidKey");
  assert.equal(await codeOf(jwtDecryptNested(token, encKey, decrypt, released, verify)), "InvalidKey");
});

test("a dispose() while a mixed nested call is pending does not end it, in all four shapes (ADR 0076 §3)", async () => {
  const { token, sigPublic, encKey } = await nested();
  const want = await jwtDecryptNested(token, encKey, decrypt, sigPublic, verify);
  const wantSet = await jwtDecryptNestedWithJwks(token, encKey, decrypt, { keys: [sigPublic] }, verify);
  const shapes: [string, (dk: Key, vk: Key, set: KeySet) => Promise<unknown>, unknown][] = [
    ["decrypt key object, verify JWK", (dk) => jwtDecryptNested(token, dk, decrypt, sigPublic, verify), want],
    ["decrypt JWK, verify key object", (_dk, vk) => jwtDecryptNested(token, encKey, decrypt, vk, verify), want],
    ["decrypt key object, JWK Set", (dk) => jwtDecryptNestedWithJwks(token, dk, decrypt, { keys: [sigPublic] }, verify), wantSet],
    ["decrypt JWK, KeySet", (_dk, _vk, set) => jwtDecryptNestedWithJwks(token, encKey, decrypt, set, verify), wantSet],
  ];
  for (const [name, call, expected] of shapes) {
    const dk = await Key.fromJwk(encKey);
    const vk = await Key.fromJwk(sigPublic);
    const set = await KeySet.fromJwks({ keys: [sigPublic] });
    const pending = call(dk, vk, set);
    // Released in the same tick, while the temporary for the JWK side is still being built.
    dk.dispose();
    vk.dispose();
    set.dispose();
    assert.deepEqual(await pending, expected, name);
    // The caller's key objects stay released.
    assert.equal(await codeOf(jwtDecryptNested(token, dk, decrypt, sigPublic, verify)), "InvalidKey", name);
  }
});

test("hostile key arguments are never accepted and never crash", async () => {
  const jwk = await jwkGenerateOct(32);
  using key = await Key.fromJwk(jwk);
  const revocable = Proxy.revocable({}, {});
  revocable.revoke();
  const hostile: [string, unknown][] = [
    ["a Proxy of a key object", new Proxy(key, {})],
    ["a Proxy of a Key.prototype", new Proxy(Object.create(Key.prototype) as object, {})],
    ["an object with the Key prototype and no key", Object.create(Key.prototype) as object],
    ["an object carrying only the mark", Object.create({ [Symbol.for("dev.polyjose.Key")]: true }) as object],
    ["a KeySet where a Key belongs", await KeySet.fromJwks({ keys: [jwk] })],
    ["a revoked Proxy", revocable.proxy],
    ["a Proxy whose prototype trap throws", new Proxy({}, { getPrototypeOf: () => { throw new Error("trap"); } })],
  ];
  for (const [name, value] of hostile) {
    let outcome: unknown = "resolved";
    try {
      await jwsSignCompact(PAYLOAD, value as never, { protectedHeader: { alg: "HS256" } });
    } catch (e) {
      outcome = e;
    }
    assert.notEqual(outcome, "resolved", `${name}: not accepted as a key`);
    assert.ok(outcome instanceof Error, `${name}: an Error, got ${String(outcome)}`);
  }
  // A getter on an options record that releases the key runs before the backend takes its
  // reference, so the call is InvalidKey, never a use after release.
  const victim = await Key.fromJwk(jwk);
  const options = {
    get protectedHeader(): { alg: string } {
      victim.dispose();
      return { alg: "HS256" };
    },
  };
  assert.equal(await codeOf(jwsSignCompact(PAYLOAD, victim, options)), "InvalidKey");
});

test("a key object bound to an alg signs and verifies under that alg only, and the allow-list still decides", async () => {
  const jwk = await jwkGenerateOct(64);
  using bound = await Key.fromJwk(jwk, "HS384");
  assert.equal(bound.alg(), "HS384");
  const token = await jwsSignCompact(PAYLOAD, bound, { protectedHeader: { alg: "HS384" } });
  assert.deepEqual((await jwsVerifyCompact(token, bound, { allowedAlgs: ["HS384"] })).payload, PAYLOAD);
  assert.equal(await codeOf(jwsSignCompact(PAYLOAD, bound, { protectedHeader: { alg: "HS512" } })), "KeyAlgorithmMismatch");
  for (const allowed of [["HS512"], ["HS256", "HS512"], ["none"], []]) {
    assert.equal(await codeOf(jwsVerifyCompact(token, bound, { allowedAlgs: allowed })), "AlgorithmNotAllowed", JSON.stringify(allowed));
  }
  // A key bound to HS384 never verifies a token that claims HS512 even when HS512 is allowed.
  using family = await Key.fromJwk(jwk);
  const hs512 = await jwsSignCompact(PAYLOAD, family, { protectedHeader: { alg: "HS512" } });
  assert.notEqual(await codeOf(jwsVerifyCompact(hs512, bound, { allowedAlgs: ["HS384", "HS512"] })), "resolved");
  // A forged unsecured token is refused with the key object too.
  const bytes = (s: string): Uint8Array => Uint8Array.from(s, (c) => c.charCodeAt(0));
  const forged = `${await base64urlEncode(bytes('{"alg":"none"}'))}.${await base64urlEncode(bytes("x"))}.`;
  assert.equal(await codeOf(jwsVerifyCompact(forged, family, { allowedAlgs: ["HS256", "none"] })), "AlgorithmNotAllowed");
});

test("a dispose() of both key objects while a nested call is pending does not end it (ADR 0076 §3)", async () => {
  const { token, sigPublic, encKey } = await nested();
  const want = await jwtDecryptNested(token, encKey, decrypt, sigPublic, verify);
  const wantSet = await jwtDecryptNestedWithJwks(token, encKey, decrypt, { keys: [sigPublic] }, verify);
  const dk = await Key.fromJwk(encKey);
  const vk = await Key.fromJwk(sigPublic);
  const set = await KeySet.fromJwks({ keys: [sigPublic] });
  const a = jwtDecryptNested(token, dk, decrypt, vk, verify);
  const b = jwtDecryptNestedWithJwks(token, dk, decrypt, set, verify);
  dk.dispose();
  vk.dispose();
  set.dispose();
  assert.deepEqual(await a, want);
  assert.deepEqual(await b, wantSet);
});

test("a key object cannot be forged, subclassed or constructed by a caller", async () => {
  const jwk = await jwkGenerateOct(32);
  using real = await Key.fromJwk(jwk);
  const Ctor = Key as unknown as new (...args: unknown[]) => Key;
  for (const args of [[], [Symbol("polyjose key object"), {}, {}], [Symbol.for("polyjose key object"), {}, {}]]) {
    assert.throws(() => new Ctor(...args), TypeError);
  }
  const Sub = class extends Ctor {};
  assert.throws(() => new Sub(), TypeError);
  const RealCtor = real.constructor as unknown as new (...args: unknown[]) => Key;
  assert.throws(() => new RealCtor(Symbol("x"), {}, {}), TypeError);
  const KSCtor = KeySet as unknown as new (...args: unknown[]) => KeySet;
  assert.throws(() => new KSCtor(), TypeError);
  // An instance made without a constructor is no key.
  const forged = Object.create(Object.getPrototypeOf(real) as object) as Key;
  assert.equal(await codeOf(jwsSignCompact(PAYLOAD, forged, { protectedHeader: { alg: "HS256" } })), "InvalidKey");
  // A Key given where only JWK text goes is a TypeError that names where key objects go.
  await assert.rejects(jwtEncryptNested("a.b.c", { enc: "A128GCM", recipients: [{ alg: "dir", key: real as never }] }), TypeError);
  await assert.rejects(jwkToPublic(real as never), /does not take a Key/);
});
