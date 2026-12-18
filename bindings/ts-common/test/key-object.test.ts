// The facade's key objects (ADR 0075 §1-§2, ADR 0076 §3, §5, §6), against the fake backend:
// construction, members, release and `using`, dispatch of every widened argument to the backend's
// `…WithKey` twin, the single-recipient rule of jweEncryptCompact, and the InvalidKey refusal of a
// key object made by another API or another copy of the facade.
import { assert, test } from "../node/builtins.js";
import { createApi, Key, KeySet, PolyjoseError, type PolyjoseApi } from "../src/api.js";
import { FakeKeyHandle, FakeKeySetHandle, fakeBackend, type Fake, type Handler, type Operation } from "./fake-backend.js";

const JWK = '{"kty":"oct","k":"AAAA"}';
const PUBLIC = '{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}';
const JWKS = `{"keys":[${PUBLIC}]}`;
const VERIFIED = { alg: "HS256", payload: new Uint8Array([1]), signatureIndex: 0 };
const DECRYPTED = { plaintext: new Uint8Array([1]), header: "{}", recipientIndex: 0 };
const JWT = { claims: "{}", header: "{}", alg: "HS256" };
const NESTED = { inner: JWT, outerHeader: "{}", recipientIndex: 0 };
const DECRYPT = { allowedAlgs: ["dir"], allowedEnc: ["A128GCM"] };
const JWT_VERIFY = { allowedAlgs: ["HS256"], now: 1 };

/** A fake backend whose every operation resolves, and whose constructors make fresh fake handles. */
function setup(extra: Partial<Record<Operation, Handler>> = {}): { api: PolyjoseApi; fake: Fake; keys: FakeKeyHandle[]; sets: FakeKeySetHandle[] } {
  const keys: FakeKeyHandle[] = [];
  const sets: FakeKeySetHandle[] = [];
  const fake = fakeBackend({
    handlers: {
      keyFromJwk: (() => {
        const h = new FakeKeyHandle({ alg: "ES256", kty: "EC", crv: "P-256", kid: "k1", isPrivate: true, publicJwk: PUBLIC });
        keys.push(h);
        return h;
      }) as Handler,
      keySetFromJwks: (() => {
        const h = new FakeKeySetHandle();
        sets.push(h);
        return h;
      }) as Handler,
      jwsSignCompact: () => "a.b.c",
      jwsSignCompactWithKey: () => "a.b.c",
      jwsVerifyCompact: () => VERIFIED,
      jwsVerifyCompactWithKey: () => VERIFIED,
      jwsVerifyJson: () => VERIFIED,
      jwsVerifyJsonWithKey: () => VERIFIED,
      jweEncryptCompact: () => "a.b.c.d.e",
      jweEncryptCompactWithKey: () => "a.b.c.d.e",
      jweDecryptCompact: () => DECRYPTED,
      jweDecryptCompactWithKey: () => DECRYPTED,
      jweDecryptJson: () => DECRYPTED,
      jweDecryptJsonWithKey: () => DECRYPTED,
      jwtSign: () => "a.b.c",
      jwtSignWithKey: () => "a.b.c",
      jwtVerify: () => JWT,
      jwtVerifyWithKey: () => JWT,
      jwtVerifyWithJwks: () => JWT,
      jwtVerifyWithKeySet: () => JWT,
      jwtDecryptNested: () => NESTED,
      jwtDecryptNestedWithKey: () => NESTED,
      jwtDecryptNestedWithJwks: () => NESTED,
      jwtDecryptNestedWithKeySet: () => NESTED,
      ...extra,
    },
  });
  return { api: createApi(fake.backend), fake, keys, sets };
}

async function rejectsWith(p: Promise<unknown>, code: string): Promise<PolyjoseError> {
  let thrown: unknown;
  try {
    await p;
  } catch (e) {
    thrown = e;
  }
  assert.ok(thrown instanceof PolyjoseError, `a PolyjoseError, got ${String(thrown)}`);
  assert.equal(thrown.code, code);
  return thrown;
}

test("Key.fromJwk passes the JWK as JSON text and alg as given; KeySet.fromJwks the set as text", async () => {
  const { api, fake } = setup();
  const key = await api.Key.fromJwk({ kty: "oct", k: "AAAA" }, "HS256");
  assert.ok(key instanceof api.Key && key instanceof Key);
  assert.deepEqual(fake.of("keyFromJwk")[0]?.args, [JWK, "HS256"]);
  await api.Key.fromJwk(JWK);
  assert.deepEqual(fake.of("keyFromJwk")[1]?.args, [JWK, undefined], "an absent alg reaches the backend as undefined");
  const set = await api.KeySet.fromJwks(JWKS);
  assert.ok(set instanceof api.KeySet && set instanceof KeySet);
  assert.deepEqual(fake.of("keySetFromJwks")[0]?.args, [JWKS]);
});

test("Key.fromJwk refuses a wrong JS type with a TypeError before the backend, and maps core codes", async () => {
  const { api, fake } = setup({ keyFromJwk: (() => {
    throw Object.assign(new Error("invalid key: x"), { code: "KeyAlgorithmMismatch" });
  }) as Handler });
  await assert.rejects(api.Key.fromJwk(42 as never), TypeError);
  await assert.rejects(api.Key.fromJwk(JWK, 7 as never), TypeError);
  await assert.rejects((api.KeySet.fromJwks as (x: unknown) => Promise<KeySet>)([]), TypeError);
  assert.equal(fake.of("keyFromJwk").length, 0);
  await rejectsWith(api.Key.fromJwk(JWK, "RS256"), "KeyAlgorithmMismatch");
});

test("the exported base classes build nothing: fromJwk and fromJwks reject with a TypeError", async () => {
  await assert.rejects(Key.fromJwk(JWK), TypeError);
  await assert.rejects(KeySet.fromJwks(JWKS), TypeError);
});

test("the members return the handle's public data; publicJwk is an object and thumbprint passes hash on", async () => {
  const { api, fake } = setup();
  const key = await api.Key.fromJwk(JWK);
  assert.equal(key.alg(), "ES256");
  assert.equal(key.kty(), "EC");
  assert.equal(key.crv(), "P-256");
  assert.equal(key.kid(), "k1");
  assert.equal(key.isPrivate(), true);
  assert.deepEqual(await key.publicJwk(), JSON.parse(PUBLIC));
  assert.equal(await key.thumbprint(), "tp:undefined");
  assert.equal(await key.thumbprint("sha-512"), "tp:sha-512");
  await assert.rejects(key.thumbprint(5 as never), TypeError);
  assert.equal(fake.calls.filter((c) => c.op !== "keyFromJwk").length, 0, "members are handle calls, not operations");
});

test("dispose and Symbol.dispose release the handle; afterwards every member and operation is InvalidKey", async () => {
  const { api, keys } = setup({
    jwsSignCompactWithKey: ((_p: Uint8Array, h: FakeKeyHandle) => {
      if (h.released > 0) throw Object.assign(new Error("invalid key: key was released"), { code: "InvalidKey" });
      return "a.b.c";
    }) as Handler,
  });
  const key = await api.Key.fromJwk(JWK);
  key.dispose();
  key.dispose();
  key[Symbol.dispose]();
  assert.equal(keys[0]?.released, 3, "every release reaches the surface, which makes it idempotent");
  assert.throws(
    () => key.kty(),
    (e: unknown) => e instanceof PolyjoseError && e.code === "InvalidKey" && e.message === "invalid key: key was released",
  );
  assert.throws(() => key.alg(), PolyjoseError);
  assert.throws(() => key.isPrivate(), PolyjoseError);
  await rejectsWith(key.publicJwk(), "InvalidKey");
  await rejectsWith(key.thumbprint(), "InvalidKey");
  await rejectsWith(api.jwsSignCompact(new Uint8Array(1), key, { protectedHeader: { alg: "ES256" } }), "InvalidKey");
});

test("using releases the key at the end of its block (ECMAScript explicit resource management)", async () => {
  const { api, keys, sets } = setup();
  {
    using key = await api.Key.fromJwk(JWK);
    using set = await api.KeySet.fromJwks(JWKS);
    assert.equal(key.kty(), "EC");
    assert.ok(set instanceof KeySet);
    assert.equal(keys[0]?.released, 0);
  }
  assert.equal(keys[0]?.released, 1);
  assert.equal(sets[0]?.released, 1);
});

test("a key object prints and serialises no member (ADR 0076 §6)", async () => {
  const { api } = setup();
  const key = await api.Key.fromJwk(JWK);
  const set = await api.KeySet.fromJwks(JWKS);
  for (const o of [key, set]) {
    assert.equal(JSON.stringify(o), "{}");
    assert.deepEqual(Object.keys(o), []);
    assert.deepEqual(Object.getOwnPropertyNames(o), []);
    assert.equal(String(o), "[object Object]");
  }
  assert.equal(key.constructor.name, "Key");
  assert.equal(set.constructor.name, "KeySet");
});

/** One widened argument per case: the call with a key object, the twin expected, and the handle positions. */
const DISPATCH: readonly {
  readonly op: Operation;
  readonly twin: Operation;
  readonly call: (api: PolyjoseApi, k: Key | string, s: KeySet | string) => Promise<unknown>;
  /** The argument indexes holding a handle in the twin's call. */
  readonly handles: readonly number[];
}[] = [
  { op: "jwsSignCompact", twin: "jwsSignCompactWithKey", handles: [1], call: (api, k) => api.jwsSignCompact(new Uint8Array(1), k, { protectedHeader: { alg: "ES256" } }) },
  { op: "jwsVerifyCompact", twin: "jwsVerifyCompactWithKey", handles: [1], call: (api, k) => api.jwsVerifyCompact("a.b.c", k, { allowedAlgs: ["ES256"] }) },
  { op: "jwsVerifyJson", twin: "jwsVerifyJsonWithKey", handles: [1], call: (api, k) => api.jwsVerifyJson("{}", k, { allowedAlgs: ["ES256"] }) },
  { op: "jweDecryptCompact", twin: "jweDecryptCompactWithKey", handles: [1], call: (api, k) => api.jweDecryptCompact("a.b.c.d.e", k, DECRYPT) },
  { op: "jweDecryptJson", twin: "jweDecryptJsonWithKey", handles: [1], call: (api, k) => api.jweDecryptJson("{}", k, DECRYPT) },
  { op: "jwtSign", twin: "jwtSignWithKey", handles: [1], call: (api, k) => api.jwtSign("{}", k, { alg: "ES256" }) },
  { op: "jwtVerify", twin: "jwtVerifyWithKey", handles: [1], call: (api, k) => api.jwtVerify("a.b.c", k, JWT_VERIFY) },
  { op: "jwtVerifyWithJwks", twin: "jwtVerifyWithKeySet", handles: [1], call: (api, _k, s) => api.jwtVerifyWithJwks("a.b.c", s, JWT_VERIFY) },
  { op: "jwtDecryptNested", twin: "jwtDecryptNestedWithKey", handles: [1, 3], call: (api, k) => api.jwtDecryptNested("t", k, DECRYPT, k, JWT_VERIFY) },
  { op: "jwtDecryptNestedWithJwks", twin: "jwtDecryptNestedWithKeySet", handles: [1, 3], call: (api, k, s) => api.jwtDecryptNestedWithJwks("t", k, DECRYPT, s, JWT_VERIFY) },
];

for (const d of DISPATCH) {
  test(`${d.op}: a key object goes to ${d.twin} as its handle, with the other arguments the text call gets`, async () => {
    const { api, fake, keys, sets } = setup();
    await d.call(api, JWK, JWKS);
    const text = fake.of(d.op)[0];
    assert.ok(text !== undefined, `${d.op} with JWK text calls ${d.op}`);
    const key = await api.Key.fromJwk(JWK);
    const set = await api.KeySet.fromJwks(JWKS);
    await d.call(api, key, set);
    const twin = fake.of(d.twin)[0];
    assert.ok(twin !== undefined, `${d.op} with a key object calls ${d.twin}`);
    assert.equal(fake.of(d.op).length, 1, "and not the text operation");
    assert.equal(twin.received.length, text.received.length);
    for (let i = 0; i < twin.received.length; i++) {
      if (d.handles.includes(i)) {
        const handle = twin.received[i];
        assert.ok(handle === keys[0] || handle === sets[0], `argument ${i} is the key object's handle`);
      } else {
        assert.deepEqual(twin.args[i], text.args[i], `argument ${i} as the text call has it`);
      }
    }
    assert.equal(keys[0]?.released, 0, "an operation never releases the caller's key");
  });
}

test("jwtDecryptNested(WithJwks): a JWK beside a key object is a temporary key, released when the call settles", async () => {
  const { api, fake, keys, sets } = setup({
    jwtDecryptNestedWithKeySet: (() => {
      throw Object.assign(new Error("invalid signature"), { code: "InvalidSignature" });
    }) as Handler,
  });
  const key = await api.Key.fromJwk(JWK);
  await api.jwtDecryptNested("t", key, DECRYPT, PUBLIC, JWT_VERIFY);
  assert.deepEqual(fake.of("keyFromJwk")[1]?.args, [PUBLIC, undefined]);
  assert.equal(fake.of("jwtDecryptNestedWithKey")[0]?.received[3], keys[1]);
  assert.equal(keys[1]?.released, 1, "the temporary key is released");
  assert.equal(keys[0]?.released, 0, "the caller's key is not");
  await rejectsWith(api.jwtDecryptNestedWithJwks("t", key, DECRYPT, JWKS, JWT_VERIFY), "InvalidSignature");
  assert.equal(sets[0]?.released, 1, "a temporary set is released on failure too");
  const set = await api.KeySet.fromJwks(JWKS);
  await assert.rejects(api.jwtDecryptNestedWithJwks("t", JWK, DECRYPT, set, JWT_VERIFY));
  assert.equal(keys[2]?.released, 1, "a temporary decrypt key is released");
  assert.equal(sets[1]?.released, 0);
});

test("jweEncryptCompact: one recipient holding a key object goes to jweEncryptCompactWithKey with its alg and every other member", async () => {
  const { api, fake, keys } = setup();
  const key = await api.Key.fromJwk(JWK);
  const aad = new Uint8Array([9]);
  await api.jweEncryptCompact(new Uint8Array([1, 2]), {
    enc: "A128GCM",
    protectedHeader: { cty: "x" },
    aad,
    compress: true,
    recipients: [{ alg: "ECDH-ES", key, header: { kid: "r" }, apu: new Uint8Array([3]), p2c: 1000 }],
  });
  const call = fake.of("jweEncryptCompactWithKey")[0];
  assert.ok(call !== undefined);
  assert.equal(call.received[1], keys[0]);
  assert.equal(call.args[2], "ECDH-ES");
  assert.deepEqual(call.args[3], { enc: "A128GCM", header: '{"kid":"r"}', apu: new Uint8Array([3]), p2c: 1000, protectedHeader: '{"cty":"x"}', aad, compress: true });
  assert.equal(fake.of("jweEncryptCompact").length, 0);
});

test("a key object anywhere else in an encryption is not JSON: a TypeError before the backend", async () => {
  const { api, fake } = setup();
  const key = await api.Key.fromJwk(JWK);
  const two = { enc: "A128GCM", recipients: [{ alg: "dir", key }, { alg: "dir", key: JWK }] } as never;
  await assert.rejects(api.jweEncryptCompact(new Uint8Array(1), two), TypeError);
  await assert.rejects(api.jweEncryptJson(new Uint8Array(1), { enc: "A128GCM", recipients: [{ alg: "dir", key }] } as never, "general"), TypeError);
  await assert.rejects(api.jwtEncryptNested("a.b.c", { enc: "A128GCM", recipients: [{ alg: "dir", key }] } as never), TypeError);
  await assert.rejects(api.jwsSignFlattened(new Uint8Array(1), { key } as never), TypeError);
  assert.equal(fake.calls.filter((c) => c.op !== "keyFromJwk").length, 0);
});

test("a KeySet where a key belongs, or a Key where a set belongs, is a TypeError", async () => {
  const { api } = setup();
  const key = await api.Key.fromJwk(JWK);
  const set = await api.KeySet.fromJwks(JWKS);
  await assert.rejects(api.jwtVerify("a.b.c", set as never, JWT_VERIFY), TypeError);
  await assert.rejects(api.jwtVerifyWithJwks("a.b.c", key as never, JWT_VERIFY), TypeError);
});

test("a key object of another API is InvalidKey, never sent to this backend (ADR 0076 §3)", async () => {
  const one = setup();
  const other = setup();
  const key = await other.api.Key.fromJwk(JWK);
  const set = await other.api.KeySet.fromJwks(JWKS);
  const e = await rejectsWith(one.api.jwtVerify("a.b.c", key, JWT_VERIFY), "InvalidKey");
  assert.match(e.message, /^invalid key: jwtVerify: key is a key object of another polyjose package$/);
  await rejectsWith(one.api.jwtVerifyWithJwks("a.b.c", set, JWT_VERIFY), "InvalidKey");
  await rejectsWith(one.api.jweEncryptCompact(new Uint8Array(1), { enc: "A128GCM", recipients: [{ alg: "dir", key }] }), "InvalidKey");
  assert.equal(one.fake.calls.length, 0);
});

test("a key object of another copy of the facade (the other package) is InvalidKey too", async () => {
  // A second instance of the compiled module, as a second package would load its own copy.
  const copy = (await import(`../src/api.js?copy=${Date.now()}`)) as typeof import("../src/api.js");
  assert.notEqual(copy.Key, Key);
  const theirs = setup();
  const foreignApi = copy.createApi(theirs.fake.backend);
  const key = await foreignApi.Key.fromJwk(JWK);
  const set = await foreignApi.KeySet.fromJwks(JWKS);
  const mine = setup();
  await rejectsWith(mine.api.jwsSignCompact(new Uint8Array(1), key as unknown as Key, { protectedHeader: { alg: "HS256" } }), "InvalidKey");
  await rejectsWith(mine.api.jwtVerifyWithJwks("a.b.c", set as unknown as KeySet, JWT_VERIFY), "InvalidKey");
  assert.equal(mine.fake.calls.length, 0);
});

test("an object made from Key.prototype without a key is InvalidKey; another class instance a TypeError", async () => {
  const { api, fake } = setup();
  const fakeKey = Object.create(Key.prototype) as Key;
  // Same facade copy and prototype, but no key: refused as a key object of another API.
  await rejectsWith(api.jwtSign("{}", fakeKey, { alg: "HS256" }), "InvalidKey");
  // A class instance without the mark is neither a key object nor JSON: a TypeError.
  await assert.rejects(api.jwtSign("{}", new (class Other {})() as never, { alg: "HS256" }), TypeError);
  assert.equal(fake.calls.length, 0);
});
