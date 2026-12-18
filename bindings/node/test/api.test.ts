// The built @polyjose/node package (ADR 0031 §1-§3, ADR 0034 §8), run with `node --test` against
// the compiled output: its ESM and CommonJS (require(esm)) entries, its error mapping, its
// manifest and the committed npm/<platform>/ directories.
import { assert, fs, path, test } from "../../ts-common/dist/node/builtins.js";
import * as esm from "@polyjose/node";
import { ERROR_CODES, PolyjoseError, base64urlDecode, errorCodes, jwkParse } from "@polyjose/node";
import { backend } from "../backend.js";
import { createApi, PolyjoseError as FacadePolyjoseError } from "../facade/api.js";
import type { Backend } from "../facade/backend.js";

interface NodeModule {
  createRequire(from: string): (id: string) => unknown;
}
interface NodeUrl {
  fileURLToPath(url: string): string;
}
const host = (
  globalThis as unknown as {
    process: { getBuiltinModule(id: "node:module"): NodeModule; getBuiltinModule(id: "node:url"): NodeUrl };
  }
).process;
const thisFile = host.getBuiltinModule("node:url").fileURLToPath((import.meta as unknown as { url: string }).url);
/** bindings/node: this file is bindings/node/dist/api.test.js. */
const pkgDir = path.resolve(path.dirname(thisFile), "..");
const repo = path.resolve(pkgDir, "..", "..");

const readJson = (file: string): unknown => JSON.parse(fs.readFileSync(file, "utf8"));
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null;
function record(v: unknown, what: string): Record<string, unknown> {
  assert.ok(isRecord(v), `${what} is an object`);
  return v;
}

/** `version` of `[workspace.package]` in the root Cargo.toml, the release version every manifest carries. */
function workspaceVersion(): string {
  const toml = fs.readFileSync(path.join(repo, "Cargo.toml"), "utf8");
  const section = toml.split(/^\[workspace\.package\]$/m)[1]?.split(/^\[/m)[0] ?? "";
  const m = /^version = "([^"]+)"$/m.exec(section);
  assert.ok(m?.[1] !== undefined, "[workspace.package] version in Cargo.toml");
  return m[1];
}

/**
 * The names of `kind` (`op`, `object`) in bindings/api-inventory.txt (ADR 0030 §4) that the package
 * exports, in its order. The package's API is the facade's (ADR 0031 §1), so an entry marked
 * `only <mode>...` is exported only when `js` is among its modes (ADR 0071 §5); the adapter-only
 * key-object operations (`only surface node wasm`, ADR 0075 §2) are not, as
 * `scripts/check-binding-api.sh node` checks.
 */
function inventoryNames(kind: "op" | "object"): string[] {
  return fs
    .readFileSync(path.join(repo, "bindings", "api-inventory.txt"), "utf8")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.startsWith(`${kind} `))
    .map((line) => line.slice(kind.length + 1).trim().split(/\s+/))
    .filter(([, marker, ...modes]) => marker !== "only" || modes.includes("js"))
    .map(([name]) => name ?? "");
}

const inventoryOps = (): string[] => inventoryNames("op");

/** Every inventory operation and key object class, plus the facade's PolyjoseError and ERROR_CODES (BACKEND.md). */
function expectedExports(): string[] {
  const ops = inventoryOps();
  assert.equal(ops.length, 35, "ADR 0030 §4 has 32 operations, and ADR 0069 adds 3");
  assert.deepEqual(inventoryNames("object"), ["Key", "KeySet"], "ADR 0075 §1: the key object classes");
  return [...ops, ...inventoryNames("object"), "ERROR_CODES", "PolyjoseError"].sort();
}

test("the ESM entry exports every inventory operation, Key, KeySet, PolyjoseError and ERROR_CODES", () => {
  assert.deepEqual(Object.keys(esm).sort(), expectedExports());
  for (const op of inventoryOps()) {
    assert.equal(typeof (esm as unknown as Record<string, unknown>)[op], "function", op);
  }
  assert.equal(PolyjoseError, FacadePolyjoseError, "the facade's class, not a copy");
});

test("CommonJS require() of the package (require(esm), Node >= 22.12) exposes the same API", () => {
  const require = host.getBuiltinModule("node:module").createRequire(thisFile);
  const cjs = record(require("@polyjose/node"), "require('@polyjose/node')");
  assert.deepEqual(Object.keys(cjs).sort(), expectedExports());
  for (const name of expectedExports()) {
    assert.equal(cjs[name], (esm as unknown as Record<string, unknown>)[name], `${name}: one module instance`);
  }
});

test("a core failure rejects the Promise with a PolyjoseError whose code is in errorCodes()", async () => {
  const pending = base64urlDecode("a=");
  assert.ok(pending instanceof Promise, "operations return a Promise, never throw synchronously");
  const codes = await errorCodes();
  await assert.rejects(pending, (e: unknown) => {
    assert.ok(e instanceof PolyjoseError, "instanceof PolyjoseError");
    assert.ok(e instanceof Error);
    assert.equal(e.name, "PolyjoseError");
    assert.equal(e.code, "InvalidBase64");
    assert.ok(codes.includes(e.code), `${e.code} is in errorCodes()`);
    return true;
  });
});

test("errorCodes() equals the core's Error::CODES, as the rust-core reference run records it", async () => {
  const file = path.join(repo, "target", "conformance", "rust-core.json");
  assert.ok(
    fs.existsSync(file),
    `${file} missing: the reference run writes it (cargo test -p polyjose --test conformance; test.sh runs it)`,
  );
  const reference = record(readJson(file), "rust-core.json");
  assert.deepEqual(await errorCodes(), reference["error_codes"]);
  assert.deepEqual(await errorCodes(), [...ERROR_CODES], "the generated ErrorCode union matches the native list");
});

test("a napi argument error surfaces as a TypeError, never as a PolyjoseError", async () => {
  const codes = await errorCodes();
  // The raw napi layer throws its own Status code (StringExpected) synchronously ...
  assert.throws(
    () => backend.jwkParse(42 as unknown as string),
    (e: unknown) => {
      const code = record(e, "the napi error")["code"];
      assert.equal(typeof code, "string");
      assert.ok(!codes.includes(code as string), `napi's ${String(code)} is not a polyjose code`);
      return true;
    },
  );
  // ... which the facade maps to TypeError: the real napi error, through a backend that passes the
  // number on (the public API's own type check would stop it earlier).
  const wrapped: Backend = { ...backend, jwkParse: () => backend.jwkParse(42 as unknown as string) };
  await assert.rejects(createApi(wrapped).jwkParse("{}"), (e: unknown) => {
    assert.ok(e instanceof TypeError, "TypeError");
    assert.ok(!(e instanceof FacadePolyjoseError), "not a PolyjoseError");
    return true;
  });
  // The public API rejects a number for a JWK with a TypeError too.
  await assert.rejects(jwkParse(42 as never), (e: unknown) => e instanceof TypeError && !(e instanceof PolyjoseError));
});

test("package.json is the ADR 0031 ESM package with compiled output only (ADR 0047)", () => {
  const pkg = record(readJson(path.join(pkgDir, "package.json")), "package.json");
  assert.equal(pkg["name"], "@polyjose/node");
  assert.equal(pkg["type"], "module");
  assert.deepEqual(pkg["exports"], {
    ".": { types: "./index.d.ts", default: "./index.js" },
    "./package.json": "./package.json",
  });
  assert.deepEqual(pkg["engines"], { node: ">=22.12" });
  const files = pkg["files"];
  assert.ok(Array.isArray(files));
  for (const required of [
    "index.js",
    "index.d.ts",
    "backend.js",
    "addon-sha256.json",
    "LICENSE",
    "README.md",
    "THIRD-PARTY-NOTICES.txt",
  ]) {
    assert.ok(files.includes(required), `files lists ${required}`);
  }
  // ADR 0066, 0073 §2: the seven addons ship in this package, each named in the allow-list.
  const addons = platformDirs(pkg).map((dir) => `polyjose.${dir}.node`);
  for (const addon of addons) assert.ok(files.includes(addon), `files lists ${addon}`);
  for (const entry of files) {
    assert.equal(typeof entry, "string");
    assert.doesNotMatch(entry as string, /(?<!\.d)\.[cm]?ts$|\.map$|\.cjs$/, `files never ships ${String(entry)}`);
    if ((entry as string).endsWith(".node")) assert.ok(addons.includes(entry as string), `${String(entry)} is a shipped addon`);
  }
  const napi = record(pkg["napi"], "napi");
  assert.equal(napi["binaryName"], "polyjose");
  assert.deepEqual(record(pkg["devDependencies"], "devDependencies"), { "@napi-rs/cli": "3.10.12" });
  assert.equal(pkg["dependencies"], undefined, "no runtime dependencies");
  const scripts = record(pkg["scripts"], "scripts");
  assert.deepEqual(Object.keys(scripts).sort(), ["build", "test"], "no publish or install hooks (Gate 3, feature 0017)");
});

test("require('@polyjose/node/package.json') resolves through exports, for tooling and version probes", () => {
  // Without an "./package.json" export this throws ERR_PACKAGE_PATH_NOT_EXPORTED (review-code.md N6).
  const require = host.getBuiltinModule("node:module").createRequire(thisFile);
  const manifest = record(require("@polyjose/node/package.json"), "require('@polyjose/node/package.json')");
  assert.deepEqual(manifest, readJson(path.join(pkgDir, "package.json")), "the package's own manifest");
  assert.equal(manifest["version"], workspaceVersion(), "the release version, as scripts/release/check-version.sh requires");
});

/** The napi platform name of a target triple (ADR 0031 §2), e.g. aarch64-unknown-linux-musl -> linux-arm64-musl. */
function platformOf(triple: string): { dir: string; os: string; cpu: string; libc?: string } {
  const cpu = { x86_64: "x64", aarch64: "arm64" }[triple.split("-")[0] ?? ""];
  assert.ok(cpu !== undefined, `${triple}: known architecture`);
  if (triple.endsWith("-apple-darwin")) return { dir: `darwin-${cpu}`, os: "darwin", cpu };
  if (triple.endsWith("-pc-windows-msvc")) return { dir: `win32-${cpu}-msvc`, os: "win32", cpu };
  const libc = /-unknown-linux-(gnu|musl)$/.exec(triple)?.[1];
  assert.ok(libc !== undefined, `${triple}: a darwin, linux gnu/musl or windows msvc target`);
  return { dir: `linux-${cpu}-${libc}`, os: "linux", cpu, libc: libc === "gnu" ? "glibc" : "musl" };
}

test("napi.targets are the seven targets of ADR 0031 §2 as amended by ADR 0073 §2", () => {
  const pkg = record(readJson(path.join(pkgDir, "package.json")), "package.json");
  const targets = record(pkg["napi"], "napi")["targets"];
  assert.ok(Array.isArray(targets));
  assert.deepEqual(
    [...targets].sort(),
    [
      "aarch64-apple-darwin",
      "aarch64-pc-windows-msvc",
      "aarch64-unknown-linux-gnu",
      "aarch64-unknown-linux-musl",
      "x86_64-pc-windows-msvc",
      "x86_64-unknown-linux-gnu",
      "x86_64-unknown-linux-musl",
    ],
    "the seven targets (macOS on Apple silicon only, ADR 0073 §2)",
  );
});

/** The napi-rs platform names (e.g. linux-arm64-musl) of package.json `napi.targets`, sorted. */
function platformDirs(pkg: Record<string, unknown>): string[] {
  const targets = record(pkg["napi"], "napi")["targets"];
  assert.ok(Array.isArray(targets));
  return targets.map((t) => platformOf(t as string).dir).sort();
}

test("no optionalDependencies and no platform packages: one package ships every addon (feature 0017)", () => {
  // Until 0.1.1 each addon was an optional dependency, @polyjose/node-<platform>, that npm fetched
  // by os, cpu and libc. From 0.1.2 the addons are inside this package, so npm fetches nothing else
  // (and `--omit=optional` can't drop the addon).
  const pkg = record(readJson(path.join(pkgDir, "package.json")), "package.json");
  for (const field of ["optionalDependencies", "dependencies", "peerDependencies", "bundleDependencies", "bundledDependencies", "os", "cpu", "libc"]) {
    assert.equal(pkg[field], undefined, `package.json has no ${field}`);
  }
  assert.ok(!fs.existsSync(path.join(pkgDir, "npm")), "no npm/<platform>/ packages");
  const lock = record(readJson(path.join(pkgDir, "package-lock.json")), "package-lock.json");
  const packages = record(lock["packages"], "packages");
  assert.equal(record(packages[""], "the lock's root")["optionalDependencies"], undefined, "the lock's root has none");
  const ours = Object.keys(packages).filter((key) => key.includes("@polyjose/") || key.startsWith("npm/"));
  assert.deepEqual(ours, [], "the lock names no @polyjose package");
});
