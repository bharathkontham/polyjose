/**
 * The results document of ADR 0034 §2, built inside the runtime under test: the Chrome page
 * (`page.ts`) and the worker (`worker.ts`) both call {@link resultsDocument} with the vectors the
 * Node host collected (`host.ts`), so all three package runs share the shared JS runner
 * (`bindings/ts-common/conformance/runner.ts`) and this file. No Node imports: it runs in browsers and
 * workerd.
 *
 * The document is the one `bindings/ts-common/conformance/node-main.ts` writes for `wasm-pkg-node`:
 * `{ runner, polyjose, vectors_digest, features, error_codes, results }`, results sorted by id,
 * features `[]` (the bindings enable no vector feature, ADR 0034 §3), and `error_codes` from the
 * binding (ADR 0034 §8). `vectors_digest` (ADR 0060 §1-§3) is computed here, in the runtime, with
 * its own `crypto.subtle` (`subtleSha256`, ADR 0060 §5; never polyjose), over the very bytes the
 * runner then parses.
 */
import type { PolyjoseApi } from "../js/src/api.js";
import {
  runVectorsReport,
  subtleSha256,
  vectorsDigest,
  type DigestInput,
  type VectorFile,
  type VectorResult,
} from "../js/conformance/runner.js";

/** One vector file as the host read it: its path under `conformance/vectors/` and its raw bytes. */
export interface VectorBytes {
  readonly path: string;
  /** The file's bytes, standard base64 (RFC 4648 §4), so JSON carries them unchanged. */
  readonly base64: string;
}

/** What the host hands the runtime: the parsed `conformance/schema/vectors.schema.json` and the vector files. */
export interface VectorInput {
  readonly schema: unknown;
  readonly files: readonly VectorBytes[];
  /** Host-side failures (an unreadable file, a symbolic link), merged into the results as `fail`. */
  readonly failures: readonly VectorResult[];
}

/** The ADR 0034 §2 results file, with ADR 0060 §1's `vectors_digest`. */
export interface ResultsDocument {
  readonly runner: string;
  readonly polyjose: string;
  readonly vectors_digest: string;
  readonly features: readonly string[];
  readonly error_codes: readonly string[];
  readonly results: readonly VectorResult[];
}

/**
 * What a runtime returns to the host: the results document, and how many passing vectors gave the
 * same outcome with key objects (conformance/README.md "Key mode"), which the host prints and
 * leaves out of the results file.
 */
export interface RuntimeResults extends ResultsDocument {
  readonly keyModeEqual: number;
}

/** The bytes of standard base64 text (RFC 4648 §4). */
function fromBase64(text: string): Uint8Array {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/**
 * Runs every vector through `api` and returns the results document for `runner`. Each file's
 * bytes are hashed for the digest (id `<path>#0`, ADR 0045 §4) and decoded as UTF-8 for the
 * runner as node-main's `Buffer.toString("utf8")` does: a BOM is kept (`ignoreBOM`), not
 * stripped (ADR 0060 §2: no conversion). No file read means no digest: it throws (ADR 0060 §3).
 */
export async function resultsDocument(api: PolyjoseApi, runner: string, input: VectorInput): Promise<RuntimeResults> {
  const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
  const read: DigestInput[] = [];
  const files: VectorFile[] = [];
  for (const file of input.files) {
    const bytes = fromBase64(file.base64);
    read.push({ id: `${file.path}#0`, bytes });
    files.push({ path: file.path, json: decoder.decode(bytes) });
  }
  const digest = await vectorsDigest(read, subtleSha256);
  const features: string[] = [];
  const run = await runVectorsReport(api, files, { schema: input.schema, features });
  const results = [...run.results, ...input.failures].sort(
    (a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
  );
  return {
    runner,
    polyjose: await api.version(),
    vectors_digest: digest,
    features,
    error_codes: [...(await api.errorCodes())],
    results,
    keyModeEqual: run.keyModeEqual,
  };
}

/** One check of {@link errorShapeProbe}. */
export interface ProbeCheck {
  readonly what: string;
  readonly ok: boolean;
  readonly detail: string;
}

/** The outcome of {@link errorShapeProbe}; `ok` only if every check passed. */
export interface ProbeReport {
  readonly ok: boolean;
  readonly checks: readonly ProbeCheck[];
}

/**
 * Thrown errors are the facade's `PolyjoseError` in this runtime (ADR 0031 §1, §3): an
 * `instanceof Error` named `PolyjoseError` whose `code` is in `errorCodes()`, and a verify
 * without `allowedAlgs` is `AlgorithmNotAllowed` (RFC 8725 §3.1). The runner already treats any
 * other exception as a failing vector; this checks the shape directly, on each runtime.
 */
export async function errorShapeProbe(api: PolyjoseApi): Promise<ProbeReport> {
  const codes: readonly string[] = await api.errorCodes();
  const key = await api.jwkGenerateOct(32);
  const token = await api.jwsSignCompact(new TextEncoder().encode("probe"), key, { protectedHeader: { alg: "HS256" } });
  const cases: readonly { what: string; call: () => Promise<unknown>; code?: string }[] = [
    { what: "base64urlDecode of a non-base64url string", call: () => api.base64urlDecode("not base64url!") },
    { what: "jwkParse of a JWK without kty", call: () => api.jwkParse({ k: "AAAA" } as never) },
    {
      what: "jwsVerifyCompact without allowedAlgs",
      call: () => api.jwsVerifyCompact(token, key, {} as never),
      code: "AlgorithmNotAllowed",
    },
  ];
  const checks: ProbeCheck[] = [];
  for (const c of cases) {
    let thrown: unknown;
    let resolved = false;
    try {
      await c.call();
      resolved = true;
    } catch (e) {
      thrown = e;
    }
    if (resolved) {
      checks.push({ what: c.what, ok: false, detail: "resolved; expected a PolyjoseError" });
      continue;
    }
    const e = thrown;
    const ok =
      e instanceof api.PolyjoseError &&
      e instanceof Error &&
      e.name === "PolyjoseError" &&
      codes.includes(e.code) &&
      (c.code === undefined || e.code === c.code);
    const detail =
      e instanceof Error ? `${e.name} code=${String((e as { code?: unknown }).code)} instanceof PolyjoseError=${String(e instanceof api.PolyjoseError)}` : String(e);
    checks.push({ what: c.what, ok, detail });
  }
  return { ok: checks.every((c) => c.ok), checks };
}
