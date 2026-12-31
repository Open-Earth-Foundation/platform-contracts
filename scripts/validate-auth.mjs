#!/usr/bin/env node
// Validate identity payloads against the v1 auth contract.
//
// Usage:
//   node scripts/validate-auth.mjs <kind> <file> [...]   validate files of one kind
//   node scripts/validate-auth.mjs --examples            validate the bundled examples
//
// Kinds: discovery, token-response, access-token, id-token.
// A file holds a JSON payload. For access-token and id-token it can instead hold
// the raw JWT: then its header (alg, typ) is checked too and the payload is
// decoded. The signature is not verified. Exits 1 on any failure.
//
// Also importable: `import { validateAuth, validateJwt } from ".../validate-auth.mjs"`.

import { readFileSync, readdirSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const authDir = join(root, "auth", "v1");
const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));

/** The JWT `typ` header each token kind must carry. */
const TOKEN_TYPES = { "access-token": "at+jwt", "id-token": "JWT" };
export const KINDS = ["discovery", "token-response", ...Object.keys(TOKEN_TYPES)];

const ajv = new Ajv2020({ allErrors: true, strict: false });
addFormats(ajv);
for (const kind of KINDS) {
  ajv.addSchema(readJson(join(authDir, `${kind}.schema.json`)), kind);
}

const result = (errors) => ({ ok: errors.length === 0, errors });

/** Validates a decoded payload of the given kind. @returns {{ ok: boolean, errors: string[] }} */
export function validateAuth(kind, payload) {
  const validate = ajv.getSchema(kind);
  if (!validate) return result([`unknown kind: ${kind} (expected ${KINDS.join(", ")})`]);
  if (validate(payload)) return result([]);
  return result(validate.errors.map((e) => `${e.instancePath || "/"} ${e.message}`));
}

/** Checks a raw JWT's header and validates its payload. Does not verify the signature. */
export function validateJwt(kind, jwt) {
  const expectedTyp = TOKEN_TYPES[kind];
  if (!expectedTyp) return result([`${kind} is not a token kind`]);
  const parts = jwt.trim().split(".");
  if (parts.length !== 3) return result(["not a JWT: expected three dot-separated parts"]);
  let header, payload;
  try {
    header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  } catch {
    return result(["not a JWT: header or payload is not base64url JSON"]);
  }
  const errors = [];
  if (header.alg !== "RS256") errors.push(`header alg is ${header.alg}, expected RS256`);
  if (header.typ !== expectedTyp) errors.push(`header typ is ${header.typ}, expected ${expectedTyp}`);
  if (!header.kid) errors.push("header kid is missing");
  return result([...errors, ...validateAuth(kind, payload).errors]);
}

function validateFile(kind, file) {
  const text = readFileSync(file, "utf8").trim();
  return TOKEN_TYPES[kind] && !text.startsWith("{") ? validateJwt(kind, text) : validateAuth(kind, JSON.parse(text));
}

function main(args) {
  let jobs;
  if (args[0] === "--examples") {
    const dir = join(authDir, "examples");
    jobs = readdirSync(dir).map((f) => ({ kind: basename(f, ".json"), file: join(dir, f) }));
  } else {
    const [kind, ...files] = args;
    jobs = files.map((file) => ({ kind, file }));
  }
  if (!jobs.length) {
    console.error(`usage: validate-auth.mjs <${KINDS.join("|")}> <file> [...] | --examples`);
    process.exit(2);
  }
  let failed = 0;
  for (const { kind, file } of jobs) {
    const { ok, errors } = validateFile(kind, file);
    if (ok) {
      console.log(`ok    ${file} (${kind})`);
    } else {
      failed++;
      console.error(`FAIL  ${file} (${kind})\n  ${errors.join("\n  ")}`);
    }
  }
  process.exit(failed ? 1 : 0);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2));
}
