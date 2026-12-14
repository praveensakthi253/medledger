// Independently verifies an evidence bundle — no database, no server, no network.
// Usage: node sdk/src/cli/audit-verify.ts <bundle.json> [--pub trusted.pub.pem] [--json]
//
// Trust model: pass --pub with the public key you obtained from the operator
// THROUGH AN INDEPENDENT CHANNEL. Without it, the bundle's own key is used and a
// warning is printed with its fingerprint for you to confirm out of band.
//
// Exit codes: 0 intact, 2 tampering detected, 3 key not independently confirmed,
// 1 bad input.
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { loadPublicKey } from "../../../src/crypto.ts";
import { keyIdOf } from "../hash.ts";
import { verifyStream } from "../verify.ts";
import { EVIDENCE_FORMAT, type EvidenceBundle } from "../export.ts";

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: { pub: { type: "string" }, json: { type: "boolean", default: false } },
});

function fail(msg: string, code = 1): never {
  console.error(msg);
  process.exit(code);
}

const file = positionals[0];
if (!file) fail("Usage: node sdk/src/cli/audit-verify.ts <bundle.json> [--pub trusted.pub.pem] [--json]");

let bundle: EvidenceBundle;
try {
  bundle = JSON.parse(readFileSync(file, "utf8"));
} catch (e) {
  fail(`Could not read bundle: ${e instanceof Error ? e.message : e}`);
}
if (bundle.format !== EVIDENCE_FORMAT) fail(`Unexpected bundle format: ${bundle.format}`);

// Choose the key to trust.
const suppliedPem = values.pub ? readFileSync(values.pub, "utf8") : null;
const keyPem = suppliedPem ?? bundle.publicKeyPem;
let key;
try {
  key = loadPublicKey(keyPem);
} catch {
  fail("Could not parse the public key.");
}
const keyFingerprint = keyIdOf(key);
const keyConfirmed = suppliedPem != null;

// If an out-of-band key was supplied, it must match the one the bundle was signed under.
if (keyConfirmed && bundle.keyId && bundle.keyId !== keyFingerprint) {
  fail(`Supplied key (${keyFingerprint}) does not match the bundle's key id (${bundle.keyId}).`, 2);
}

const report = verifyStream(bundle.stream, bundle.events, bundle.checkpoints, [key]);

if (values.json) {
  console.log(JSON.stringify({ ...report, keyFingerprint, keyConfirmed }, null, 2));
} else {
  console.log(`Stream:            ${bundle.stream}`);
  console.log(`Exported at:       ${bundle.exportedAt}`);
  console.log(`Events checked:    ${report.eventsChecked}`);
  console.log(`Checkpoints:       ${report.checkpointsChecked}`);
  console.log(`Anchored through:  seq ${report.anchoredThrough}`);
  console.log(`Signing key:       ${keyFingerprint}${keyConfirmed ? " (supplied out-of-band ✓)" : " (from bundle — CONFIRM this fingerprint independently)"}`);
  console.log("");
  if (report.ok) {
    console.log("RESULT: INTACT — no tampering detected.");
  } else {
    console.log(`RESULT: TAMPERING DETECTED (${report.issues.length} issue(s)):`);
    for (const i of report.issues) console.log(`  seq ${i.seq}  ${i.code}  ${i.detail}`);
  }
  if (!keyConfirmed) {
    console.log("");
    console.log("⚠  The public key came from the bundle itself. A forged bundle can carry a matching key.");
    console.log("   Re-run with --pub pointing at the key you obtained from the operator independently.");
  }
}

process.exit(!report.ok ? 2 : keyConfirmed ? 0 : 3);
