// Trustless evidence verifier — runs entirely in the browser, no network calls.
// Re-implements the Audit Kit's canonical JSON, SHA-256 hash chain and Ed25519
// checkpoint verification using Web Crypto, so an auditor can confirm a stream's
// integrity from an exported bundle and a public key they obtained independently.
"use strict";

const GENESIS_HASH = "0".repeat(64);
const EVIDENCE_FORMAT = "medledger-evidence/1";
const $ = (id) => document.getElementById(id);

// ── Canonical JSON (must byte-match ../../src/canonical.ts for JSON values) ──
function canonical(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "string") return JSON.stringify(value);
  if (t === "number") {
    if (!Number.isFinite(value)) throw new Error("non-finite number");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (t === "object") {
    const keys = Object.keys(value).sort();
    return "{" + keys.map((k) => {
      if (value[k] === undefined) throw new Error("undefined value");
      return JSON.stringify(k) + ":" + canonical(value[k]);
    }).join(",") + "}";
  }
  throw new Error("cannot canonicalize " + t);
}

const enc = new TextEncoder();
const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

async function sha256Hex(str) {
  return toHex(await crypto.subtle.digest("SHA-256", enc.encode(str)));
}

async function eventHash(e) {
  return sha256Hex(canonical({
    stream: e.stream, seq: e.seq, ts: e.ts, kind: e.kind,
    actor: e.actor, subject: e.subject, payload: e.payload, prevHash: e.prevHash,
  }));
}

function base64ToBytes(b64) {
  const bin = atob(b64.replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function pemToDer(pem) {
  const body = pem.replace(/-----BEGIN [^-]+-----/, "").replace(/-----END [^-]+-----/, "");
  return base64ToBytes(body);
}

async function importEd25519(pem) {
  return crypto.subtle.importKey("spki", pemToDer(pem).buffer, { name: "Ed25519" }, false, ["verify"]);
}

// Key fingerprint: first 16 hex of SHA-256 over the SPKI DER (matches keyIdOf in ../../src/crypto.ts).
async function keyIdOf(pem) {
  return toHex(await crypto.subtle.digest("SHA-256", pemToDer(pem))).slice(0, 16);
}

async function verifyCheckpointSig(cp, cryptoKey) {
  const msg = enc.encode(canonical({ stream: cp.stream, seq: cp.seq, hash: cp.hash, ts: cp.ts, keyId: cp.keyId }));
  try {
    return await crypto.subtle.verify({ name: "Ed25519" }, cryptoKey, base64ToBytes(cp.signature), msg);
  } catch {
    return false;
  }
}

// ── Chain verification (mirrors ../../sdk/src/verify.ts) ──
async function verifyStream(bundle, cryptoKey, keyId) {
  const issues = [];
  const bySeq = new Map();
  let prev = null;
  for (const e of bundle.events) {
    const expectedSeq = prev ? prev.seq + 1 : 1;
    if (e.seq !== expectedSeq) issues.push({ code: "seq_gap", seq: e.seq, detail: `expected seq ${expectedSeq}, found ${e.seq}` });
    const expectedPrev = prev ? prev.hash : GENESIS_HASH;
    if (e.prevHash !== expectedPrev) issues.push({ code: "prev_hash_mismatch", seq: e.seq, detail: "prevHash does not match the previous event" });
    const { hash, ...rest } = e;
    if ((await eventHash(rest)) !== hash) issues.push({ code: "hash_mismatch", seq: e.seq, detail: "stored hash does not match content (event was modified)" });
    if (prev && e.ts < prev.ts) issues.push({ code: "time_went_backwards", seq: e.seq, detail: `${e.ts} is before ${prev.ts}` });
    bySeq.set(e.seq, e);
    prev = e;
  }
  const headSeq = prev ? prev.seq : 0;
  let anchoredThrough = 0;
  for (const cp of bundle.checkpoints) {
    if (cp.keyId !== keyId) { issues.push({ code: "checkpoint_unknown_key", seq: cp.seq, detail: `checkpoint signed by key ${cp.keyId}, not the one provided (${keyId})` }); continue; }
    if (!(await verifyCheckpointSig(cp, cryptoKey))) { issues.push({ code: "checkpoint_bad_signature", seq: cp.seq, detail: "checkpoint signature is invalid" }); continue; }
    if (cp.seq > headSeq) { issues.push({ code: "checkpoint_beyond_head", seq: cp.seq, detail: `checkpoint covers seq ${cp.seq} but chain ends at ${headSeq} (events were removed)` }); continue; }
    const e = bySeq.get(cp.seq);
    if (!e || e.hash !== cp.hash) { issues.push({ code: "checkpoint_hash_mismatch", seq: cp.seq, detail: "signed checkpoint disagrees with the chain (history was rewritten)" }); continue; }
    anchoredThrough = Math.max(anchoredThrough, cp.seq);
  }
  issues.sort((a, b) => a.seq - b.seq);
  return { ok: issues.length === 0, eventsChecked: bundle.events.length, checkpointsChecked: bundle.checkpoints.length, anchoredThrough, issues };
}

// ── UI ──
let bundle = null;

function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const k in attrs || {}) (k === "class") ? (n.className = attrs[k]) : n.setAttribute(k, attrs[k]);
  for (const c of kids) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return n;
}

function acceptBundle(parsed) {
  bundle = parsed;
  if (bundle.format !== EVIDENCE_FORMAT) throw new Error("not a MedLedger evidence bundle");
  $("file-note").textContent = `Loaded: stream "${bundle.stream}", ${bundle.events.length} events, ${bundle.checkpoints.length} checkpoints.`;
  if (!$("pub").value.trim() && bundle.publicKeyPem) $("pub").value = bundle.publicKeyPem;
  $("verify").disabled = false;
}

$("file").addEventListener("change", async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  try {
    acceptBundle(JSON.parse(await f.text()));
  } catch (err) {
    bundle = null;
    $("file-note").textContent = "Could not read bundle: " + err.message;
    $("verify").disabled = true;
  }
});

$("sample").addEventListener("click", async () => {
  try {
    acceptBundle(await fetch("sample-evidence.json").then((r) => r.json()));
  } catch (err) {
    $("file-note").textContent = "Could not load the sample: " + err.message;
  }
});

$("verify").addEventListener("click", async () => {
  const out = $("result");
  out.replaceChildren(el("p", { class: "muted" }, "Verifying…"));
  if (!crypto.subtle || !crypto.subtle.importKey) {
    out.replaceChildren(banner("bad", "This browser doesn't expose Web Crypto Ed25519. Use the CLI verifier instead."));
    return;
  }
  try {
    const pem = $("pub").value.trim();
    if (!pem) throw new Error("paste the public key you obtained from the operator");
    const key = await importEd25519(pem);
    const keyId = await keyIdOf(pem);
    const report = await verifyStream(bundle, key, keyId);
    render(report, keyId);
  } catch (err) {
    out.replaceChildren(banner("bad", "Verification error: " + err.message));
  }
});

function banner(kind, text) {
  return el("div", { class: "banner " + kind }, text);
}

function render(report, keyId) {
  const out = $("result");
  out.replaceChildren();
  out.append(report.ok ? banner("ok", "✓ INTACT — the chain and its signed checkpoints verify.") : banner("bad", `✗ TAMPERING DETECTED — ${report.issues.length} issue(s).`));

  const dl = el("dl", { class: "facts" });
  const fact = (k, v) => { dl.append(el("dt", {}, k), el("dd", {}, v)); };
  fact("Events checked", String(report.eventsChecked));
  fact("Checkpoints", String(report.checkpointsChecked));
  fact("Anchored through", "seq " + report.anchoredThrough);
  fact("Signing key fingerprint", keyId);
  out.append(dl);

  // The page can't know how the key reached you — so always make the auditor confirm it out of band.
  out.append(banner("warn", `Confirm this key fingerprint (${keyId}) matches the operator's independently-published key. A pass only means the chain is signed by THIS key.`));

  if (report.issues.length) {
    const t = el("table", {});
    t.append(el("thead", {}, el("tr", {}, el("th", {}, "seq"), el("th", {}, "code"), el("th", {}, "detail"))));
    const tb = el("tbody");
    for (const i of report.issues) tb.append(el("tr", {}, el("td", {}, String(i.seq)), el("td", {}, i.code), el("td", {}, i.detail)));
    t.append(tb);
    out.append(el("h3", {}, "Issues"), t);
  }

  const badSeqs = new Set(report.issues.map((i) => i.seq));
  const t = el("table", {});
  t.append(el("thead", {}, el("tr", {}, el("th", {}, "seq"), el("th", {}, "kind"), el("th", {}, "actor"), el("th", {}, "subject"), el("th", {}, "hash"))));
  const tb = el("tbody");
  for (const e of bundle.events) {
    const row = el("tr", badSeqs.has(e.seq) ? { class: "bad-row" } : {},
      el("td", {}, String(e.seq)), el("td", {}, e.kind), el("td", {}, e.actor), el("td", {}, e.subject),
      el("td", { class: "mono" }, e.hash.slice(0, 16) + "…"));
    tb.append(row);
  }
  t.append(tb);
  out.append(el("h3", {}, "Events"), t);
}
