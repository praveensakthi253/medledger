import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * TOTP (RFC 6238) for staff two-factor auth — no third-party dependency.
 * 30-second step, 6 digits, SHA-1 (what authenticator apps expect).
 */
const STEP_SECONDS = 30;
const DIGITS = 6;

// ── base32 (RFC 4648, no padding) ──
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(str: string): Buffer {
  const clean = str.toUpperCase().replace(/=+$/, "").replace(/\s/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx === -1) throw new Error("invalid base32");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** A new random base32 secret (160 bits, as recommended). */
export function generateTotpSecret(): string {
  return base32Encode(randomBytes(20));
}

function hotp(secretB32: string, counter: number): string {
  const key = base32Decode(secretB32);
  const buf = Buffer.alloc(8);
  // Counter as 64-bit big-endian (high word is 0 for realistic time ranges).
  buf.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = createHmac("sha1", key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin = ((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3];
  return (bin % 10 ** DIGITS).toString().padStart(DIGITS, "0");
}

export function totpAt(secretB32: string, atMs: number): string {
  return hotp(secretB32, Math.floor(atMs / 1000 / STEP_SECONDS));
}

/**
 * Verifies a code, allowing ±`window` steps for clock drift (default ±1 = 90s span).
 * Constant-time compare; rejects malformed input without leaking which step matched.
 */
export function verifyTotp(secretB32: string, code: string, atMs = Date.now(), window = 1): boolean {
  if (!/^\d{6}$/.test(code ?? "")) return false;
  const counter = Math.floor(atMs / 1000 / STEP_SECONDS);
  let ok = false;
  for (let w = -window; w <= window; w++) {
    const expected = hotp(secretB32, counter + w);
    // Compare every candidate (no early return) to keep timing flat.
    if (timingSafeEqual(Buffer.from(expected), Buffer.from(code))) ok = true;
  }
  return ok;
}

/** otpauth:// URI for authenticator-app QR codes. */
export function otpauthUri(secretB32: string, account: string, issuer = "MedLedger"): string {
  const label = encodeURIComponent(`${issuer}:${account}`);
  const params = new URLSearchParams({ secret: secretB32, issuer, algorithm: "SHA1", digits: String(DIGITS), period: String(STEP_SECONDS) });
  return `otpauth://totp/${label}?${params.toString()}`;
}
