import { createCipheriv, createDecipheriv, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * Authenticated field-level encryption for individual PHI values (AES-256-GCM).
 *
 * Why, on top of database and transport encryption: it means the database alone
 * is not enough to read the most sensitive values — an attacker (or a curious
 * admin) with a DB dump still needs the data-encryption key, which lives outside
 * the database. Destroying a record's key also makes its ciphertext permanently
 * unreadable ("crypto-shredding"), which is how an immutable system honours a
 * right-to-erasure request (see docs/DATA-RETENTION.md).
 *
 * `aad` (associated data, e.g. the record id + field name) is authenticated but
 * not encrypted: it binds a ciphertext to its record, so a ciphertext can't be
 * copied from one row into another without detection.
 */
export interface SealedField {
  v: 1;
  /** base64 IV (12 bytes). */
  iv: string;
  /** base64 ciphertext. */
  ct: string;
  /** base64 GCM auth tag (16 bytes). */
  tag: string;
}

const ALG = "aes-256-gcm";

function assertKey(key: Buffer): void {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error("key must be 32 bytes (AES-256)");
}

export function sealField(plaintext: string, key: Buffer, aad = ""): SealedField {
  assertKey(key);
  const iv = randomBytes(12);
  const cipher = createCipheriv(ALG, key, iv);
  if (aad) cipher.setAAD(Buffer.from(aad, "utf8"));
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return { v: 1, iv: iv.toString("base64"), ct: ct.toString("base64"), tag: cipher.getAuthTag().toString("base64") };
}

export function openField(sealed: SealedField, key: Buffer, aad = ""): string {
  assertKey(key);
  if (sealed?.v !== 1) throw new Error("unsupported sealed-field version");
  const decipher = createDecipheriv(ALG, key, Buffer.from(sealed.iv, "base64"));
  if (aad) decipher.setAAD(Buffer.from(aad, "utf8"));
  decipher.setAuthTag(Buffer.from(sealed.tag, "base64"));
  // Throws if the tag, key or AAD don't match (tamper / wrong key / wrong record).
  return Buffer.concat([decipher.update(Buffer.from(sealed.ct, "base64")), decipher.final()]).toString("utf8");
}

/** Generates a fresh 32-byte data-encryption key. */
export function generateDataKey(): Buffer {
  return randomBytes(32);
}

/** Constant-time key comparison, for tests and key-rotation checks. */
export function keysEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}
