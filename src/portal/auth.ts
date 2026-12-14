import { createHash, createHmac, randomBytes, scrypt, timingSafeEqual } from "node:crypto";

const N = 16384;
const R = 8;
const P = 1;
const KEYLEN = 32;

/**
 * Optional server-side "pepper": a secret (PASSWORD_PEPPER env) HMAC-applied to
 * the password before hashing. Unlike the per-user salt, it is NOT stored with
 * the hash, so a leaked password-hash table alone can't be brute-forced without
 * also stealing the pepper from the app's config/secret store. When unset,
 * hashing is unchanged (backward compatible).
 *
 * Note: scrypt here is OWASP-acceptable; Argon2id is the preferred upgrade but
 * needs a native dependency, so it's left as a documented option.
 */
function pepper(password: string): string {
  const secret = process.env.PASSWORD_PEPPER;
  return secret ? createHmac("sha256", secret).update(password).digest("base64") : password;
}

function scryptAsync(password: string, salt: Buffer, n: number, r: number, p: number): Promise<Buffer> {
  return new Promise((resolve, reject) =>
    scrypt(pepper(password), salt, KEYLEN, { N: n, r, p, maxmem: 64 * 1024 * 1024 }, (err, key) => (err ? reject(err) : resolve(key))),
  );
}

/** Format: scrypt$N$r$p$saltB64$hashB64 */
export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const key = await scryptAsync(password, salt, N, R, P);
  return `scrypt$${N}$${R}$${P}$${salt.toString("base64")}$${key.toString("base64")}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [algo, n, r, p, saltB64, hashB64] = stored.split("$");
  if (algo !== "scrypt" || !hashB64) return false;
  const expected = Buffer.from(hashB64, "base64");
  const actual = await scryptAsync(password, Buffer.from(saltB64, "base64"), Number(n), Number(r), Number(p));
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

// Verified against when the email doesn't exist, so response time doesn't reveal
// which emails have accounts.
let dummyHash: Promise<string> | null = null;
export function dummyPasswordHash(): Promise<string> {
  dummyHash ??= hashPassword(randomBytes(16).toString("hex"));
  return dummyHash;
}

export function newSessionToken(): string {
  return randomBytes(32).toString("base64url");
}

export function sha256Hex(s: string): string {
  return createHash("sha256").update(s, "utf8").digest("hex");
}
