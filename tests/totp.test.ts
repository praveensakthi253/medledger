import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { base32Decode, base32Encode, generateTotpSecret, otpauthUri, totpAt, verifyTotp } from "../src/portal/totp.ts";

// RFC 4226 test secret "12345678901234567890" (ASCII) in base32.
const RFC_SECRET = base32Encode(Buffer.from("12345678901234567890", "ascii"));
const STEP = 30_000;

describe("base32", () => {
  it("round-trips arbitrary bytes", () => {
    const b = Buffer.from("MedLedger TOTP 1234567890", "utf8");
    assert.deepEqual(base32Decode(base32Encode(b)), b);
  });
  it("encodes the RFC secret as expected", () => {
    assert.equal(RFC_SECRET, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
  });
});

describe("TOTP", () => {
  it("matches the RFC 4226 first HOTP value at counter 0", () => {
    // counter 0 ⇒ time window [0, 30s): the known HOTP(secret, 0) = 755224.
    assert.equal(totpAt(RFC_SECRET, 0), "755224");
  });

  it("verifies the current code and rejects a stale one", () => {
    const now = 1_700_000_000_000;
    const code = totpAt(RFC_SECRET, now);
    assert.ok(verifyTotp(RFC_SECRET, code, now));
    // Two steps later is outside the default ±1 window.
    assert.ok(!verifyTotp(RFC_SECRET, code, now + 2 * STEP));
  });

  it("accepts a code one step old (drift tolerance)", () => {
    const now = 1_700_000_000_000;
    assert.ok(verifyTotp(RFC_SECRET, totpAt(RFC_SECRET, now - STEP), now));
  });

  it("rejects malformed codes", () => {
    assert.ok(!verifyTotp(RFC_SECRET, "abc", 0));
    assert.ok(!verifyTotp(RFC_SECRET, "12345", 0));
    assert.ok(!verifyTotp(RFC_SECRET, "", 0));
  });

  it("generates distinct secrets and a valid otpauth URI", () => {
    assert.notEqual(generateTotpSecret(), generateTotpSecret());
    const uri = otpauthUri(RFC_SECRET, "dr.meera@demo.medledger.test");
    // The label is percent-encoded per the otpauth spec (":" → "%3A").
    assert.match(uri, /^otpauth:\/\/totp\/MedLedger%3A/);
    assert.match(uri, /secret=GEZD/);
    assert.match(uri, /issuer=MedLedger/);
  });
});
