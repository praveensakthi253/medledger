import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { generateDataKey, keysEqual, openField, sealField } from "../src/field-crypto.ts";

describe("field encryption (AES-256-GCM)", () => {
  const key = generateDataKey();

  it("round-trips a value", () => {
    const sealed = sealField("+91 90000 00001", key);
    assert.notEqual(sealed.ct, "");
    assert.equal(openField(sealed, key), "+91 90000 00001");
  });

  it("produces a different ciphertext each time (random IV)", () => {
    assert.notEqual(sealField("same", key).ct + sealField("same", key).iv, sealField("same", key).ct + sealField("same", key).iv);
  });

  it("fails to open with the wrong key (crypto-shredding)", () => {
    const sealed = sealField("secret note", key);
    assert.throws(() => openField(sealed, generateDataKey()));
  });

  it("detects a tampered ciphertext (GCM auth tag)", () => {
    const sealed = sealField("1234", key);
    const bytes = Buffer.from(sealed.ct, "base64");
    bytes[0] ^= 0xff;
    assert.throws(() => openField({ ...sealed, ct: bytes.toString("base64") }, key));
  });

  it("binds ciphertext to its record via AAD", () => {
    const sealed = sealField("Asha Raman", key, "patient:1:name");
    assert.equal(openField(sealed, key, "patient:1:name"), "Asha Raman");
    // Same key, but presented as a different record's field → rejected.
    assert.throws(() => openField(sealed, key, "patient:2:name"));
  });

  it("rejects keys that aren't 32 bytes", () => {
    assert.throws(() => sealField("x", Buffer.alloc(16)));
  });

  it("keysEqual is a constant-time comparison", () => {
    const k = generateDataKey();
    assert.ok(keysEqual(k, Buffer.from(k)));
    assert.ok(!keysEqual(k, generateDataKey()));
  });
});
