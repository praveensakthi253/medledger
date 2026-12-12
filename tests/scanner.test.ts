import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isOffHours, DEFAULT_POLICY } from "../src/dlp/policy.ts";
import { luhnValid, redact, scan, verhoeffCheckDigit, verhoeffValid } from "../src/dlp/scanner.ts";

// A synthetic, checksum-valid Aadhaar-format number (not a real person's).
const base = "23456789012";
const AADHAAR = base + verhoeffCheckDigit(base);
const AADHAAR_BAD = base + ((verhoeffCheckDigit(base) + 1) % 10);
const types = (s: string) => scan(s).map((f) => f.type);

describe("checksums", () => {
  it("Verhoeff accepts a valid number and rejects a one-digit change", () => {
    assert.ok(verhoeffValid(AADHAAR));
    assert.ok(!verhoeffValid(AADHAAR_BAD));
  });
  it("Luhn accepts the standard test card and rejects a typo", () => {
    assert.ok(luhnValid("4111111111111111"));
    assert.ok(!luhnValid("4111111111111112"));
  });
});

describe("scan", () => {
  it("finds Aadhaar with or without spacing, only when the checksum is valid", () => {
    const spaced = `${AADHAAR.slice(0, 4)} ${AADHAAR.slice(4, 8)} ${AADHAAR.slice(8)}`;
    assert.deepEqual(types(`Aadhaar ${AADHAAR}`), ["aadhaar"]);
    assert.deepEqual(types(`Aadhaar ${spaced}`), ["aadhaar"]);
    assert.deepEqual(types(`ref ${AADHAAR_BAD}`), []);
  });

  it("finds Luhn-valid card numbers but not random long numbers", () => {
    assert.deepEqual(types("card 4111 1111 1111 1111 on file"), ["card"]);
    assert.deepEqual(types("lot 4111 1111 1111 1112"), []);
  });

  it("finds PAN, ABHA, Indian mobiles and email", () => {
    assert.deepEqual(types("PAN ABCPE1234F"), ["pan"]);
    assert.deepEqual(types("ABHA 12-3456-7890-1234"), ["abha"]);
    assert.deepEqual(types("call +91 98765 43210"), ["phone"]);
    assert.deepEqual(types("call 9876543210"), ["phone"]);
    assert.deepEqual(types("mail a.b@example.org"), ["email"]);
  });

  it("leaves ordinary clinical text alone", () => {
    const note = "BP 138/88, HbA1c 7.4%. Metformin 1000 mg BD. ICD-10 E11.9. Recheck in 3 months on 2026-10-04.";
    assert.deepEqual(scan(note), []);
  });
});

describe("redact", () => {
  it("replaces each identifier with a typed placeholder and keeps the rest", () => {
    const { text, findings } = redact(`Patient gave Aadhaar ${AADHAAR} and phone 9876543210 at triage.`);
    assert.equal(text, "Patient gave Aadhaar [REDACTED:aadhaar] and phone [REDACTED:phone] at triage.");
    assert.equal(findings.length, 2);
  });
});

describe("isOffHours (Asia/Kolkata, 23:00-05:00)", () => {
  const cfg = DEFAULT_POLICY.offHours;
  it("flags 02:00 IST", () => assert.ok(isOffHours(new Date("2026-12-10T20:30:00Z"), cfg)));
  it("flags 23:30 IST", () => assert.ok(isOffHours(new Date("2026-12-10T18:00:00Z"), cfg)));
  it("does not flag 10:00 IST", () => assert.ok(!isOffHours(new Date("2026-12-11T04:30:00Z"), cfg)));
  it("does not flag 05:00 IST exactly", () => assert.ok(!isOffHours(new Date("2026-12-10T23:30:00Z"), cfg)));
});
