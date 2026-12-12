/**
 * Finds sensitive identifiers in free text so they can be redacted before data
 * leaves the system. Candidates are checksum-validated where the format has one
 * (Aadhaar: Verhoeff, cards: Luhn), which keeps false positives low.
 */

export type IdentifierType = "abha" | "card" | "aadhaar" | "pan" | "phone" | "email";

export interface Finding {
  type: IdentifierType;
  start: number;
  end: number;
}

// ── Checksums ───────────────────────────────────────────────────────────────
const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];
const VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

export function verhoeffValid(digits: string): boolean {
  let c = 0;
  const rev = [...digits].reverse();
  for (let i = 0; i < rev.length; i++) c = VERHOEFF_D[c][VERHOEFF_P[i % 8][Number(rev[i])]];
  return c === 0;
}

/** Check digit to append to `digits` (used to build test fixtures). */
export function verhoeffCheckDigit(digits: string): number {
  let c = 0;
  const rev = [...digits].reverse();
  for (let i = 0; i < rev.length; i++) c = VERHOEFF_D[c][VERHOEFF_P[(i + 1) % 8][Number(rev[i])]];
  return VERHOEFF_INV[c];
}

export function luhnValid(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

const onlyDigits = (s: string) => s.replace(/\D/g, "");

// ── Detectors, most specific first; later ones skip ranges already claimed ──
const DETECTORS: { type: IdentifierType; re: RegExp; valid?: (m: string) => boolean }[] = [
  // ABHA (Ayushman Bharat Health Account) number: 14 digits as 2-4-4-4.
  { type: "abha", re: /\b\d{2}-\d{4}-\d{4}-\d{4}\b/g },
  // Payment card: 13-19 digits, optional spaces/dashes, Luhn-valid.
  {
    type: "card",
    re: /\b\d(?:[ -]?\d){12,18}\b/g,
    valid: (m) => {
      const d = onlyDigits(m);
      return d.length >= 13 && d.length <= 19 && luhnValid(d);
    },
  },
  // Aadhaar: 12 digits, first digit 2-9, optionally grouped 4-4-4, Verhoeff-valid.
  { type: "aadhaar", re: /\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b/g, valid: (m) => verhoeffValid(onlyDigits(m)) },
  // PAN: AAAPA1234A, 4th letter is the holder type.
  { type: "pan", re: /\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b/g },
  // Indian mobile: optional +91 or 0, then 10 digits starting 6-9.
  { type: "phone", re: /(?<![\d+])(?:\+91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}\b/g },
  { type: "email", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
];

export function scan(text: string): Finding[] {
  const found: Finding[] = [];
  const overlaps = (s: number, e: number) => found.some((f) => s < f.end && e > f.start);
  for (const { type, re, valid } of DETECTORS) {
    for (const m of text.matchAll(re)) {
      const start = m.index!;
      const end = start + m[0].length;
      if (overlaps(start, end)) continue;
      if (valid && !valid(m[0])) continue;
      found.push({ type, start, end });
    }
  }
  return found.sort((a, b) => a.start - b.start);
}

export function redact(text: string): { text: string; findings: Finding[] } {
  const findings = scan(text);
  let out = "";
  let pos = 0;
  for (const f of findings) {
    out += text.slice(pos, f.start) + `[REDACTED:${f.type}]`;
    pos = f.end;
  }
  return { text: out + text.slice(pos), findings };
}
