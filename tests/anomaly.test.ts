import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { DEFAULT_ANOMALY_CONFIG, scoreAccess, trainUser, type AccessEvent } from "../src/dlp/anomaly.ts";

// Build a "normal" history: six working days, ~09:00–09:20 IST (03:30 UTC),
// five regular patients, ~5 reads per 10-minute window.
function normalHistory(): AccessEvent[] {
  const events: AccessEvent[] = [];
  for (let day = 0; day < 6; day++) {
    const base = Date.UTC(2026, 10, 2 + day, 3, 30, 0); // 09:00 IST
    for (let i = 0; i < 10; i++) {
      events.push({ ts: new Date(base + i * 2 * 60_000).toISOString(), subject: `patient:${i % 5}` });
    }
  }
  return events; // 60 events
}

describe("anomaly baseline", () => {
  it("learns volume, hours and new-patient rate", () => {
    const b = trainUser(normalHistory());
    assert.equal(b.totalAccesses, 60);
    assert.ok(b.reads.mean >= 4 && b.reads.mean <= 6, `reads.mean=${b.reads.mean}`);
    assert.ok(b.newPatientRate < 0.2); // only 5 distinct patients across 60 reads
    assert.ok(b.hourCounts[9] > 0 && b.hourCounts[3] === 0); // active at 09:00 IST, never at 03:00
  });
});

describe("anomaly scoring", () => {
  const baseline = trainUser(normalHistory());

  it("does not flag normal behaviour", () => {
    const r = scoreAccess(baseline, { hour: 9, recentReads: 5, recentDistinctPatients: 5, isNewPatient: false });
    assert.equal(r.flagged, false);
    assert.ok(r.score < 0.3, `score=${r.score}`);
  });

  it("flags a bulk-access burst with an explanation", () => {
    const r = scoreAccess(baseline, { hour: 9, recentReads: 60, recentDistinctPatients: 55, isNewPatient: false });
    assert.equal(r.flagged, true);
    assert.ok(r.reasons.some((x) => /volume/.test(x)));
  });

  it("flags access at an unusual hour", () => {
    const r = scoreAccess(baseline, { hour: 3, recentReads: 5, recentDistinctPatients: 5, isNewPatient: false });
    assert.ok(r.reasons.some((x) => /rarely active/.test(x)));
    assert.ok(r.score >= DEFAULT_ANOMALY_CONFIG.threshold - 0.3);
  });

  it("flags a never-seen patient for a user who rarely opens new ones", () => {
    const r = scoreAccess(baseline, { hour: 9, recentReads: 5, recentDistinctPatients: 5, isNewPatient: true });
    assert.ok(r.reasons.some((x) => /never accessed before/.test(x)));
  });

  it("stays quiet when there isn't enough history to judge", () => {
    const thin = trainUser(normalHistory().slice(0, 10));
    const r = scoreAccess(thin, { hour: 3, recentReads: 99, recentDistinctPatients: 99, isNewPatient: true });
    assert.equal(r.flagged, false);
    assert.deepEqual(r.reasons, ["insufficient baseline"]);
  });
});
