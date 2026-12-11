// Loads synthetic demo data. Every name, MRN and phone number here is made up.
// Usage: DATABASE_URL=postgres://... node scripts/seed-portal.ts
// Must run as the schema owner (it writes past row-level security on purpose).
import pg from "pg";
import { hashPassword } from "../src/portal/auth.ts";

/** Shared password for all demo accounts. Override with DEMO_PASSWORD. */
export const DEMO_PASSWORD = process.env.DEMO_PASSWORD ?? "medledger-demo-2026";

export const DEMO_USERS = {
  drAnand: { email: "dr.anand@demo.medledger.test", name: "Dr. Anand Rao", role: "doctor" },
  drMeera: { email: "dr.meera@demo.medledger.test", name: "Dr. Meera Pillai", role: "doctor" },
  nurseKavya: { email: "nurse.kavya@demo.medledger.test", name: "Kavya S (RN)", role: "nurse" },
  billingRavi: { email: "billing.ravi@demo.medledger.test", name: "Ravi K (Billing)", role: "billing" },
  adminSam: { email: "admin.sam@demo.medledger.test", name: "Sam (IT Admin)", role: "admin" },
  patientAsha: { email: "asha@demo.medledger.test", name: "Asha Raman", role: "patient" },
  patientVikram: { email: "vikram@demo.medledger.test", name: "Vikram Iyer", role: "patient" },
} as const;

export type DemoUserKey = keyof typeof DEMO_USERS;

export interface SeedResult {
  users: Record<DemoUserKey, string>;
  patients: { asha: string; vikram: string; lakshmi: string; daniel: string };
  mrns: { asha: string; vikram: string; lakshmi: string; daniel: string };
}

export async function seedPortal(pool: pg.Pool): Promise<SeedResult> {
  const existing = await pool.query("SELECT 1 FROM users LIMIT 1");
  if (existing.rowCount) throw new Error("portal already has users; refusing to seed twice");

  const c = await pool.connect();
  try {
    await c.query("BEGIN");
    const patient = async (mrn: string, name: string, dob: string, phone: string) =>
      (await c.query<{ id: string }>(
        "INSERT INTO patients (mrn, full_name, date_of_birth, phone) VALUES ($1, $2, $3, $4) RETURNING id",
        [mrn, name, dob, phone],
      )).rows[0].id;

    const patients = {
      asha: await patient("MRN-1001", "Asha Raman", "1984-03-12", "+91 90000 00001"),
      vikram: await patient("MRN-1002", "Vikram Iyer", "1971-11-02", "+91 90000 00002"),
      lakshmi: await patient("MRN-1003", "Lakshmi Nair", "1993-07-25", "+91 90000 00003"),
      daniel: await patient("MRN-1004", "Daniel Joseph", "1960-01-30", "+91 90000 00004"),
    };

    const passwordHash = await hashPassword(DEMO_PASSWORD);
    const users = {} as Record<DemoUserKey, string>;
    for (const [key, u] of Object.entries(DEMO_USERS) as [DemoUserKey, (typeof DEMO_USERS)[DemoUserKey]][]) {
      const patientId = key === "patientAsha" ? patients.asha : key === "patientVikram" ? patients.vikram : null;
      users[key] = (await c.query<{ id: string }>(
        "INSERT INTO users (email, display_name, role, patient_id, password_hash) VALUES ($1, $2, $3, $4, $5) RETURNING id",
        [u.email, u.name, u.role, patientId, passwordHash],
      )).rows[0].id;
    }

    const assign = (user: string, p: string) => c.query("INSERT INTO care_assignments (user_id, patient_id) VALUES ($1, $2)", [user, p]);
    await assign(users.drAnand, patients.asha);
    await assign(users.drAnand, patients.vikram);
    await assign(users.drMeera, patients.lakshmi);
    await assign(users.drMeera, patients.daniel);
    await assign(users.nurseKavya, patients.asha);

    const visit = async (p: string, author: string, date: string, reason: string, notes: string, codes: string[]) =>
      (await c.query<{ id: string }>(
        `INSERT INTO visits (patient_id, author_id, visit_date, reason, notes, diagnosis_codes)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
        [p, author, date, reason, notes, codes],
      )).rows[0].id;

    const v1 = await visit(patients.asha, users.drAnand, "2026-10-04", "Follow-up: blood pressure", "BP 138/88. Continue amlodipine 5 mg. Recheck in 3 months.", ["I10"]);
    await visit(patients.asha, users.drAnand, "2026-07-01", "Annual check-up", "No acute complaints. Labs ordered.", ["Z00.00"]);
    const v3 = await visit(patients.vikram, users.drAnand, "2026-11-18", "Type 2 diabetes review", "HbA1c 7.4%. Increase metformin to 1000 mg BD.", ["E11.9"]);
    await visit(patients.lakshmi, users.drMeera, "2026-09-09", "Migraine", "Episodic migraine without aura. Started sumatriptan PRN.", ["G43.009"]);
    const v5 = await visit(patients.daniel, users.drMeera, "2026-12-01", "Chest pain evaluation", "ECG normal sinus rhythm. Referred for stress test.", ["R07.9"]);

    const claim = (p: string, v: string, paise: number, payer: string, status: string) =>
      c.query(
        "INSERT INTO claims (patient_id, visit_id, amount_paise, payer, status, created_by) VALUES ($1, $2, $3, $4, $5, $6)",
        [p, v, paise, payer, status, users.billingRavi],
      );
    await claim(patients.asha, v1, 85_000, "SYNTH-INSURER A", "paid");
    await claim(patients.vikram, v3, 120_000, "SYNTH-INSURER B", "submitted");
    await claim(patients.daniel, v5, 450_000, "SYNTH-INSURER A", "approved");

    await c.query("COMMIT");
    return {
      users,
      patients,
      mrns: { asha: "MRN-1001", vikram: "MRN-1002", lakshmi: "MRN-1003", daniel: "MRN-1004" },
    };
  } catch (err) {
    await c.query("ROLLBACK").catch(() => undefined);
    throw err;
  } finally {
    c.release();
  }
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split("/").pop()!)) {
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
  try {
    await seedPortal(pool);
    console.log("Seeded synthetic patients, staff and claims.");
    console.log(`Demo accounts (password: ${DEMO_PASSWORD}):`);
    for (const u of Object.values(DEMO_USERS)) console.log(`  ${u.role.padEnd(8)} ${u.email}`);
  } finally {
    await pool.end();
  }
}
