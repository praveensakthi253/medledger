// MedLedger portal UI. All server data is inserted with textContent via el(),
// never innerHTML, so a malicious visit note can't run script in the page.
"use strict";

const $ = (id) => document.getElementById(id);
let me = null;
let selectedPatient = null;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (k === "className") node.className = v;
    else node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401 && path !== "/api/login") {
    showLogin();
    throw new Error("Your session has ended. Sign in again.");
  }
  const data = res.status === 204 ? null : await res.json().catch(() => null);
  if (!res.ok) throw new Error((data && data.error) || `Request failed (${res.status})`);
  return data;
}

const rupees = (paise) => "₹" + (paise / 100).toLocaleString("en-IN", { minimumFractionDigits: 2 });
const accessLabel = { self: "your record", assigned: "assigned to you", break_glass: "BREAK-GLASS" };

// ── Views ────────────────────────────────────────────────────────────────────
function showLogin() {
  me = null;
  $("who").textContent = "";
  $("logout").hidden = true;
  $("main-view").hidden = true;
  $("login-view").hidden = false;
}

async function showMain() {
  $("who").textContent = `${me.displayName} · ${me.role}`;
  $("logout").hidden = false;
  $("login-view").hidden = true;
  $("main-view").hidden = false;
  $("side").replaceChildren();
  $("detail").replaceChildren();

  if (me.role === "admin") return renderAdmin();
  await renderPatientList();
  if (me.role === "doctor" || me.role === "nurse") $("side").append(breakGlassCard());
  if (me.role === "billing" || me.role === "patient") await renderClaims();
}

async function renderPatientList() {
  const patients = await api("GET", "/api/patients");
  const card = el("div", { className: "card" }, el("h2", {}, me.role === "patient" ? "My record" : "Patients"));
  if (!patients.length) card.append(el("p", { className: "empty" }, "No patients visible to you."));
  const list = el("ul", { className: "list" });
  for (const p of patients) {
    list.append(
      el("li", {},
        el("button", { type: "button", "aria-current": selectedPatient === p.id, onclick: () => openPatient(p.id) },
          p.fullName,
          p.access ? el("span", { className: `badge ${p.access}` }, accessLabel[p.access]) : null,
          el("span", { className: "sub" }, `${p.mrn} · born ${p.dateOfBirth}`))),
    );
  }
  card.append(list);
  $("side").append(card);
}

async function openPatient(id) {
  selectedPatient = id;
  const detail = $("detail");
  detail.replaceChildren(el("p", { className: "hint" }, "Loading…"));
  try {
    const p = await api("GET", `/api/patients/${encodeURIComponent(id)}`);
    const card = el("div", { className: "card" },
      el("h2", {}, p.fullName, p.access ? el("span", { className: `badge ${p.access}` }, accessLabel[p.access]) : null),
      el("p", { className: "sub" }, `${p.mrn} · born ${p.dateOfBirth} · ${p.phone ?? "no phone"}`));
    detail.replaceChildren(card);

    if (me.role === "billing") {
      card.append(el("p", { className: "hint" }, "Billing staff can see demographics and claims, not clinical notes."));
      return;
    }
    const { access, visits } = await api("GET", `/api/patients/${encodeURIComponent(id)}/visits`);
    if (access === "break_glass") {
      card.append(el("p", { className: "badge break_glass" }, "Emergency access: this view is flagged in the audit log."));
    }
    card.append(el("h3", {}, "Visits"));
    if (!visits.length) card.append(el("p", { className: "empty" }, "No visits recorded."));
    for (const v of visits) {
      card.append(el("div", { className: "visit" },
        el("strong", {}, `${v.visitDate} · ${v.reason}`),
        el("p", {}, v.notes),
        el("p", { className: "sub" }, `${v.diagnosisCodes.join(", ") || "no codes"} · ${v.author ?? "unknown author"}`)));
    }
    if (me.role === "doctor") card.append(newVisitForm(id));
  } catch (err) {
    detail.replaceChildren(el("div", { className: "card" }, el("p", { className: "error" }, err.message)));
  }
}

function newVisitForm(patientId) {
  const error = el("p", { className: "error", role: "alert" });
  const form = el("form", {},
    el("h3", {}, "Record a visit"),
    el("label", {}, "Reason", el("input", { name: "reason", required: true, maxlength: 200 })),
    el("label", {}, "Notes", el("textarea", { name: "notes", maxlength: 5000 })),
    el("label", {}, "ICD-10 codes (comma separated)", el("input", { name: "codes", placeholder: "I10, E11.9" })),
    el("button", { type: "submit" }, "Save visit"),
    error);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(form);
    const codes = String(f.get("codes") || "").split(",").map((s) => s.trim().toUpperCase()).filter(Boolean);
    try {
      await api("POST", `/api/patients/${encodeURIComponent(patientId)}/visits`, {
        reason: f.get("reason"), notes: f.get("notes"), diagnosisCodes: codes,
      });
      await openPatient(patientId);
    } catch (err) {
      error.textContent = err.message;
    }
  });
  return form;
}

function breakGlassCard() {
  const error = el("p", { className: "error", role: "alert" });
  const form = el("form", {},
    el("h2", {}, "Emergency access"),
    el("p", { className: "hint" }, "Opens a patient not assigned to you for 1 hour. Your reason is permanently recorded and reviewed."),
    el("label", {}, "Patient MRN", el("input", { name: "mrn", required: true, placeholder: "MRN-1003" })),
    el("label", {}, "Reason (at least 20 characters)", el("textarea", { name: "reason", required: true, minlength: 20, maxlength: 500 })),
    el("button", { type: "submit", className: "danger" }, "Break glass"),
    error);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(form);
    try {
      const { patientId } = await api("POST", "/api/break-glass", { mrn: f.get("mrn"), reason: f.get("reason") });
      selectedPatient = patientId;
      await showMain();
      await openPatient(patientId);
    } catch (err) {
      error.textContent = err.message;
    }
  });
  return el("div", { className: "card" }, form);
}

async function renderClaims() {
  const claims = await api("GET", "/api/claims");
  const next = { submitted: ["approved", "denied"], approved: ["paid"] };
  const body = el("tbody");
  for (const c of claims) {
    const actions = me.role === "billing"
      ? (next[c.status] || []).map((to) =>
          el("button", { type: "button", className: "secondary", onclick: async () => {
            try { await api("PATCH", `/api/claims/${encodeURIComponent(c.id)}`, { status: to }); await showMain(); }
            catch (err) { alert(err.message); }
          } }, `Mark ${to}`))
      : [];
    body.append(el("tr", {},
      el("td", {}, c.patientName),
      el("td", {}, c.payer),
      el("td", { className: "num" }, rupees(c.amountPaise)),
      el("td", {}, c.status),
      me.role === "billing" ? el("td", {}, el("div", { className: "row" }, actions)) : null));
  }
  $("detail").append(el("div", { className: "card" },
    el("h2", {}, me.role === "patient" ? "My insurance claims" : "Claims"),
    claims.length
      ? el("table", {},
          el("thead", {}, el("tr", {}, el("th", {}, "Patient"), el("th", {}, "Payer"), el("th", {}, "Amount"), el("th", {}, "Status"),
            me.role === "billing" ? el("th", {}, "") : null)),
          body)
      : el("p", { className: "empty" }, "No claims.")));
}

async function renderAdmin() {
  const [audit, users] = await Promise.all([api("GET", "/api/admin/audit?limit=100"), api("GET", "/api/admin/users")]);
  const i = audit.integrity;
  $("side").append(el("div", { className: "card" },
    el("h2", {}, "Ledger integrity"),
    el("p", { className: i.ok ? "ok" : "bad" }, i.ok ? "Intact: no tampering detected" : `TAMPERING DETECTED (${i.issues.length})`),
    el("p", { className: "sub" }, `${i.entriesChecked} entries · signed through #${i.anchoredThrough}`),
    ...i.issues.map((x) => el("p", { className: "sub" }, `#${x.seq} ${x.code}: ${x.detail}`))));
  $("side").append(el("div", { className: "card" },
    el("h2", {}, "Staff and access"),
    el("ul", { className: "list" }, users.map((u) =>
      el("li", {}, el("span", {}, u.displayName,
        el("span", { className: "sub" }, `${u.role} · ${u.email} · ${u.assignedPatientIds.length} assigned`)))))));

  const body = el("tbody");
  for (const e of audit.entries) {
    body.append(el("tr", {},
      el("td", { className: "num" }, e.seq),
      el("td", {}, e.ts.replace("T", " ").slice(0, 19)),
      el("td", {}, e.kind === "access.break_glass" ? el("span", { className: "badge break_glass" }, e.kind) : e.kind),
      el("td", {}, el("code", {}, e.actor)),
      el("td", {}, el("code", {}, e.subject)),
      el("td", {}, el("code", {}, JSON.stringify(e.payload)))));
  }
  $("detail").append(el("div", { className: "card" },
    el("h2", {}, "Audit trail (latest 100)"),
    el("table", {},
      el("thead", {}, el("tr", {}, ["#", "Time (UTC)", "Event", "Actor", "Subject", "Details"].map((h) => el("th", {}, h)))),
      body)));
}

// ── Wiring ───────────────────────────────────────────────────────────────────
$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  $("login-error").textContent = "";
  try {
    me = await api("POST", "/api/login", { email: f.get("email"), password: f.get("password") });
    e.target.reset();
    await showMain();
  } catch (err) {
    $("login-error").textContent = err.message;
  }
});

$("logout").addEventListener("click", async () => {
  await api("POST", "/api/logout", {}).catch(() => undefined);
  selectedPatient = null;
  showLogin();
});

(async () => {
  try {
    me = await api("GET", "/api/me");
    await showMain();
  } catch {
    showLogin();
  }
})();
