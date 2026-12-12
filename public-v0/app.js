// VULNERABLE v0 UI. The hardened version (public/app.js) builds every node with
// textContent; this one uses innerHTML (VULN-2), so a visit note containing
// <img src=x onerror=...> or <script> executes when rendered — stored XSS.
"use strict";
const $ = (id) => document.getElementById(id);
let me = null;

async function api(method, path, data) {
  const res = await fetch(path, {
    method,
    headers: data === undefined ? {} : { "Content-Type": "application/json" },
    body: data === undefined ? undefined : JSON.stringify(data),
  });
  return res.json();
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  const r = await api("POST", "/api/login", { email: f.get("email"), password: f.get("password") });
  if (r.error) {
    $("login-error").textContent = r.error;
    return;
  }
  me = r;
  $("who").textContent = `${r.displayName} · ${r.role}`;
  $("login-view").hidden = true;
  $("main-view").hidden = false;
  $("pid").value = "";
});

$("load").addEventListener("click", async () => {
  const id = $("pid").value.trim();
  const r = await api("GET", `/api/patients/${encodeURIComponent(id)}/visits`);
  if (r.error) {
    $("visits").textContent = r.error;
    return;
  }
  // VULN-2: notes rendered as HTML.
  $("visits").innerHTML = r.visits
    .map((v) => `<div class="visit"><strong>${v.visitDate} · ${v.reason}</strong><p>${v.notes}</p></div>`)
    .join("");
});
