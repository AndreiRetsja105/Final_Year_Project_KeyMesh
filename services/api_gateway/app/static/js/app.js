/* =====================================================================
   KeyMesh demo - behaviour
   talks ONLY to api_gateway (/api/...). The browser never contacts
   auth_service, crypto_service or the key services directly.

   Sections:
     - helpers (DOM lookup, HTML escaping, API call)
     - GP view   (load users and patients, open / close a record)
     - admin view (status, key service tiles, audit log - every 2 s)
     - admin action buttons (rotate epoch, demo attacks)
     - register a new patient (form)
     - behind the scenes (step trace of the last action, demo only)
     - start-up
   ===================================================================== */
"use strict";

/* ----------helpers ---------- */

// the admin shown in the right-hand panel (synthetic demo user)
const ADMIN = "admin-1";

// how often the admin view refreshes, in milliseconds
const REFRESH_MS = 2000;

// short form of document.getElementById
const $ = (id) => document.getElementById(id);

// escape text before putting it into HTML, so data can never run as code (XSS)
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[c]));

// call the gateway and return { status, body }. Never throws on HTTP errors,
// because 403 / 503 are normal answers the page must show.
async function api(path, options = {}) {
  const response = await fetch(path, { headers: { "content-type": "application/json" }, ...options });
  let body = null;
  try { body = await response.json(); } catch { body = null; }
  return { status: response.status, body };
}


/* ----------GP view ---------- */

// fill the "signed-in GP" picker with the synthetic GPs
async function loadUsers() {
  const { body } = await api("/api/users");
  $("gp-user").innerHTML = (body || [])
    .filter((u) => u.role === "gp")
    .map((u) => `<option value="${esc(u.user_id)}">${esc(u.name)} (${esc(u.user_id)})</option>`)
    .join("");
}

// show the patient list. Only a masked hint for example "M. R•••A, born 1986")
// sent by data_service - the full name is inside the encrypted record.
async function loadPatients(highlightId = null) {
  const { body } = await api("/api/records");
  $("patients").innerHTML = (body || []).map((p) => `
    <div class="patient${p.record_id === highlightId ? " new" : ""}">
      <div><div class="hint">${esc(p.hint)}</div><div class="rid">${esc(p.record_id)}</div></div>
      <button class="primary" data-open="${esc(p.record_id)}">Open record</button>
    </div>`).join("")
    || `<div class="result empty">No records. Run <code>python scripts/init_keys.py</code> and restart.</div>`;
}

// a bullet list for one record section, or "None recorded"
function list(items) {
  return items && items.length
    ? `<ul>${items.map((i) => `<li>${esc(i)}</li>`).join("")}</ul>`
    : "<ul><li>None recorded</li></ul>";
}

// draw an opened record: identity line + one card per HIQA summary section
function showRecord(r) {
  $("result").className = "result";
  $("result").innerHTML = `
    <div class="record-head">
      <span class="name">${esc(r.name)}</span>
      <span class="meta">IHI ${esc(r.ihi)} · born ${esc(r.dob)} · ${esc(r.sex)}</span>
      <span class="meta">${esc(r.address)}</span>
    </div>
    <div class="sections">
      <div class="sec allergy"><h4>Allergies</h4>${list(r.allergies)}</div>
      <div class="sec"><h4>Conditions</h4>${list(r.conditions)}</div>
      <div class="sec"><h4>Medications</h4>${list(r.medications)}</div>
      <div class="sec"><h4>Vaccinations</h4>${list(r.vaccinations)}</div>
      <div class="sec"><h4>Procedures</h4>${list(r.procedures)}</div>
    </div>
    <div class="secure">🔒 Opened securely · access logged · synthetic record
      <button class="push-right" id="btn-close">Close record</button></div>`;
}

// remove the record from the screen (it is not kept anywhere in the browser)
function closeRecord() {
  $("result").className = "result empty";
  $("result").textContent = "Record closed and removed from the screen.";
}

// open a record: the gateway asks auth_service for a ticket, data_service for
// the ciphertext and crypto_service for 5 of 8 shares. The GP only gets the
// record or a plain message - never technical details.
async function openRecord(recordId, userId, button) {
  if (button) button.disabled = true;
  $("result").className = "result loading";
  $("result").textContent = "Unlocking record…";

  const { status, body } = await api(`/api/records/${encodeURIComponent(recordId)}/open`,
    { method: "POST", body: JSON.stringify({ user_id: userId }) });
  if (button) button.disabled = false;
  loadTrace();

  // if status 200: it will opened the record
  if (status === 200) return showRecord(body.record);

  // 503: fewer than 5 key services answered -> fail closed, show a support code
  if (status === 503) {
    $("result").className = "result unavailable";
    $("result").innerHTML = `<div class="title">This record is temporarily unavailable</div>
      Please try again in a few minutes. If it continues, contact support with code
      <b class="mono">${esc(body && body.support_code)}</b>.`;
    return;
  }

  // 401 / 403: no ticket (not this GP's patient, or a role that may not decrypt)
  const reason = body && body.message && !/^you do not have access/i.test(body.message) ? body.message : "";
  $("result").className = "result denied";
  $("result").innerHTML = `<div class="title">You do not have access to this record</div>
    ${reason ? esc(reason) + "<br>" : ""}Access is limited to the GP who treats this patient. This attempt was logged.`;
}

// one click handler for all "Open record" buttons (event delegation)
$("patients").addEventListener("click", (event) => {
  const recordId = event.target.dataset.open;
  if (recordId) openRecord(recordId, $("gp-user").value, event.target);
});

// "close record" is created later inside the result box, so listen on the box
$("result").addEventListener("click", (event) => {
  if (event.target.id === "btn-close") closeRecord();
});


/* ----------admin view ---------- */
// one number card ("Key services ready 8 / 8" ...)
function stat(label, value, note, cls = "") {
  return `<div class="stat ${cls}"><div class="label">${esc(label)}</div>`
       + `<div class="value">${esc(value)}</div><div class="note">${esc(note)}</div></div>`;
}

// turn the extra fields of an audit event into one short line,
// "service=3 · reason=replayed". empty values are left out.
function details(event) {
  const shown = new Set(["time", "level", "source", "event", "user_id", "claimed_user", "record_id"]);
  return Object.entries(event)
    .filter(([key, value]) => !shown.has(key) && value !== null
      && !(Array.isArray(value) && !value.length)
      && !(typeof value === "object" && !Array.isArray(value) && !Object.keys(value).length))
    .map(([key, value]) => `${key}=${typeof value === "object" ? JSON.stringify(value) : value}`)
    .join(" · ");
}

// health of the whole system from the number of ready key services:
// ok = margin of 2 or more, risk = 0-1 spare, down = fewer than 5 (fail closed)
function healthOf(status) {
  if (status.ready < status.threshold) return "down";
  return status.margin >= 2 ? "ok" : "risk";
}

// refresh stats, tiles and audit log. Runs every REFRESH_MS.
async function refreshAdmin() {
  const s = await api(`/api/admin/status?user_id=${ADMIN}`);
  if (s.status === 200) {
    const d = s.body;
    const health = healthOf(d);
    const statusText = { ok: "Healthy", risk: "At risk", down: "Fail closed" }[health];

    $("stats").innerHTML =
      stat("Key services ready", `${d.ready} / ${d.total}`, `needs ${d.threshold} to open a record`, health) +
      stat("Safety margin", Math.max(d.margin, 0),
           d.margin >= 0 ? "services that can still fail" : "records cannot be opened", health) +
      stat("Security epoch", d.auth_epoch ?? "?", "older tickets are refused") +
      stat("Status", statusText, health === "down" ? "admin alerted" : "all checks running", health);

    $("tiles").innerHTML = d.services.map((k) => `
      <div class="tile ${k.online ? "" : "off"}">
        <div class="n">KS ${k.index}</div>
        <div class="s">${k.online ? (k.share_loaded ? "online" : "no share") : "offline"}</div>
        <div class="e">${k.online ? "epoch " + esc(k.epoch) : "—"}</div>
      </div>`).join("");

    $("live").textContent = "live · " + new Date().toLocaleTimeString();
  } else {
    $("live").textContent = "gateway cannot reach crypto_service";
  }

  // audit events from auth_service, crypto_service and all key services
  const a = await api(`/api/admin/audit?user_id=${ADMIN}&limit=60`);
  if (a.status === 200) {
    $("log").innerHTML = a.body.map((e) => `<tr>
      <td class="mono">${esc(new Date(e.time).toLocaleTimeString())}</td>
      <td><span class="pill ${esc(e.level)}">${esc(e.level)}</span></td>
      <td class="mono">${esc(e.source)}</td>
      <td class="mono">${esc(e.event)}</td>
      <td>${esc(e.user_id ?? e.claimed_user ?? "")}</td>
      <td class="mono">${esc(e.record_id ?? "")}</td>
      <td>${esc(details(e))}</td></tr>`).join("");
  }
}


/* ----------admin action buttons ---------- */
// summarise refusals: {"1":"replayed",...} -> "8 key services: replayed"
function refusals(detail) {
  const rejected = (detail && detail.rejected) || {};
  const counts = {};
  Object.values(rejected).forEach((why) => { counts[why] = (counts[why] || 0) + 1; });
  const parts = Object.entries(counts).map(([why, n]) => `${n} key service${n > 1 ? "s" : ""}: ${why}`);
  return parts.length ? parts.join(", ") : "no shares released";
}

// show the result of an action under the buttons ("good" = teal, "bad" = red)
function say(text, kind) {
  $("admin-msg").className = `msg show ${kind || ""}`;
  $("admin-msg").textContent = text;
}

// disable the button while the action runs, then refresh the dashboard
async function run(button, action) {
  button.disabled = true;
  try { await action(); } finally { button.disabled = false; refreshAdmin(); loadTrace(); }
}

// rotate the security epoch: every ticket issued before now stops working
$("btn-rotate").addEventListener("click", (e) => run(e.target, async () => {
  if (!confirm("Rotate the security epoch? Every ticket issued so far stops working at once.")) return;
  const { status, body } = await api("/api/admin/rotate",
    { method: "POST", body: JSON.stringify({ user_id: ADMIN }) });
  const updated = body && body.key_services
    ? Object.values(body.key_services).filter((v) => v === "ok").length : 0;
  if (status === 200) {
    say(`Epoch rotated to ${body.epoch}. ${updated} of 8 key services updated; every older ticket is now refused. `
      + "Offline services are updated when they come back.", "good");
  } else {
    say(`Rotation refused: ${JSON.stringify(body)}`, "bad");
  }
}));

// demo attack: send a ticket that was already used
$("btn-replay").addEventListener("click", (e) => run(e.target, async () => {
  const { status, body } = await api("/api/demo/replay",
    { method: "POST", body: JSON.stringify({ user_id: "gp-1", record_id: "rec-1" }) });
  if (status !== 200) return say("Demo mode is off (set DEMO_MODE=1).", "bad");
  say(body.blocked
    ? `Replay BLOCKED. The first use opened the record; the copied ticket was refused (${refusals(body.detail)}).`
    : "Replay was NOT blocked!", body.blocked ? "good" : "bad");
}));

// demo attack: a ticket signed with the attacker's own key
$("btn-forged").addEventListener("click", (e) => run(e.target, async () => {
  const { status, body } = await api("/api/demo/forged",
    { method: "POST", body: JSON.stringify({ user_id: "gp-1", record_id: "rec-1" }) });
  if (status !== 200) return say("Demo mode is off (set DEMO_MODE=1).", "bad");
  say(body.blocked
    ? `Forged ticket BLOCKED (${refusals(body.detail)}). The attacker's signature is not auth_service's.`
    : "Forged ticket was NOT blocked!", body.blocked ? "good" : "bad");
}));

// separation of duties: the admin asks to open a record and must be refused
$("btn-admin-open").addEventListener("click", (e) => run(e.target, async () => {
  const { status, body } = await api("/api/records/rec-1/open",
    { method: "POST", body: JSON.stringify({ user_id: ADMIN }) });
  if (status === 200) {
    say("Admin opened a record — this must never happen!", "bad");
  } else {
    say(`Refused (${status}): ${body && body.message}. The admin can monitor the system but never read patient data.`, "good");
  }
}));


/* ---------- register a new patient ---------- */
const form = $("register-form");

// show / hide the form
function toggleForm(show) {
  form.hidden = !show;
  $("btn-new").setAttribute("aria-expanded", String(show));
  $("form-error").textContent = "";
  if (show) form.elements.first_name.focus();
}
$("btn-new").addEventListener("click", () => toggleForm(form.hidden));
$("btn-cancel").addEventListener("click", () => toggleForm(false));

// "fill example": an invented patient, so the demo is quick to run
$("btn-fill").addEventListener("click", () => {
  const example = {
    first_name: "Ciara", last_name: "Byrne", dob: "1995-04-12", sex: "F",
    address: "1 Invented Road, Dublin 2", allergies: "Aspirin",
    conditions: "Migraine", medications: "Sumatriptan 50 mg as needed",
    vaccinations: "Influenza 2026-10", procedures: "",
  };
  Object.entries(example).forEach(([name, value]) => { form.elements[name].value = value; });
});

// text box with one entry per line and then list of entries
const lines = (text) => text.split("\n").map((l) => l.trim()).filter(Boolean);

// read the form into the JSON the gateway expects
function readForm() {
  const f = form.elements;
  return {
    first_name: f.first_name.value.trim(), last_name: f.last_name.value.trim(),
    dob: f.dob.value, sex: f.sex.value, address: f.address.value.trim(),
    allergies: lines(f.allergies.value), conditions: lines(f.conditions.value),
    medications: lines(f.medications.value), vaccinations: lines(f.vaccinations.value),
    procedures: lines(f.procedures.value),
  };
}

// quick check in the browser (the gateway checks everything again)
function checkForm(p) {
  if (!p.first_name) return "First name is required.";
  if (p.last_name.length < 2) return "Last name needs at least 2 letters.";
  if (!p.dob) return "Date of birth is required.";
  if (new Date(p.dob) > new Date()) return "Date of birth cannot be in the future.";
  return "";
}

// submit: the gateway reserves an id, gets a ticket, crypto_service seals the
// record with 5 of 8 shares, data_service stores only ciphertext + masked hint.
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const patient = readForm();
  const problem = checkForm(patient);
  if (problem) { $("form-error").textContent = problem; return; }

  $("btn-register").disabled = true;
  $("btn-register").textContent = "Saving securely…";
  const { status, body } = await api("/api/patients",
    { method: "POST", body: JSON.stringify({ user_id: $("gp-user").value, patient }) });
  $("btn-register").disabled = false;
  $("btn-register").textContent = "Register patient";

  if (status === 201) {
    form.reset();
    toggleForm(false);
    $("result").className = "result";
    $("result").innerHTML = `<div class="title">Patient registered</div>
      <span class="mono">${esc(body.hint)}</span> (${esc(body.record_id)}) was encrypted and saved.
      Only you, as the treating GP, can open this record.`;
    await loadPatients(body.record_id);
  } else if (status === 422) {
    $("form-error").textContent = "Please check the form: some values are not valid.";
  } else if (status === 503) {
    $("form-error").textContent = `${body.message} Support code ${body.support_code}.`;
  } else {
    $("form-error").textContent = (body && body.message) || "The patient could not be saved.";
  }
  loadTrace();
  refreshAdmin();
});


/* ----------behind the scenes (demo only) ---------- */
// "key services" then "s-key-services": CSS class for the service colour
const svcClass = (name) => "s-" + name.replace(/\s+/g, "-");

// show every step of the last action: who did what, and how long it took
async function loadTrace() {
  const { status, body } = await api("/api/demo/trace");
  if (status !== 200 || !body.steps.length) return;   // demo mode off, or nothing done yet
  const outcome = { opened: "opened", registered: "registered", denied: "refused",
                    unavailable: "failed closed", not_found: "not found", failed: "failed" }[body.outcome] || body.outcome;
  $("trace-meta").innerHTML = `<b>${esc(body.action)}</b> by ${esc(body.user_id)} · ${esc(outcome)} · `
    + `${esc(body.total_ms)} ms · ${esc(body.at)}`;
  $("trace-steps").innerHTML = body.steps.map((s) => `
    <li class="step${s.ok ? "" : " fail"}">
      <span class="num">${s.ok ? esc(s.n) : "✕"}</span>
      <span class="svc ${esc(svcClass(s.service))}">${esc(s.service)}</span>
      <span class="what"><b>${esc(s.title)}</b><span>${esc(s.detail)}</span></span>
      <span class="ms">${esc(s.ms)} ms</span>
    </li>`).join("");
}


/* ----------start up ---------- */
loadUsers();
loadPatients();
refreshAdmin();
loadTrace();
setInterval(refreshAdmin, REFRESH_MS);
