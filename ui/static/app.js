const state = {
  session: null,
  activeNameField: null,
  clockFieldsFilled: false,
};

const THEME_KEY = "rbo-kiosk-theme";
const TEXT_SIZE_KEY = "rbo-kiosk-text-size";
const TEXT_SIZES = ["normal", "large", "xlarge"];
const TEXT_SIZE_LABELS = {
  normal: "Normal",
  large: "Large",
  xlarge: "Extra Large",
};

function kioskToken() {
  const meta = document.querySelector('meta[name="rbo-kiosk-token"]');
  return meta ? meta.getAttribute("content") || "" : "";
}

function authHeaders(extra) {
  return Object.assign({ Authorization: "Bearer " + kioskToken() }, extra || {});
}

function currentTheme() {
  return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
}

function applyTheme(theme) {
  const next = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", next);
  const toggle = document.getElementById("theme-toggle");
  if (toggle) {
    toggle.setAttribute("aria-pressed", next === "dark" ? "true" : "false");
    toggle.textContent = next === "dark" ? "Light / Dark: Dark" : "Light / Dark: Light";
  }
  try {
    localStorage.setItem(THEME_KEY, next);
  } catch (error) {}
}

applyTheme(currentTheme());

document.getElementById("theme-toggle").addEventListener("click", () => {
  applyTheme(currentTheme() === "light" ? "dark" : "light");
});

function currentTextSize() {
  const size = document.documentElement.getAttribute("data-text-size");
  return TEXT_SIZES.includes(size) ? size : "normal";
}

function applyTextSize(size) {
  const next = TEXT_SIZES.includes(size) ? size : "normal";
  document.documentElement.setAttribute("data-text-size", next);
  const label = document.getElementById("text-size-label");
  if (label) {
    label.textContent = TEXT_SIZE_LABELS[next];
  }
  const smaller = document.getElementById("text-smaller");
  const larger = document.getElementById("text-larger");
  if (smaller) smaller.disabled = next === "normal";
  if (larger) larger.disabled = next === "xlarge";
  try {
    localStorage.setItem(TEXT_SIZE_KEY, next);
  } catch (error) {}
}

function shiftTextSize(step) {
  const index = TEXT_SIZES.indexOf(currentTextSize());
  const next = TEXT_SIZES[Math.min(TEXT_SIZES.length - 1, Math.max(0, index + step))];
  applyTextSize(next);
}

applyTextSize(currentTextSize());

document.getElementById("text-smaller").addEventListener("click", () => shiftTextSize(-1));
document.getElementById("text-larger").addEventListener("click", () => shiftTextSize(1));

document.addEventListener("contextmenu", (event) => {
  event.preventDefault();
});

async function api(path, options) {
  const opts = options ? Object.assign({}, options) : {};
  opts.headers = authHeaders(opts.headers);
  const response = await fetch(path, opts);
  const contentType = response.headers.get("content-type") || "";
  const body = contentType.includes("application/json") ? await response.json() : await response.text();
  if (!response.ok) {
    const detail = body && body.detail ? body.detail : (body && body.error ? body.error : response.statusText);
    throw new Error(detail);
  }
  return body;
}

function setPill(id, text, kind) {
  const el = document.getElementById(id);
  el.textContent = text;
  el.className = "pill " + kind + (id === "fingerprint-pill" ? " fingerprint-pill" : "");
}

function renderStatus(payload) {
  const integrity = payload.integrity;
  setPill(
    "integrity-pill",
    "Integrity SHA3-256: " + integrity.root_sha3_256.slice(0, 16) + "…",
    integrity.ok ? "ok" : "bad"
  );
  const osVer = payload.os_verification || {};
  if (osVer.status === "verified" && osVer.computed_sha256) {
    setPill("os-verify-pill", "System verified (" + osVer.computed_sha256.slice(0, 12) + "…)", "ok");
  } else if (osVer.ok) {
    setPill("os-verify-pill", "System check: verifying software — please wait", "warn");
  } else {
    setPill("os-verify-pill", "System check: FAILED — do not use this USB; tell the election lead", "bad");
  }
  const airgap = payload.airgap;
  setPill(
    "airgap-pill",
    airgap.ok ? "Air-gap: loopback only" : "Offline check: network hardware active — unplug network cable",
    airgap.ok ? "ok" : "warn"
  );
  const session = payload.session;
  state.session = session;
  const meta = document.getElementById("election-meta");
  if (meta) {
    meta.textContent = session.election_name + " · " + session.precinct_id + " · " + session.precinct_name;
  }
  if (session.tally_locked) {
    setPill("session-pill", "Precinct: closed — today's tally is locked", "ok");
  } else {
    setPill("session-pill", (session.state === "open" ? "Precinct: open" : "Precinct: not open yet — open precinct below to start"), session.state === "open" ? "ok" : "warn");
  }
  if (session.rbo_data_active) {
    setPill("storage-pill", "USB save space: ready (saves to this USB)", "ok");
  } else if (session.require_rbo_data) {
    setPill("storage-pill", "Storage: RBO_DATA REQUIRED", "bad");
  } else {
    setPill("storage-pill", "USB save space: not ready — running in practice mode (re-flash or check USB)", "warn");
  }
  const clock = session.clock || {};
  setPill("clock-pill", clock.pill || "Clock check needed: two poll workers must confirm the date and time before scanning is allowed.", clock.pill_kind || "warn");
  renderClockPanel(session, clock);
  const openBtn = document.getElementById("open-btn");
  if (openBtn) {
    openBtn.disabled = Boolean(
      (session.require_rbo_data && !session.rbo_data_active) ||
      !osVer.ok ||
      !clock.confirmed ||
      clock.needs_review ||
      session.tally_locked
    );
  }
  if (session.rbo_data_active) {
    const recovered = session.prior_parts_recovered == null ? 0 : session.prior_parts_recovered;
    setPill(
      "recovery-pill",
      (recovered > 0 ? "Saved records: " + recovered + " earlier ballots restored" : "Saved records: USB ready (0 prior)"),
      session.prior_parts_ok ? "ok" : "bad"
    );
  } else {
    setPill("recovery-pill", "Saved records: USB save space not connected yet", "warn");
  }
  if (session.public_key_fingerprint) {
    setPill(
      "fingerprint-pill",
      "Key fingerprint: " + session.public_key_fingerprint,
      "ok"
    );
  } else {
    setPill("fingerprint-pill", "Signing key: waiting for precinct to open", "warn");
  }
  document.getElementById("scan-sane-btn").disabled = session.state !== "open" || Boolean(session.tally_locked);
  updateSignoffButtons();
  const closingSignoff = document.getElementById("closing-signoff");
  if (closingSignoff) {
    closingSignoff.hidden = session.state !== "open" || Boolean(session.tally_locked);
  }
  document.getElementById("verify-btn").disabled = !session.has_bundle;
  document.getElementById("export-btn").hidden = !session.has_bundle;
  showPrintStatus("zero-tape-print", session.zero_tape_print, "Zero tape");
  showPrintStatus("closing-tape-print", session.closing_tape_print, "Closing tape");
  const reprintBtn = document.getElementById("reprint-zero-btn");
  if (reprintBtn) reprintBtn.hidden = !session.zero_tape;
  if (session.zero_tape) {
    const tape = document.getElementById("zero-tape");
    tape.hidden = false;
    tape.textContent = session.zero_tape;
  }
  if (session.closing_tape) {
    const tape = document.getElementById("closing-tape");
    tape.hidden = false;
    tape.textContent = session.closing_tape;
  }
  renderTally(session.tally);
  renderUsbAlert(payload.usb_alert);
  renderUsbGuardStatus(payload.usb_guard);
}

function renderUsbGuardStatus(guardStatus) {
  const banner = document.getElementById("usb-integrity-alert");
  if (!banner) return;
  const integrityError = guardStatus && guardStatus.integrity_error ? String(guardStatus.integrity_error) : "";
  const storageError = guardStatus && guardStatus.storage_error ? String(guardStatus.storage_error) : "";
  if (!integrityError && !storageError) {
    banner.hidden = true;
    return;
  }
  const title = document.getElementById("usb-integrity-title");
  const msg = document.getElementById("usb-integrity-message");
  if (title) {
    title.textContent = integrityError
      ? "USB audit log integrity failure"
      : "USB audit log running in RAM-only fallback mode";
  }
  if (msg) {
    msg.textContent = integrityError || storageError;
  }
  banner.hidden = false;
}

function renderUsbAlert(alert) {
  const banner = document.getElementById("usb-alert");
  if (!banner) {
    return;
  }
  if (!alert) {
    banner.hidden = true;
    banner.removeAttribute("data-event-id");
    return;
  }
  banner.hidden = false;
  banner.setAttribute("data-event-id", alert.event_id || "");
  const title = document.getElementById("usb-alert-title");
  const message = document.getElementById("usb-alert-message");
  const instruction = document.getElementById("usb-alert-instruction");
  const details = document.getElementById("usb-alert-details");
  const ack = document.getElementById("usb-alert-ack");
  if (title) title.textContent = alert.title || "Unauthorized USB drive blocked";
  if (message) message.textContent = alert.message || "";
  if (instruction) instruction.textContent = alert.instruction || "";
  if (ack) ack.textContent = alert.ack_label || "I removed the USB drive and told the presiding judge";
  if (details) {
    const parts = [];
    if (alert.vendor_id) parts.push("Vendor ID " + alert.vendor_id);
    if (alert.product_id) parts.push("Product ID " + alert.product_id);
    if (alert.serial) parts.push("Serial " + alert.serial);
    details.textContent = parts.length ? "Drive details for the presiding judge: " + parts.join(" · ") : "";
  }
}

function appendCell(row, text, className) {
  const cell = document.createElement("td");
  if (className) {
    cell.className = className;
  }
  cell.textContent = text == null ? "" : String(text);
  row.appendChild(cell);
  return cell;
}

function renderTally(tally) {
  if (!tally || !tally.contests) {
    return;
  }
  const root = document.getElementById("tally-view");
  root.replaceChildren();

  const summary = document.createElement("p");
  summary.textContent =
    "Ballots cast: " + tally.ballots_cast +
    " · accepted: " + tally.ballots_accepted +
    " · held for adjudication: " + tally.ballots_adjudicate;
  root.appendChild(summary);

  for (const contest of Object.values(tally.contests)) {
    const heading = document.createElement("h3");
    heading.textContent = contest.title == null ? "" : String(contest.title);
    root.appendChild(heading);

    const table = document.createElement("table");
    const thead = document.createElement("thead");
    const headerRow = document.createElement("tr");
    for (const label of ["Choice", "Votes"]) {
      const th = document.createElement("th");
      th.textContent = label;
      headerRow.appendChild(th);
    }
    thead.appendChild(headerRow);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    for (const [candidateId, count] of Object.entries(contest.candidates || {})) {
      const label = (contest.candidate_names && contest.candidate_names[candidateId]) || candidateId;
      const row = document.createElement("tr");
      appendCell(row, label, "candidate-name");
      appendCell(row, count, "vote-count");
      tbody.appendChild(row);
    }
    const undervoteRow = document.createElement("tr");
    appendCell(undervoteRow, "Undervotes");
    appendCell(undervoteRow, contest.undervotes, "vote-count");
    tbody.appendChild(undervoteRow);
    const overvoteRow = document.createElement("tr");
    appendCell(overvoteRow, "Overvotes");
    appendCell(overvoteRow, contest.overvotes, "vote-count");
    tbody.appendChild(overvoteRow);
    table.appendChild(tbody);
    root.appendChild(table);
  }
}

async function renderCvr(scan) {
  const interpretation = scan.interpretation;
  const lines = [
    "Ballot: " + scan.ballot_id,
    "Status: " + interpretation.ballot_status,
    "Image SHA3-256: " + scan.image_sha3_256,
    "CVR hash: " + scan.cvr_hash,
    ""
  ];
  for (const [contestId, result] of Object.entries(interpretation.contests)) {
    lines.push(result.title + " [" + result.status + "] " + (result.selections.join(", ") || "—"));
  }
  document.getElementById("cvr-view").textContent = lines.join("\n");
  const image = document.getElementById("ballot-image");
  const overlay = await fetch(scan.image_url + "?t=" + Date.now(), { headers: authHeaders() });
  if (!overlay.ok) {
    throw new Error("could not load ballot overlay");
  }
  const blob = await overlay.blob();
  image.src = URL.createObjectURL(blob);
  image.hidden = false;
  document.getElementById("ballot-caption").textContent =
    scan.ballot_id + " · " + interpretation.ballot_status +
    (interpretation.needs_adjudication ? " · flag for bipartisan adjudication" : "");
}

async function refresh() {
  renderStatus(await api("/api/status"));
}

function fillClockFields(clock) {
  if (state.clockFieldsFilled || !clock) return;
  const local = clock.wall_time_local || {};
  const values = {
    "clock-year": local.year,
    "clock-month": local.month,
    "clock-day": local.day,
    "clock-hour": local.hour,
    "clock-minute": local.minute,
  };
  for (const [id, value] of Object.entries(values)) {
    const field = document.getElementById(id);
    if (field && !field.value && value != null) field.value = String(value).padStart(id === "clock-year" ? 4 : 2, "0");
  }
  state.clockFieldsFilled = true;
}

function renderClockPanel(session, clock) {
  const plain = document.getElementById("clock-plain");
  if (plain) {
    plain.textContent = clock.wall_time_plain || "Reading the computer clock…";
  }
  fillClockFields(clock);
  const warning = document.getElementById("clock-warning");
  if (warning) {
    warning.hidden = !clock.needs_review;
  }
  const panel = document.getElementById("clock-panel");
  const confirmBtn = document.getElementById("clock-confirm-btn");
  const adjustBox = document.getElementById("clock-adjust");
  const status = document.getElementById("clock-confirm-status");
  const nameGrid = document.querySelector("#clock-panel .name-grid");
  const notice = document.getElementById("opening-signoff-notice");
  const keyboard = document.getElementById("name-keyboard");
  const overrideBox = document.getElementById("clock-override");
  if (overrideBox) overrideBox.hidden = !clock.needs_review;
  if (clock.confirmed && !clock.needs_review) {
    if (confirmBtn) confirmBtn.hidden = true;
    if (adjustBox) adjustBox.hidden = true;
    if (nameGrid) nameGrid.hidden = true;
    if (notice) notice.hidden = session.state === "open" || session.tally_locked;
    if (keyboard) keyboard.hidden = Boolean(session.tally_locked);
    clearNameFields(["open-worker-1", "open-worker-2"]);
    if (status) {
      status.hidden = false;
      status.className = "print-status ok";
      status.textContent = "Date and time confirmed by two poll workers. Their names are sealed and are not shown on this screen.";
    }
    if (panel) {
      panel.hidden = Boolean(session.tally_locked);
    }
  } else {
    if (panel) panel.hidden = false;
    if (confirmBtn) confirmBtn.hidden = false;
    if (adjustBox) adjustBox.hidden = false;
    if (nameGrid) nameGrid.hidden = false;
    if (notice) notice.hidden = false;
    if (keyboard) keyboard.hidden = false;
    if (status) status.hidden = true;
  }
}

function clearNameFields(ids) {
  for (const id of ids) {
    const field = document.getElementById(id);
    if (field) field.value = "";
  }
}

function namesReady(firstId, secondId) {
  const first = document.getElementById(firstId);
  const second = document.getElementById(secondId);
  return Boolean(first && second && first.value.trim() && second.value.trim());
}

function updateSignoffButtons() {
  const session = state.session || {};
  const confirmBtn = document.getElementById("clock-confirm-btn");
  const closeBtn = document.getElementById("close-btn");
  if (confirmBtn && !confirmBtn.hidden) {
    confirmBtn.disabled = !namesReady("open-worker-1", "open-worker-2");
  }
  if (closeBtn) {
    closeBtn.disabled = session.state !== "open" || Boolean(session.tally_locked) || !namesReady("close-worker-1", "close-worker-2");
  }
}

function setupNameKeyboard() {
  const root = document.getElementById("name-keyboard-keys");
  if (!root) return;
  const keys = "ABCDEFGHIJKLMNOPQRSTUVWXYZ-' ".split("").concat(["Space", "Backspace"]);
  root.replaceChildren();
  for (const key of keys) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "secondary";
    button.textContent = key === " " ? "Space" : key;
    button.addEventListener("click", () => typeIntoActiveField(key === "Space" ? " " : key));
    root.appendChild(button);
  }
  for (const id of ["open-worker-1", "open-worker-2", "close-worker-1", "close-worker-2", "override-worker-1", "override-worker-2", "clock-year", "clock-month", "clock-day", "clock-hour", "clock-minute"]) {
    const field = document.getElementById(id);
    if (!field) continue;
    field.addEventListener("focus", () => {
      state.activeNameField = field;
    });
    field.addEventListener("input", updateSignoffButtons);
  }
}

function typeIntoActiveField(key) {
  const field = state.activeNameField;
  if (!field || field.disabled) return;
  if (key === "Backspace") {
    field.value = field.value.slice(0, -1);
    updateSignoffButtons();
    return;
  }
  if (field.classList.contains("name-input")) {
    if (field.value.length >= 80) return;
    field.value += key === " " ? " " : key;
    updateSignoffButtons();
    return;
  }
  if (/^[0-9]$/.test(key) && field.value.length < Number(field.getAttribute("maxlength") || 4)) {
    field.value += key;
  }
}

setupNameKeyboard();

document.getElementById("clock-adjust-btn").addEventListener("click", async () => {
  try {
    await api("/api/clock/adjust", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        year: Number(document.getElementById("clock-year").value),
        month: Number(document.getElementById("clock-month").value),
        day: Number(document.getElementById("clock-day").value),
        hour: Number(document.getElementById("clock-hour").value),
        minute: Number(document.getElementById("clock-minute").value),
      }),
    });
    state.clockFieldsFilled = false;
    await refresh();
  } catch (error) {
    alert(error.message);
  }
});

document.getElementById("clock-override-btn").addEventListener("click", async () => {
  try {
    await api("/api/clock/override", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        worker_1: document.getElementById("override-worker-1").value,
        worker_2: document.getElementById("override-worker-2").value,
      }),
    });
    clearNameFields(["override-worker-1", "override-worker-2"]);
    await refresh();
  } catch (error) {
    alert(error.message);
  }
});

document.getElementById("clock-confirm-btn").addEventListener("click", async () => {
  try {
    await api("/api/clock/confirm", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        worker_1: document.getElementById("open-worker-1").value,
        worker_2: document.getElementById("open-worker-2").value,
        acknowledge_anomaly: false,
      }),
    });
    clearNameFields(["open-worker-1", "open-worker-2"]);
    await refresh();
  } catch (error) {
    alert(error.message);
  }
});

document.getElementById("open-btn").addEventListener("click", async () => {
  try {
    await api("/api/open", { method: "POST" });
    await refresh();
  } catch (error) {
    alert(error.message);
  }
});

async function scan() {
  const errorBox = document.getElementById("scan-error");
  const acceptBox = document.getElementById("accept-status");
  errorBox.hidden = true;
  acceptBox.hidden = true;
  try {
    const result = await api("/api/scan", { method: "POST" });
    await renderCvr(result);
    acceptBox.hidden = false;
    acceptBox.textContent = result.accept_message || "ACCEPTED";
    await refresh();
  } catch (error) {
    errorBox.hidden = false;
    errorBox.textContent = error.message;
  }
}

document.getElementById("scan-sane-btn").addEventListener("click", () => scan());

document.getElementById("close-btn").addEventListener("click", async () => {
  try {
    await api("/api/close", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        worker_1: document.getElementById("close-worker-1").value,
        worker_2: document.getElementById("close-worker-2").value,
      }),
    });
    clearNameFields(["close-worker-1", "close-worker-2"]);
    await refresh();
  } catch (error) {
    alert(error.message);
  }
});

document.getElementById("export-btn").addEventListener("click", async () => {
  try {
    const response = await fetch("/api/export", { headers: authHeaders() });
    if (!response.ok) {
      throw new Error("could not download signed bundle");
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "precinct_bundle.json";
    link.click();
    URL.revokeObjectURL(url);
  } catch (error) {
    alert(error.message);
  }
});

document.getElementById("verify-btn").addEventListener("click", async () => {
  try {
    const report = await api("/api/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    });
    const view = document.getElementById("verify-view");
    view.hidden = false;
    view.textContent = (report.ok ? "PASS" : "FAIL") + "\n" +
      report.checks.map((check) => (check.ok ? "OK  " : "BAD ") + check.name + ": " + check.detail).join("\n");
  } catch (error) {
    alert(error.message);
  }
});

document.getElementById("usb-alert-ack").addEventListener("click", async () => {
  const banner = document.getElementById("usb-alert");
  const eventId = banner ? banner.getAttribute("data-event-id") : "";
  try {
    await api("/api/usb-alert/ack", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ event_id: eventId || null })
    });
    await refresh();
  } catch (error) {
    alert(error.message);
  }
});

refresh().catch((error) => {
  setPill("integrity-pill", "Integrity check failed", "bad");
  console.error(error);
});

setInterval(() => {
  refresh().catch((error) => {
    console.error(error);
  });
}, 1500);

function showPrintStatus(id, status, label) {
  const box = document.getElementById(id);
  if (!box) return;
  if (!status) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  if (status.printed) {
    box.textContent = label + " sent to the printer" + (status.destination ? " (" + status.destination + ")" : "") + ".";
    box.className = "print-status ok";
  } else {
    box.textContent = label + " DID NOT PRINT: " + (status.detail || "unknown printer error") + ". The tape is shown below; check the printer connection, then press Reprint.";
    box.className = "print-status fail";
  }
}

document.getElementById("reprint-zero-btn").addEventListener("click", async () => {
  try {
    await api("/api/reprint", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tape: "zero" }) });
    await refresh();
  } catch (error) {
    alert(error.message);
  }
});
