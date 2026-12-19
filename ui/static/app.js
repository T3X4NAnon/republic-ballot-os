const state = {
  session: null,
};

const THEME_KEY = "rbo-kiosk-theme";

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

async function api(path, options) {
  const response = await fetch(path, options);
  const contentType = response.headers.get("content-type") || "";
  const body = contentType.includes("application/json") ? await response.json() : await response.text();
  if (!response.ok) {
    const detail = body && body.detail ? body.detail : response.statusText;
    throw new Error(detail);
  }
  return body;
}

function setPill(id, text, kind) {
  const el = document.getElementById(id);
  el.textContent = text;
  el.className = "pill " + kind;
}

function renderStatus(payload) {
  const integrity = payload.integrity;
  setPill(
    "integrity-pill",
    "Integrity SHA3-256: " + integrity.root_sha3_256.slice(0, 16) + "…",
    integrity.ok ? "ok" : "bad"
  );
  const airgap = payload.airgap;
  setPill(
    "airgap-pill",
    airgap.ok ? "Air-gap: loopback only" : "Air-gap: check interfaces",
    airgap.ok ? "ok" : "warn"
  );
  const session = payload.session;
  state.session = session;
  setPill("session-pill", "Precinct: " + session.state, session.state === "open" ? "ok" : "warn");
  document.getElementById("scan-sane-btn").disabled = session.state !== "open";
  document.getElementById("close-btn").disabled = session.state !== "open";
  document.getElementById("verify-btn").disabled = !session.has_bundle;
  document.getElementById("export-link").hidden = !session.has_bundle;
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
}

function renderTally(tally) {
  if (!tally || !tally.contests) {
    return;
  }
  const parts = [
    "<p>Ballots cast: " + tally.ballots_cast +
      " · accepted: " + tally.ballots_accepted +
      " · held for adjudication: " + tally.ballots_adjudicate + "</p>"
  ];
  for (const contest of Object.values(tally.contests)) {
    parts.push("<h3>" + contest.title + "</h3><table><thead><tr><th>Choice</th><th>Votes</th></tr></thead><tbody>");
    for (const [candidateId, count] of Object.entries(contest.candidates)) {
      const label = (contest.candidate_names && contest.candidate_names[candidateId]) || candidateId;
      parts.push("<tr><td>" + label + "</td><td>" + count + "</td></tr>");
    }
    parts.push("<tr><td>Undervotes</td><td>" + contest.undervotes + "</td></tr>");
    parts.push("<tr><td>Overvotes</td><td>" + contest.overvotes + "</td></tr>");
    parts.push("</tbody></table>");
  }
  document.getElementById("tally-view").innerHTML = parts.join("");
}

function renderCvr(scan) {
  const interpretation = scan.interpretation;
  const lines = [
    "Ballot: " + scan.ballot_id,
    "Status: " + interpretation.ballot_status,
    "Image SHA3-256: " + scan.image_sha3_256,
    "CVR hash: " + scan.cvr_hash,
    "CVR prev: " + scan.cvr_prev_hash,
    ""
  ];
  for (const [contestId, result] of Object.entries(interpretation.contests)) {
    lines.push(result.title + " [" + result.status + "] " + (result.selections.join(", ") || "—"));
  }
  document.getElementById("cvr-view").textContent = lines.join("\n");
  const image = document.getElementById("ballot-image");
  image.src = scan.image_url + "?t=" + Date.now();
  image.hidden = false;
  document.getElementById("ballot-caption").textContent =
    scan.ballot_id + " · " + interpretation.ballot_status +
    (interpretation.needs_adjudication ? " · flag for bipartisan adjudication" : "");
}

async function refresh() {
  renderStatus(await api("/api/status"));
}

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
  errorBox.hidden = true;
  try {
    const result = await api("/api/scan", { method: "POST" });
    renderCvr(result);
    await refresh();
  } catch (error) {
    errorBox.hidden = false;
    errorBox.textContent = error.message;
  }
}

document.getElementById("scan-sane-btn").addEventListener("click", () => scan());

document.getElementById("close-btn").addEventListener("click", async () => {
  try {
    await api("/api/close", { method: "POST" });
    await refresh();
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

refresh().catch((error) => {
  setPill("integrity-pill", "Integrity check failed", "bad");
  console.error(error);
});
