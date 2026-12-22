"use strict";

const byId = (id) => document.getElementById(id);
const names = { url: "URL", email: "Email", phone: "Phone / SMS", message: "Message" };
const settings = JSON.parse(byId("checker-settings").textContent);
const advice = settings.advice;
const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
const forms = Array.from(document.querySelectorAll("form[data-kind]"));
const state = Object.fromEntries(forms.map((form) => [
  form.dataset.kind, { result: null, request: null, revision: 0 },
]));
let active = "url";

function makeText(tag, value, className) {
  const el = document.createElement(tag);
  el.textContent = value;
  if (className) el.className = className;
  return el;
}

function renderResult() {
  const result = state[active].result;
  byId("result-empty").hidden = Boolean(result);
  byId("result-data").hidden = !result;
  byId("copy").hidden = !result;
  byId("result-status").textContent = "";
  byId("result-title").removeAttribute("aria-label");
  if (!result) return;
  byId("result-title").setAttribute("aria-label", "Result: " + result.score + " of 100, " + result.band + " risk");
  byId("result-data").dataset.band = result.band;
  byId("score").textContent = result.score;
  byId("band").textContent = result.band;
  byId("meter").value = result.score;
  byId("reasons-title").hidden = !result.reasons.length;
  byId("reasons").hidden = !result.reasons.length;
  byId("reasons").replaceChildren(...result.reasons.map((reason) => makeText("li", reason)));
  byId("advice").textContent = advice[result.band];
  byId("advice-hi").textContent = settings.advice_hi[result.band];
  const info = result.info || [];
  byId("lookup-details").hidden = !info.length;
  byId("info").replaceChildren(...info.map((line) => makeText("li", line)));
}

function selectTab(tab) {
  active = byId(tab.getAttribute("aria-controls")).dataset.kind;
  for (const item of tabs) {
    item.setAttribute("aria-selected", String(item === tab));
    item.tabIndex = item === tab ? 0 : -1;
    byId(item.getAttribute("aria-controls")).hidden = item !== tab;
  }
  renderResult();
}

tabs.forEach((tab, index) => {
  tab.addEventListener("click", () => selectTab(tab));
  tab.addEventListener("keydown", (event) => {
    const next = { ArrowLeft: (index + 3) % 4, ArrowRight: (index + 1) % 4, Home: 0, End: 3 }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    selectTab(tabs[next]);
    tabs[next].focus();
  });
});

const maxBody = 128 * 1024; // web/app.py enforces the same limit.
const historyKey = "phishing-checker.v1.history";

function blockKey(number) {
  const raw = number.trim();
  if (!/^[+0-9() .-]+$/.test(raw)) return "";
  let digits = raw.replace(/\D/g, "");
  if (!raw.startsWith("+") && digits.startsWith("00")) digits = digits.slice(2);
  else if (!raw.startsWith("+")) {
    if (digits.length === 11 && digits.startsWith("0")) digits = digits.slice(1);
    if (digits.length === 10) digits = "91" + digits;
  }
  return digits.length >= 5 && digits.length <= 15 ? "phishing-checker.block." + digits : "";
}

function validScore(data) {
  return data && Object.hasOwn(advice, data.band) && Number.isInteger(data.score)
    && data.score >= 0 && data.score <= 100;
}

function readHistory() {
  try {
    const rows = JSON.parse(localStorage.getItem(historyKey) || "[]");
    if (!Array.isArray(rows)) return [];
    return rows.filter((row) => validScore(row) && Object.hasOwn(names, row.kind)
      && typeof row.preview === "string" && Array.from(row.preview).length <= 60
      && typeof row.time === "string" && Number.isFinite(Date.parse(row.time)))
      .slice(0, 50).map(({ kind, preview, time, score, band }) => ({ kind, preview, time, score, band }));
  } catch {
    return [];
  }
}

function renderHistory(rows) {
  const items = rows.slice(0, 10).map((row) => {
    const item = document.createElement("li");
    const line = document.createElement("div");
    line.className = "history-line";
    const band = makeText("strong", row.score + " · " + row.band, "history-band");
    band.dataset.band = row.band;
    line.append(makeText("span", names[row.kind]), band);
    const time = makeText("time", new Date(row.time).toLocaleString(undefined, {
      month: "short", day: "numeric", hour: "numeric", minute: "2-digit",
    }));
    time.dateTime = row.time;
    item.append(line, makeText("p", row.preview, "preview"), time);
    return item;
  });
  byId("history-list").replaceChildren(...items);
  byId("history-empty").hidden = items.length > 0;
  byId("clear-history").disabled = !items.length;
}

function historyPreview(kind, fields) {
  const value = { url: fields.url, email: fields.sender, phone: fields.number, message: fields.text }[kind].trim();
  const chars = Array.from(value);
  if (kind === "message" && chars.length <= 60) {
    // Withhold the last word so a short message is never saved in full.
    const head = value.replace(/\s*\S+$/, "");
    return head + "…";
  }
  return chars.slice(0, 60).join("");
}

function saveHistory(kind, fields, result) {
  const row = {
    kind, preview: historyPreview(kind, fields), time: new Date().toISOString(),
    score: result.score, band: result.band,
  };
  const rows = [row, ...readHistory()].slice(0, 50);
  try {
    localStorage.setItem(historyKey, JSON.stringify(rows));
    byId("history-note").textContent = "Previews stay in this browser.";
    renderHistory(rows);
  } catch {
    byId("history-note").textContent = "This browser could not save the preview.";
  }
}

byId("clear-history").addEventListener("click", () => {
  try {
    localStorage.removeItem(historyKey);
    renderHistory([]);
    byId("history-note").textContent = "History cleared from this browser.";
  } catch {
    byId("history-note").textContent = "This browser could not clear history.";
  }
});
window.addEventListener("storage", (event) => {
  if (event.key === historyKey || event.key === null) renderHistory(readHistory());
});

for (const form of forms) {
  const kind = form.dataset.kind;
  const tabState = state[kind];
  const status = form.querySelector(".form-status");
  const submit = form.querySelector('[type="submit"]');
  const primary = form.querySelector("[data-primary]");

  function invalidate() {
    tabState.revision++;
    tabState.request?.abort();
    tabState.request = null;
    tabState.result = null;
    status.textContent = "";
    submit.disabled = false;
    if (active === kind) renderResult();
  }

  form.addEventListener("input", invalidate);
  for (const button of form.querySelectorAll("[data-block]")) {
    button.addEventListener("click", () => {
      invalidate();
      const key = blockKey(byId("number").value);
      if (!key) { status.textContent = "Enter a phone number first."; return; }
      try {
        if (button.dataset.block === "add") {
          localStorage.setItem(key, "1");
          status.textContent = "Added to your list in this browser.";
        } else {
          localStorage.removeItem(key);
          status.textContent = "Removed from your list in this browser.";
        }
      } catch { status.textContent = "This browser could not update your list."; }
    });
  }
  form.addEventListener("reset", () => {
    invalidate();
    form.querySelector("input, textarea").focus();
  });
  form.querySelector(".paste").addEventListener("click", async () => {
    const revision = tabState.revision;
    try {
      const text = await navigator.clipboard.readText();
      if (active !== kind || revision !== tabState.revision) return;
      if (text.trim()) {
        invalidate();
        primary.value = text;
        status.textContent = "Pasted. Select Check when ready.";
      } else {
        status.textContent = "The clipboard has no text to paste.";
      }
    } catch {
      if (active !== kind || revision !== tabState.revision) return;
      status.textContent = "Paste into the field using your keyboard or its Paste menu.";
    }
    primary.focus();
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    invalidate();
    const request = new AbortController();
    tabState.request = request;
    const fields = Object.fromEntries(new FormData(form));
    let listUnavailable = false;
    if (kind === "phone") {
      try { fields.personal_match = localStorage.getItem(blockKey(fields.number)) === "1"; }
      catch { listUnavailable = true; }
    }
    const body = JSON.stringify(fields);
    if (new Blob([body]).size > maxBody) {
      status.textContent = "This text is too long. Paste only the part you want to check.";
      tabState.request = null;
      return;
    }
    submit.disabled = true;
    status.textContent = "Checking…";
    try {
      const response = await fetch("/api/check-" + kind, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body, signal: request.signal, cache: "no-store",
      });
      const data = await response.json();
      if (tabState.request !== request) return;
      if (!response.ok) {
        status.textContent = typeof data.detail === "string" ? data.detail : "Check the input and try again.";
        return;
      }
      if (!validScore(data) || !Array.isArray(data.reasons) || !data.reasons.every((r) => typeof r === "string")) {
        throw new Error("Invalid result");
      }
      if (listUnavailable) data.info.push("This browser could not read your personal blocklist.");
      tabState.result = data;
      saveHistory(kind, fields, data);
      status.textContent = "";
      if (active === kind) {
        renderResult();
        const title = byId("result-title");
        title.focus({ preventScroll: true });
        if (byId("advice").getBoundingClientRect().bottom > window.innerHeight) {
          title.scrollIntoView({ block: "start" });
        }
      }
    } catch {
      if (tabState.request === request) status.textContent = "Could not reach the checker. Try again.";
    } finally {
      if (tabState.request === request) {
        tabState.request = null;
        submit.disabled = false;
      }
    }
  });
}

byId("copy").addEventListener("click", async () => {
  const result = state[active].result;
  if (!result) return;
  let message;
  try {
    await navigator.clipboard.writeText([names[active] + ": " + result.score + "/100 (" + result.band + ")",
      ...result.reasons].join("\n"));
    message = "Result copied.";
  } catch {
    message = "Copy is unavailable. Select the result text and copy it manually.";
  }
  if (state[active].result === result) byId("result-status").textContent = message;
});

const feedbackLinks = [byId("form-feedback"), byId("issue-feedback")];
for (const link of feedbackLinks) {
  const configured = settings.feedback[link.id === "form-feedback" ? "form" : "issues"];
  let url;
  try {
    url = new URL(configured);
  } catch { /* not set yet */ }
  link.hidden = !url || url.protocol !== "https:" || !url.hostname;
  if (link.hidden) continue;
  link.href = url.href;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.removeAttribute("aria-disabled");
}
document.querySelectorAll("[data-vote]").forEach((button) => {
  button.addEventListener("click", () => {
    const preferred = feedbackLinks[button.dataset.vote === "yes" ? 0 : 1];
    const link = preferred.href ? preferred : feedbackLinks.find((item) => item.href);
    if (link) {
      byId("result-status").textContent = "Thank you. You can leave feedback in the new tab.";
      link.click();
    } else {
      byId("result-status").textContent = "Thank you. The feedback links have not been added yet.";
    }
  });
});

renderHistory(readHistory());
