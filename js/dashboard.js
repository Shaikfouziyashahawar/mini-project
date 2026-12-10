import { requireAuth, logoutUser } from "./auth.js";
import { analyzeOfferText, SAMPLE_OFFERS } from "./detector.js";

const authGate = document.getElementById("authGate");
const protectedApp = document.getElementById("protectedApp");
const userNameEl = document.getElementById("userName");
const userEmailEl = document.getElementById("userEmail");
const userAvatarEl = document.getElementById("userAvatar");
const logoutBtn = document.getElementById("logoutBtn");

const detectorForm = document.getElementById("detectorForm");
const offerInput = document.getElementById("offerInput");
const charCount = document.getElementById("charCount");
const clearOfferBtn = document.getElementById("clearOfferBtn");
const scannerError = document.getElementById("scannerError");

const emptyResultState = document.getElementById("emptyResultState");
const resultContent = document.getElementById("resultContent");
const verdictBanner = document.getElementById("verdictBanner");
const verdictLabel = document.getElementById("verdictLabel");
const riskScoreValue = document.getElementById("riskScoreValue");
const riskMeterFill = document.getElementById("riskMeterFill");
const verdictSummary = document.getElementById("verdictSummary");
const coreChecksGrid = document.getElementById("coreChecksGrid");
const redFlagsSection = document.getElementById("redFlagsSection");
const redFlagsList = document.getElementById("redFlagsList");
const greenFlagsSection = document.getElementById("greenFlagsSection");
const greenFlagsList = document.getElementById("greenFlagsList");
const adviceList = document.getElementById("adviceList");

const historyEmpty = document.getElementById("historyEmpty");
const historyList = document.getElementById("historyList");
const clearHistoryBtn = document.getElementById("clearHistoryBtn");

let currentUser = null;

function getHistoryKey(uid) {
  return `iss_scan_history_${uid}`;
}

function loadHistory(uid) {
  try {
    const raw = localStorage.getItem(getHistoryKey(uid));
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

function saveHistory(uid, items) {
  localStorage.setItem(getHistoryKey(uid), JSON.stringify(items.slice(0, 10)));
}

function getVerdictTheme(verdict) {
  if (verdict === "Fake") return "danger";
  if (verdict === "Suspicious") return "warning";
  return "safe";
}

function createTextElement(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  el.textContent = text;
  return el;
}

function renderResult(analysis) {
  const theme = getVerdictTheme(analysis.verdict);

  emptyResultState.classList.add("hidden");
  resultContent.classList.remove("hidden");

  verdictBanner.className = `verdict-banner verdict-${theme}`;
  verdictLabel.textContent = analysis.verdict;
  riskScoreValue.textContent = String(analysis.riskScore);
  riskMeterFill.style.width = `${Math.max(analysis.riskScore, 6)}%`;
  verdictSummary.textContent = analysis.summary;

  // Render the 5 core red-flag check tiles
  coreChecksGrid.replaceChildren();
  analysis.coreChecks.forEach((check) => {
    const tile = document.createElement("div");
    tile.className = `check-tile ${check.triggered ? "check-flagged" : "check-clear"}`;

    const status = createTextElement(
      "span",
      `check-status ${check.triggered ? "status-flagged" : "status-clear"}`,
      check.triggered ? "Flagged" : "Clear"
    );
    const title = createTextElement("strong", "check-title", check.label);

    tile.append(status, title);
    coreChecksGrid.appendChild(tile);
  });

  // Render detailed red flags
  redFlagsList.replaceChildren();
  if (analysis.redFlags.length > 0) {
    redFlagsSection.classList.remove("hidden");
    analysis.redFlags.forEach((flag) => {
      const li = document.createElement("li");
      li.className = `detail-item detail-${flag.severity}`;

      const top = document.createElement("div");
      top.className = "detail-top";
      top.append(
        createTextElement("strong", "", flag.label),
        createTextElement("span", "severity-pill", `+${flag.points} risk`)
      );

      const desc = createTextElement("p", "", flag.explanation);
      li.append(top, desc);

      if (flag.matches && flag.matches.length > 0) {
        const matchLine = createTextElement(
          "div",
          "matched-snippets",
          `Matched: ${flag.matches.map((m) => `"${m}"`).join(", ")}`
        );
        li.appendChild(matchLine);
      }
      redFlagsList.appendChild(li);
    });
  } else {
    redFlagsSection.classList.add("hidden");
  }

  // Render green flags
  greenFlagsList.replaceChildren();
  if (analysis.greenFlags.length > 0) {
    greenFlagsSection.classList.remove("hidden");
    analysis.greenFlags.forEach((item) => {
      greenFlagsList.appendChild(createTextElement("li", "", item));
    });
  } else {
    greenFlagsSection.classList.add("hidden");
  }

  // Render recommended next steps
  adviceList.replaceChildren();
  analysis.advice.forEach((tip) => {
    adviceList.appendChild(createTextElement("li", "", tip));
  });
}

function renderHistory() {
  if (!currentUser) return;
  const items = loadHistory(currentUser.uid);

  historyList.replaceChildren();
  if (items.length === 0) {
    historyEmpty.classList.remove("hidden");
    clearHistoryBtn.classList.add("hidden");
    return;
  }

  historyEmpty.classList.add("hidden");
  clearHistoryBtn.classList.remove("hidden");

  items.forEach((entry) => {
    const theme = getVerdictTheme(entry.analysis.verdict);
    const card = document.createElement("button");
    card.type = "button";
    card.className = "history-item";

    const top = document.createElement("div");
    top.className = "history-item-top";
    top.append(
      createTextElement("span", `pill pill-${theme}`, entry.analysis.verdict),
      createTextElement("span", "history-score", `Risk: ${entry.analysis.riskScore}/100`)
    );

    const preview = createTextElement(
      "p",
      "history-snippet",
      entry.text.length > 120 ? `${entry.text.slice(0, 120)}...` : entry.text
    );

    const dateLabel = new Date(entry.analysis.analyzedAt).toLocaleString();
    const meta = createTextElement("small", "history-date", dateLabel);

    card.append(top, preview, meta);
    card.addEventListener("click", () => {
      offerInput.value = entry.text;
      updateCharCount();
      scannerError.classList.add("hidden");
      renderResult(entry.analysis);
      window.scrollTo({ top: 0, behavior: "smooth" });
    });

    historyList.appendChild(card);
  });
}

function updateCharCount() {
  charCount.textContent = `${offerInput.value.length} chars`;
}

// Protect dashboard route: redirects to login.html if unauthenticated.
requireAuth((user) => {
  currentUser = user;
  const displayName = user.displayName || user.email?.split("@")[0] || "Student";
  userNameEl.textContent = displayName;
  userEmailEl.textContent = user.email || "";
  userAvatarEl.textContent = displayName.charAt(0).toUpperCase();

  authGate.classList.add("hidden");
  protectedApp.classList.remove("hidden");
  renderHistory();
}, "./login.html");

logoutBtn.addEventListener("click", async () => {
  logoutBtn.disabled = true;
  logoutBtn.textContent = "Logging out...";
  await logoutUser();
  window.location.replace("./login.html");
});

offerInput.addEventListener("input", updateCharCount);

document.querySelectorAll("[data-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const key = btn.dataset.sample;
    if (!SAMPLE_OFFERS[key]) return;
    offerInput.value = SAMPLE_OFFERS[key];
    updateCharCount();
    scannerError.classList.add("hidden");
    const analysis = analyzeOfferText(offerInput.value);
    renderResult(analysis);
  });
});

clearOfferBtn.addEventListener("click", () => {
  offerInput.value = "";
  updateCharCount();
  scannerError.classList.add("hidden");
  emptyResultState.classList.remove("hidden");
  resultContent.classList.add("hidden");
});

detectorForm.addEventListener("submit", (e) => {
  e.preventDefault();
  scannerError.classList.add("hidden");

  try {
    const text = offerInput.value.trim();
    const analysis = analyzeOfferText(text);
    renderResult(analysis);

    if (currentUser) {
      const existing = loadHistory(currentUser.uid);
      existing.unshift({ text, analysis });
      saveHistory(currentUser.uid, existing);
      renderHistory();
    }
  } catch (err) {
    scannerError.textContent = err.message;
    scannerError.classList.remove("hidden");
  }
});

clearHistoryBtn.addEventListener("click", () => {
  if (!currentUser) return;
  localStorage.removeItem(getHistoryKey(currentUser.uid));
  renderHistory();
});
