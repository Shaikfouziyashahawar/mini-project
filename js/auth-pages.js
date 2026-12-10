import {
  loginUser,
  registerUser,
  redirectIfAuthenticated,
  formatAuthError
} from "./auth.js";
import {
  isFirebaseConfigured,
  saveFirebaseConfig,
  clearSavedFirebaseConfig
} from "./firebase-config.js";

const loginForm = document.getElementById("loginForm");
const registerForm = document.getElementById("registerForm");
const errorBox = document.getElementById("authError");
const setupBanner = document.getElementById("firebaseSetupBanner");
const submitBtn = document.getElementById("submitBtn");

function showError(message) {
  errorBox.textContent = message;
  errorBox.classList.remove("hidden");
}

function clearError() {
  errorBox.textContent = "";
  errorBox.classList.add("hidden");
}

function setLoading(isLoading, loadingText, defaultText) {
  submitBtn.disabled = isLoading;
  submitBtn.textContent = isLoading ? loadingText : defaultText;
}

// Redirect already-logged-in users directly to the protected dashboard.
redirectIfAuthenticated("./dashboard.html");

if (!isFirebaseConfigured() && setupBanner) {
  setupBanner.classList.remove("hidden");
}

// Password visibility toggles shared across login and register forms.
document.querySelectorAll(".toggle-password").forEach((btn) => {
  btn.addEventListener("click", () => {
    const input = document.getElementById(btn.dataset.target);
    if (!input) return;
    const isHidden = input.type === "password";
    input.type = isHidden ? "text" : "password";
    btn.textContent = isHidden ? "Hide" : "Show";
  });
});

if (loginForm) {
  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearError();

    const email = document.getElementById("email").value.trim();
    const password = document.getElementById("password").value;

    if (!email || !password) {
      showError("Please enter both your email and password.");
      return;
    }

    setLoading(true, "Logging in...", "Log In to Dashboard");
    try {
      await loginUser(email, password);
      window.location.replace("./dashboard.html");
    } catch (error) {
      showError(formatAuthError(error));
      setLoading(false, "Logging in...", "Log In to Dashboard");
    }
  });
}

if (registerForm) {
  registerForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearError();

    const fullName = document.getElementById("fullName").value.trim();
    const email = document.getElementById("email").value.trim();
    const password = document.getElementById("password").value;
    const confirmPassword = document.getElementById("confirmPassword").value;

    if (!fullName) {
      showError("Please enter your full name.");
      return;
    }
    if (!email) {
      showError("Please enter a valid email address.");
      return;
    }
    if (password.length < 6) {
      showError("Password must be at least 6 characters long.");
      return;
    }
    if (password !== confirmPassword) {
      showError("Passwords do not match.");
      return;
    }

    setLoading(true, "Creating account...", "Create Account");
    try {
      await registerUser(fullName, email, password);
      window.location.replace("./dashboard.html");
    } catch (error) {
      showError(formatAuthError(error));
      setLoading(false, "Creating account...", "Create Account");
    }
  });
}

// Optional Firebase Config Modal for pasting credentials directly in the browser.
const setupModal = document.getElementById("firebaseSetupModal");
const openSetupModalBtn = document.getElementById("openSetupModalBtn");
const closeSetupModalBtn = document.getElementById("closeSetupModalBtn");
const saveConfigBtn = document.getElementById("saveConfigBtn");
const resetConfigBtn = document.getElementById("resetConfigBtn");
const configInput = document.getElementById("firebaseConfigInput");
const setupModalError = document.getElementById("setupModalError");

function parseConfigText(raw) {
  const cleaned = raw
    .trim()
    .replace(/^(const|let|var)\s+\w+\s*=\s*/, "")
    .replace(/;$/, "");

  // Support both valid JSON and JS object-literal syntax copied from Firebase Console.
  try {
    return JSON.parse(cleaned);
  } catch {
    const jsonLike = cleaned
      .replace(/([{,]\s*)([a-zA-Z0-9_]+)\s*:/g, '$1"$2":')
      .replace(/'/g, '"')
      .replace(/,\s*([}\]])/g, "$1");
    return JSON.parse(jsonLike);
  }
}

if (openSetupModalBtn && setupModal) {
  openSetupModalBtn.addEventListener("click", () => {
    setupModal.classList.remove("hidden");
    setupModalError.classList.add("hidden");
  });
}

if (closeSetupModalBtn && setupModal) {
  closeSetupModalBtn.addEventListener("click", () => {
    setupModal.classList.add("hidden");
  });
}

if (setupModal) {
  setupModal.addEventListener("click", (e) => {
    if (e.target === setupModal) {
      setupModal.classList.add("hidden");
    }
  });
}

if (saveConfigBtn) {
  saveConfigBtn.addEventListener("click", () => {
    setupModalError.classList.add("hidden");
    try {
      const parsed = parseConfigText(configInput.value);
      if (!isFirebaseConfigured(parsed)) {
        throw new Error("Please include valid apiKey, authDomain, and projectId values.");
      }
      saveFirebaseConfig(parsed);
      window.location.reload();
    } catch (err) {
      setupModalError.textContent = err.message || "Could not parse Firebase config JSON.";
      setupModalError.classList.remove("hidden");
    }
  });
}

if (resetConfigBtn) {
  resetConfigBtn.addEventListener("click", () => {
    clearSavedFirebaseConfig();
    window.location.reload();
  });
}
