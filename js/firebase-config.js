/**
 * Firebase configuration for Internship Scam Shield.
 *
 * Replace the placeholder values below with your own Firebase project's
 * Web App configuration from:
 * Firebase Console -> Project Settings -> Your Apps -> Web App
 *
 * Enable "Email/Password" under Firebase Console -> Authentication -> Sign-in method.
 */

export const DEFAULT_FIREBASE_CONFIG = {
    apiKey: "AIzaSyDMyJj_2o08Zst62jwvf0mPeT2NTaHJbrU",
  authDomain: "mini-project-1-d8572.firebaseapp.com",
  projectId: "mini-project-1-d8572",
  storageBucket: "mini-project-1-d8572.firebasestorage.app",
  messagingSenderId: "623672078750",
  appId: "1:623672078750:web:17a9e52cb06314a91c268f"
};

const STORAGE_KEY = "iss_firebase_config";

/**
 * Returns the active Firebase config, preferring a user-saved config in
 * localStorage (if valid) and falling back to DEFAULT_FIREBASE_CONFIG.
 */
export function getFirebaseConfig() {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved) {
      const parsed = JSON.parse(saved);
      if (parsed && typeof parsed === "object") {
        return parsed;
      }
    }
  } catch {
    // Ignore malformed localStorage entries and fall back to default config.
  }
  return DEFAULT_FIREBASE_CONFIG;
}

/**
 * Checks whether Firebase config values have been filled in (not placeholders).
 */
export function isFirebaseConfigured(config = getFirebaseConfig()) {
  if (!config || typeof config !== "object") return false;
  const required = ["apiKey", "authDomain", "projectId"];
  return required.every((field) => {
    const value = String(config[field] || "").trim();
    return value.length > 0 && !value.startsWith("YOUR_");
  });
}

/**
 * Saves a Firebase config object to localStorage for quick browser setup.
 */
export function saveFirebaseConfig(config) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(config));
}

/**
 * Clears any saved Firebase config override from localStorage.
 */
export function clearSavedFirebaseConfig() {
  localStorage.removeItem(STORAGE_KEY);
}
