import {
  initializeApp,
  getApps,
  getApp
} from "https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js";
import {
  getAuth,
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  signOut,
  onAuthStateChanged,
  updateProfile
} from "https://www.gstatic.com/firebasejs/10.14.1/firebase-auth.js";
import {
  getFirebaseConfig,
  isFirebaseConfigured
} from "./firebase-config.js";

let firebaseApp = null;
let authInstance = null;

/**
 * Initializes and returns the Firebase Auth instance if configured.
 * Returns null if placeholder configuration values are still in use.
 */
export function getFirebaseAuth() {
  const config = getFirebaseConfig();
  if (!isFirebaseConfigured(config)) {
    return null;
  }

  if (!firebaseApp) {
    firebaseApp = getApps().length ? getApp() : initializeApp(config);
    authInstance = getAuth(firebaseApp);
  }
  return authInstance;
}

/**
 * Registers a new student account using Firebase Email/Password Auth.
 */
export async function registerUser(fullName, email, password) {
  const auth = getFirebaseAuth();
  if (!auth) {
    throw new Error("Firebase is not configured yet. Please add your Firebase Web App config.");
  }

  const credential = await createUserWithEmailAndPassword(auth, email.trim(), password);
  if (fullName && fullName.trim()) {
    await updateProfile(credential.user, { displayName: fullName.trim() });
  }
  return credential.user;
}

/**
 * Signs in an existing user using Firebase Email/Password Auth.
 */
export async function loginUser(email, password) {
  const auth = getFirebaseAuth();
  if (!auth) {
    throw new Error("Firebase is not configured yet. Please add your Firebase Web App config.");
  }

  const credential = await signInWithEmailAndPassword(auth, email.trim(), password);
  return credential.user;
}

/**
 * Signs out the currently authenticated user.
 */
export async function logoutUser() {
  const auth = getFirebaseAuth();
  if (!auth) return;
  await signOut(auth);
}

/**
 * Protects a page so only authenticated users can view it.
 * Calls `onAuthenticated(user)` when signed in, or redirects to `redirectUrl`.
 */
export function requireAuth(onAuthenticated, redirectUrl = "./login.html") {
  const auth = getFirebaseAuth();
  if (!auth) {
    window.location.replace(redirectUrl);
    return () => {};
  }

  return onAuthStateChanged(auth, (user) => {
    if (!user) {
      window.location.replace(redirectUrl);
      return;
    }
    onAuthenticated(user);
  });
}

/**
 * Redirects already-authenticated users away from guest pages (login/register).
 */
export function redirectIfAuthenticated(redirectUrl = "./dashboard.html", onUnauthenticated) {
  const auth = getFirebaseAuth();
  if (!auth) {
    if (onUnauthenticated) onUnauthenticated();
    return () => {};
  }

  return onAuthStateChanged(auth, (user) => {
    if (user) {
      window.location.replace(redirectUrl);
      return;
    }
    if (onUnauthenticated) onUnauthenticated();
  });
}

/**
 * Translates Firebase Auth error codes into clear, student-friendly messages.
 */
export function formatAuthError(error) {
  const code = error?.code || "";
  const map = {
    "auth/email-already-in-use": "An account with this email already exists. Try logging in instead.",
    "auth/invalid-email": "Please enter a valid email address.",
    "auth/weak-password": "Password should be at least 6 characters long.",
    "auth/user-not-found": "No account found with this email address.",
    "auth/wrong-password": "Incorrect password. Please try again.",
    "auth/invalid-credential": "Invalid email or password. Please check your credentials and try again.",
    "auth/too-many-requests": "Too many failed attempts. Please wait a moment and try again.",
    "auth/network-request-failed": "Network error. Please check your internet connection.",
    "auth/operation-not-allowed": "Email/Password sign-in is not enabled in your Firebase Console."
  };

  return map[code] || error?.message || "Authentication failed. Please try again.";
}
