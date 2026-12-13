const firebaseConfig = {
  apiKey: "AIzaSyDMyJj_2o08Zst62jwvf0mPeT2NTaHJbrU",
  authDomain: "mini-project-1-d8572.firebaseapp.com",
  projectId: "mini-project-1-d8572",
  storageBucket: "mini-project-1-d8572.firebasestorage.app",
  messagingSenderId: "623672078750",
  appId: "1:623672078750:web:17a9e52cb06314a91c268f",
  measurementId: "G-CXVT3Y78HC"
};
export function getFirebaseConfig() { return firebaseConfig; }
export function isFirebaseConfigured() { return firebaseConfig.apiKey && !firebaseConfig.apiKey.includes("YOUR_"); }
export default firebaseConfig;
export function clearSavedFirebaseConfig() { localStorage.removeItem("firebaseConfig"); }
export function saveFirebaseConfig(c) { localStorage.setItem("firebaseConfig", JSON.stringify(c)); }