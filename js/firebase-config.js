// Import the functions you need from the SDKs you need
import { initializeApp } from "firebase/app";
import { getAnalytics } from "firebase/analytics";
// TODO: Add SDKs for Firebase products that you want to use
// https://firebase.google.com/docs/web/setup#available-libraries

// Your web app's Firebase configuration
// For Firebase JS SDK v7.20.0 and later, measurementId is optional
const firebaseConfig = {
  apiKey: "AIzaSyDMyJj_2o08Zst62jwvf0mPeT2NTaHJbrU",
  authDomain: "mini-project-1-d8572.firebaseapp.com",
  projectId: "mini-project-1-d8572",
  storageBucket: "mini-project-1-d8572.firebasestorage.app",
  messagingSenderId: "623672078750",
  appId: "1:623672078750:web:17a9e52cb06314a91c268f",
  measurementId: "G-CXVT3Y78HC"
};

// Initialize Firebase
const app = initializeApp(firebaseConfig);
const analytics = getAnalytics(app);
export default firebaseConfig;