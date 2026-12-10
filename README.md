# Internship Scam Shield — Fake Internship Detector

A clean, student-friendly web application that helps students detect fake internships, suspicious job offers, and misleading online opportunities.

## Features

- **Firebase Email/Password Authentication**
  - Student **Registration** (`register.html`)
  - Student **Login** (`login.html`)
  - **Protected Dashboard** (`dashboard.html`) — inaccessible unless signed in; unauthenticated visitors are redirected to `login.html`
  - **Logout** directly from the dashboard
- **Fake Internship & Scam Red-Flag Detector** (`js/detector.js`)
  - **Asking for Money / Fees:** Detects registration fees, security deposits, paid training kits, or UPI/crypto payment requests (ignoring explicit "no fee" statements).
  - **Telegram / WhatsApp Recruiting:** Flags offers pushing interviews or onboarding onto Telegram or personal WhatsApp.
  - **No Official Email:** Flags free webmail addresses (`@gmail.com`, `@yahoo.com`, `@outlook.com`, etc.) or missing company domains.
  - **Too High Salary / Stipend:** Flags unrealistic internship stipends, daily payout claims, and "earn lakhs from home" hype.
  - **Urgent Joining Pressure:** Flags artificial deadlines, "limited seats left", and immediate-joining pressure.
  - **Bonus Checks:** Detects "no interview / direct selection" and upfront Aadhaar/PAN/bank credential requests.
- **Clear Verdict & History**
  - Classifies offers as **Safe**, **Suspicious**, or **Fake** with a 0–100 risk score, matched snippets, positive signals, safety advice, and per-user scan history.

## Project Structure

```text
mini-project/
├── index.html             # Landing page
├── login.html             # Firebase Email/Password login page
├── register.html          # Firebase Email/Password registration page
├── dashboard.html         # Protected scam detector dashboard
├── css/
│   └── styles.css         # Responsive styling
└── js/
    ├── firebase-config.js # Firebase Web App config & local override helper
    ├── auth.js            # Firebase Auth wrapper & route protection
    ├── auth-pages.js      # Login/Register form handlers & setup modal
    ├── detector.js        # Rule-based scam detection engine
    └── dashboard.js       # Protected dashboard UI & scan history
```

## Setup & Running Locally

### 1. Configure Firebase Authentication
1. Go to the [Firebase Console](https://console.firebase.google.com/) and create (or select) a project.
2. Navigate to **Authentication → Sign-in method** and enable **Email/Password**.
3. Go to **Project Settings → Your Apps → Web App (`</>`)** and copy your `firebaseConfig`.
4. Either:
   - Paste your `firebaseConfig` values into `js/firebase-config.js`, **or**
   - Open `login.html` / `register.html` in the browser and click **"paste config here"** in the setup banner to save your config in `localStorage`.

### 2. Serve Over a Local HTTP Server
Because the app uses ES modules (`type="module"`), open it via a local web server rather than `file://`:

- **VS Code Live Server:** Right-click `index.html` → *Open with Live Server*
- **Node.js (if installed):** `npx serve .`
- **Python (if installed):** `python -m http.server 8000`
