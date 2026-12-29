// Firebase web config for the pharmacy app.
// Paste the values from: Firebase console → Project settings → Your apps → Web app → SDK setup.
// Use the SAME project as the management app ("السحابة مالتي") if you want one cloud account;
// pharmacy data is isolated by the ph_ collection prefix and firestore.rules.
// Leave this object empty to run in LOCAL mode (data stays in this browser only, for testing).
// This is a public web config (not a secret), but do not put service-account keys or server secrets here.
window.PH_FIREBASE_CONFIG = {
  // apiKey: "PASTE_FROM_FIREBASE_CONSOLE",
  // authDomain: "PASTE_PROJECT_ID.firebaseapp.com",
  // projectId: "PASTE_PROJECT_ID",
  // storageBucket: "PASTE_PROJECT_ID.firebasestorage.app",
  // messagingSenderId: "PASTE_SENDER_ID",
  // appId: "PASTE_APP_ID",
  // Web Push key pair (Project settings → Cloud Messaging → Web Push certificates). Needed only for notifications.
  // vapidKey: "PASTE_PUBLIC_VAPID_KEY"
};
