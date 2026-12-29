// Firebase web config for the pharmacy app.
// Uses the SAME project as the management app ("السحابة مالتي"); pharmacy data is isolated by the ph_ collection prefix and firestore.rules.
// This is a public web config (not a secret), but do not put service-account keys or server secrets here.
// Leave this object empty to run in LOCAL mode (data stays in this browser only, for testing).
window.PH_FIREBASE_CONFIG = {
  apiKey: "AIzaSyBNiFCa27T8CdmzEcRyCZ903z7FPLRtG_o",
  authDomain: "arto-hikmat-complex.firebaseapp.com",
  projectId: "arto-hikmat-complex",
  storageBucket: "arto-hikmat-complex.firebasestorage.app",
  messagingSenderId: "362065503238",
  appId: "1:362065503238:web:f9ef6aeecd94a003020f87"
  // vapidKey: "PASTE_PUBLIC_VAPID_KEY"   // add later for notifications
};
