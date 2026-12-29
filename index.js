// الشيخلي — Cloud Function: إشعار نفاد/نقص المواد
// يعمل عند كتابة مستند جديد أو تحديث في ph_low_stock/{id} وحالته "open" ولم يُرسل بعد.
// يرسل إشعار FCM (data message) إلى كل الأجهزة المسجّلة في ph_devices، ويحذف التوكنات المنتهية.
// يحتاج خطة Blaze (شرط Firebase للـ Functions). انشر من مجلد الصيدلية فقط:
//   firebase deploy --only functions:pharmacy
// (الـ codebase اسمه "pharmacy" في firebase.json حتى لا يتأثر كود المجمع داخل نفس المشروع.)

const { onDocumentWritten } = require("firebase-functions/v2/firestore");
const admin = require("firebase-admin");

admin.initializeApp();
const db = admin.firestore();
const REGION = "us-central1"; // غيّره إذا كان موقع قاعدة البيانات مختلف

exports.phLowStockPush = onDocumentWritten({ document: "ph_low_stock/{productId}", region: REGION }, async (event) => {
  const after = event.data && event.data.after.exists ? event.data.after.data() : null;
  if (!after || after.status !== "open") return;
  if (after.notifiedMs) return; // already sent once for this open alert

  // mark first, so a retry or a second write does not send twice
  await event.data.after.ref.update({ notifiedMs: Date.now() });

  const devices = await db.collection("ph_devices").get();
  const tokens = devices.docs.map((d) => d.data().token).filter(Boolean);
  if (!tokens.length) return;

  const name = String(after.name || "مادة");
  const qty = Number(after.qty) || 0;
  const title = qty <= 0 ? "🚨 نفدت المادة" : "⚠️ مادة ناقصة";
  const body = `${name} — الكمية الحالية: ${qty} شريط. افتح الجرد لإعادة التعبئة.`;

  // data-only payload: the service worker (sw.js, "push" handler) shows it with RTL text
  const res = await admin.messaging().sendEachForMulticast({
    tokens,
    data: { title, body, tag: "ph-low-" + event.params.productId },
    webpush: { headers: { Urgency: "high" }, fcmOptions: { link: "/" } }
  });

  // remove tokens that are no longer valid
  const dead = [];
  res.responses.forEach((r, i) => {
    if (!r.success && r.error && ["messaging/registration-token-not-registered", "messaging/invalid-registration-token"].includes(r.error.code)) dead.push(devices.docs[i].ref.delete());
  });
  await Promise.all(dead);
});
