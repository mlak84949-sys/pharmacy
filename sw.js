// Pharmacy app service worker: caches the app shell, network-first for the rest.
const C = "sheikhly-pharmacy-v3";
const SHELL = ["./", "./index.html", "./app.js", "./config.js", "./manifest.json", "./icon-192.png", "./icon-512.png", "./icon-maskable-512.png"];
self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(C).then((c) => c.addAll(SHELL)));
  self.skipWaiting();
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== C).map((k) => caches.delete(k)))));
  self.clients.claim();
});
self.addEventListener("fetch", (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin) return;
  const nav = e.request.mode === "navigate";
  e.respondWith(
    fetch(e.request, nav ? { cache: "no-cache" } : undefined)
      .then((r) => { if (r.ok) caches.open(C).then((c) => c.put(e.request, r.clone())); return r; })
      .catch(() => caches.match(e.request).then((r) => r || caches.match("./index.html")))
  );
});
// Push (FCM data message). The Cloud Function sends a data payload with title/body.
self.addEventListener("push", (e) => {
  let p = {};
  try { p = e.data ? e.data.json() : {}; } catch (_) { p = { body: e.data ? e.data.text() : "" }; }
  const d = p.data || p.notification || p;
  e.waitUntil(self.registration.showNotification(d.title || "الشيخلي", {
    body: d.body || "", icon: "icon-192.png", dir: "rtl", lang: "ar", tag: d.tag || "ph-low-stock", data: { url: "./" }
  }));
});
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: "window" }).then((cs) => (cs.length ? cs[0].focus() : self.clients.openWindow("./"))));
});
