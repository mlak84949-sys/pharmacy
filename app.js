/* الشيخلي — تطبيق إدارة الصيدلية (PWA، عربي RTL)
 * وضعان للتخزين:
 *  - سحابي: Firebase Auth + Firestore عند تعبئة window.PH_FIREBASE_CONFIG في config.js
 *  - محلي: بدون إعداد Firebase تُحفظ البيانات في هذا المتصفح فقط (للتجربة)
 * كل المجموعات السحابية تبدأ بـ ph_ (انظر firestore.rules).
 */

const CFG = window.PH_FIREBASE_CONFIG || {};
const CLOUD = !!(CFG.apiKey && CFG.projectId);
const APP_V = "1.0.0";
const FBU = "https://www.gstatic.com/firebasejs/10.12.2/";
const COL = {
  products: "ph_products", sales: "ph_sales", emps: "ph_employees", att: "ph_attendance",
  cash: "ph_cash", exp: "ph_expenses", set: "ph_settings", sec: "ph_secret",
  low: "ph_low_stock", dev: "ph_devices", counts: "ph_counts", audit: "ph_audit"
};
const LS_DB = "ph_local_db_v1", LS_AUTH = "ph_local_auth_v1", SS_SESS = "ph_session", LS_LAST = "ph_last_email";
const HID_SEC = 90;
const A = {}, I = {}, C = {};
const UNIT_AR = { strip: "شريط", packet: "باكيت", carton: "كارتونة" };
const TABS = [
  { k: "home", i: "🏠", t: "الرئيسية" },
  { k: "inv", i: "📦", t: "الجرد" },
  { k: "sell", i: "🧾", t: "البيع" },
  { k: "cash", i: "💵", t: "الصندوق" },
  { k: "att", i: "🕘", t: "الحضور" },
  { k: "staff", i: "👥", t: "الموظفين", own: 1 },
  { k: "settings", i: "⚙️", t: "الإعدادات", own: 1 },
  { k: "hidden", i: "🔒", t: "التقارير", hid: 1 }
];

/* ---------- helpers ---------- */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const num = (v) => { const x = parseFloat(String(v ?? "").replace(/,/g, "")); return Number.isFinite(x) ? x : 0; };
const sum = (arr, f) => arr.reduce((a, x) => a + (+f(x) || 0), 0);
const money = (v) => Math.round(num(v)).toLocaleString("en-US") + " د.ع";
const todayStr = (d = new Date()) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
const fmtDT = (ms) => new Date(ms).toLocaleString("ar-IQ", { dateStyle: "short", timeStyle: "short" });
const fmtT = (ms) => new Date(ms).toLocaleTimeString("ar-IQ", { hour: "2-digit", minute: "2-digit" });
const uid = () => (crypto.randomUUID ? crypto.randomUUID() : Date.now().toString(36) + Math.random().toString(36).slice(2, 10));
const clean = (o) => JSON.parse(JSON.stringify(o));
const byMsDesc = (a, b) => (b.ms || 0) - (a.ms || 0);
const hex = (buf) => [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h) => Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16)));
const newSalt = () => hex(crypto.getRandomValues(new Uint8Array(16)));
async function pbkdf2(text, saltHex) {
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(text), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: unhex(saltHex), iterations: 150000, hash: "SHA-256" }, k, 256);
  return hex(bits);
}

/* ---------- state ---------- */
const S = {
  email: "", role: "", access: {}, accessLoaded: false, settings: {}, security: null,
  products: [], sales: [], emps: [], att: [], cash: [], exp: [], low: [],
  tab: "home", sellEmp: null, attEmp: null, cart: [], sellQ: "", invQ: "", hidden: false
};
let authReady = false, setupMode = false, unsubs = [], watching = false, dataWatching = false, secWatching = false;
let prodReady = false, lowReady = false, fsAuth = null, FAU = null, FF = null, fdb = null, fbApp = null;

/* ---------- storage: Firestore or local ---------- */
function ldb() { try { return JSON.parse(localStorage.getItem(LS_DB) || "{}"); } catch (e) { return {}; } }
function lsave(o) { localStorage.setItem(LS_DB, JSON.stringify(o)); }
const lwatch = {};
function lrows(col) { const t = ldb()[col] || {}; return Object.entries(t).map(([id, v]) => ({ ...v, id })); }
function lemit(cols) { cols.forEach((c) => (lwatch[c] || []).slice().forEach((f) => f(lrows(c)))); }
window.addEventListener("storage", (e) => { if (e.key === LS_DB) lemit(Object.values(COL)); });

// الموظف (staff) ممنوع من تعديل هذه المجموعات، حتى لو استُدعيت الدالة من الواجهة
const OWNER_ONLY = [COL.products, COL.emps, COL.cash, COL.exp, COL.set, COL.sec, COL.dev];
function guardWrite(col, data) {
  if (S.role === "owner") return;
  if (col === COL.products && data && Object.keys(data).every((k) => k === "qty" || k === "ms" || k === "hid")) return;
  if (col === COL.low || col === COL.att || col === COL.sales || col === COL.dev) return;
  if (col === COL.audit) return;
  if (OWNER_ONLY.includes(col) || (col === COL.products)) throw new Error("ROLE:owner-only");
}
const DB = {
  watch(col, cb) {
    if (CLOUD) {
      return FF.onSnapshot(FF.collection(fdb, col), (s) => cb(s.docs.map((d) => ({ ...d.data(), id: d.id }))),
        (e) => toast("خطأ بقراءة البيانات: " + (e.code || e.message)));
    }
    const list = (lwatch[col] ||= []);
    list.push(cb); cb(lrows(col));
    return () => { const i = list.indexOf(cb); if (i >= 0) list.splice(i, 1); };
  },
  async put(col, id, data, system = false) {
    if (!system) guardWrite(col, data);
    if (CLOUD) return FF.setDoc(FF.doc(fdb, col, id), clean(data), { merge: true });
    const o = ldb(); o[col] = o[col] || {};
    o[col][id] = { ...(o[col][id] || {}), ...clean(data) };
    lsave(o); lemit([col]);
  },
  async del(col, id) {
    if (S.role !== "owner") throw new Error("ROLE:owner-only");
    if (CLOUD) return FF.deleteDoc(FF.doc(fdb, col, id));
    const o = ldb(); if (o[col]) delete o[col][id]; lsave(o); lemit([col]);
  },
  // Sale + stock change in one atomic step. deltas: [{id, strips}] (negative = sold)
  async commitSale(sale, deltas) {
    const short = (name) => new Error("NOSTOCK:" + name);
    if (CLOUD) {
      await FF.runTransaction(fdb, async (tx) => {
        const refs = deltas.map((d) => FF.doc(fdb, COL.products, d.id));
        const snaps = [];
        for (const r of refs) snaps.push(await tx.get(r));
        const next = deltas.map((d, i) => {
          const pr = snaps[i].data();
          if (!pr) throw new Error("NOTFOUND");
          const q = num(pr.qty) + d.strips;
          if (q < 0) throw short(pr.name);
          return q;
        });
        deltas.forEach((d, i) => tx.update(refs[i], { qty: next[i], ms: Date.now() }));
        tx.set(FF.doc(fdb, COL.sales, sale.id), clean(sale));
      });
      return;
    }
    const o = ldb(); o[COL.products] = o[COL.products] || {}; o[COL.sales] = o[COL.sales] || {};
    const next = deltas.map((d) => {
      const pr = o[COL.products][d.id];
      if (!pr) throw new Error("NOTFOUND");
      const q = num(pr.qty) + d.strips;
      if (q < 0) throw short(pr.name);
      return q;
    });
    deltas.forEach((d, i) => { o[COL.products][d.id] = { ...o[COL.products][d.id], qty: next[i], ms: Date.now() }; });
    o[COL.sales][sale.id] = clean(sale);
    lsave(o); lemit([COL.products, COL.sales]);
  }
};

/* ---------- سجل التعديلات + تنبيهات المخزون والانتهاء + تصدير CSV ---------- */
function audit(action, details = {}) {
  try {
    DB.put(COL.audit, uid(), { action, by: S.email || "", byRole: S.role || "", ms: Date.now(), ...details }).catch(() => {});
  } catch (e) { /* السجل لا يوقف العملية */ }
}
function expiringList() {
  const in30 = todayStr(new Date(Date.now() + 30 * 864e5));
  return visProducts().filter((p) => p.expiry && p.expiry <= in30).sort((a, b) => String(a.expiry).localeCompare(String(b.expiry)));
}
function expiryBox() {
  const exp = expiringList();
  if (!exp.length) return "";
  const today = todayStr(), expired = exp.filter((p) => p.expiry < today).length;
  return `<div class="box"><h2>⏳ قريبة من الانتهاء (${exp.length})</h2><p class="muted">منتهية: ${expired} · تنتهي خلال 30 يوم: ${exp.length - expired}</p>${exp.slice(0, 25).map((p) => `<div class="row" style="justify-content:space-between;padding:4px 0"><span>${esc(p.name)}</span><span class="tag low">${p.expiry < today ? "منتهية" : "تنتهي"}: ${esc(p.expiry)}</span></div>`).join("")}</div>`;
}
A.lowWa = () => {
  const low = visProducts().filter(isLow), exp = expiringList();
  const parts = [
    low.length ? `⚠️ مواد ناقصة (${low.length}):\n` + low.map((p) => `- ${p.name}: ${fmtQty(p, p.qty)}`).join("\n") : "",
    exp.length ? `⏳ قريبة من الانتهاء أو منتهية (${exp.length}):\n` + exp.map((p) => `- ${p.name}: ${p.expiry}`).join("\n") : ""
  ].filter(Boolean);
  if (!parts.length) return toast("ما فيه نواقص ولا انتهاءات");
  const st = S.settings || {};
  const msg = `📦 ${st.name || "الصيدلية"}\n` + parts.join("\n\n");
  const ph = String(st.phone || "").replace(/\D/g, "").replace(/^0/, "");
  const url = ph ? `https://wa.me/964${ph}?text=${encodeURIComponent(msg)}` : `https://wa.me/?text=${encodeURIComponent(msg)}`;
  window.open(url, "_blank", "noopener");
};
function csvDownload(name, rows) {
  const cell = (v) => { const s = String(v ?? ""); return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  const text = "\uFEFF" + rows.map((r) => r.map(cell).join(",")).join("\r\n");
  const url = URL.createObjectURL(new Blob([text], { type: "text/csv;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
A.repCsv = () => {
  if (!lastRep) return toast("افتح التقرير أولاً");
  csvDownload(`report-${lastRep.start}-${lastRep.end}.csv`, lastRep.rows);
};
A.invCsv = () => {
  const rows = [["المادة", "الباركود", "سعر الشريط", "سعر الباكيت", "سعر الكارتونة", "الكمية (شرائط)", "الكمية بالمخزن", "حد التنبيه (شرائط)", "تاريخ الانتهاء"]];
  visProducts().slice().sort((a, b) => String(a.name || "").localeCompare(String(b.name || ""), "ar"))
    .forEach((p) => rows.push([p.name, p.barcode || "", p.priceStrip, p.pricePacket, p.priceCarton, num(p.qty), fmtQty(p, p.qty), num(p.minQty), p.expiry || ""]));
  csvDownload(`inventory-${todayStr()}.csv`, rows);
};

/* ---------- auth ---------- */
const localAuth = () => { try { return JSON.parse(localStorage.getItem(LS_AUTH) || "{}"); } catch (e) { return {}; } };
const localAccounts = () => localAuth().accounts || {};

async function initCloud() {
  const [app, fa, ff] = await Promise.all([import(FBU + "firebase-app.js"), import(FBU + "firebase-auth.js"), import(FBU + "firebase-firestore.js")]);
  FAU = fa; FF = ff;
  const appI = fbApp = app.initializeApp({ apiKey: CFG.apiKey, authDomain: CFG.authDomain, projectId: CFG.projectId, storageBucket: CFG.storageBucket, messagingSenderId: CFG.messagingSenderId, appId: CFG.appId });
  fsAuth = fa.getAuth(appI);
  try {
    fdb = ff.initializeFirestore(appI, { localCache: ff.persistentLocalCache({ tabManager: ff.persistentMultipleTabManager() }) });
  } catch (e) { fdb = ff.getFirestore(appI); }
  fa.onAuthStateChanged(fsAuth, (u) => onSession(u && u.email ? u.email.toLowerCase() : ""));
}

async function signIn(email, pw) {
  if (CLOUD) return FAU.signInWithEmailAndPassword(fsAuth, email, pw);
  const acc = localAccounts()[email];
  if (!acc) throw new Error("local/no-account");
  if ((await pbkdf2(pw, acc.salt)) !== acc.hash) throw new Error("local/bad-pass");
  sessionStorage.setItem(SS_SESS, email);
  onSession(email);
}

async function localSetupOwner(email, pw) {
  const salt = newSalt();
  const a = localAuth(); a.accounts = { ...(a.accounts || {}), [email]: { salt, hash: await pbkdf2(pw, salt) } };
  localStorage.setItem(LS_AUTH, JSON.stringify(a));
  await DB.put(COL.set, "access", { owner: email, staff: [] }, true); // first-run setup, before any role exists
  sessionStorage.setItem(SS_SESS, email);
  onSession(email);
}

async function signOutNow() {
  localStorage.setItem(LS_LAST, S.email || "");
  if (CLOUD) return FAU.signOut(fsAuth);
  sessionStorage.removeItem(SS_SESS);
  onSession("");
}

function onSession(email) {
  authReady = true;
  S.email = email;
  if (!email) {
    unsubs.forEach((f) => f()); unsubs = [];
    watching = dataWatching = secWatching = false; prodReady = lowReady = false;
    Object.assign(S, { role: "", access: {}, accessLoaded: false, sellEmp: null, attEmp: null, cart: [], hidden: false, tab: "home" });
  } else if (!watching) startWatch();
  if (email && !lockChecked) { lockChecked = true; setTimeout(lockMaybe, 0); }
  route();
}

/* ---------- data watchers ---------- */
function startWatch() {
  watching = true;
  unsubs.push(DB.watch(COL.set, (rows) => {
    S.settings = rows.find((r) => r.id === "pharmacy") || {};
    S.access = rows.find((r) => r.id === "access") || {};
    S.accessLoaded = true;
    onRole();
  }));
}

function onRole() {
  const me = (S.email || "").toLowerCase();
  const owner = String(S.access.owner || "").toLowerCase();
  const staff = (S.access.staff || []).map((x) => String(x).toLowerCase());
  const managers = (S.access.managers || []).map((x) => String(x).toLowerCase());
  S.isMgr = !!me && managers.includes(me) && me !== owner;
  S.role = !me ? "" : me === owner ? "owner" : S.isMgr ? "owner" : staff.includes(me) ? "staff" : "none";
  if ((S.role === "owner" || S.role === "staff") && !secWatching) {
    secWatching = true;
    unsubs.push(DB.watch(COL.sec, (rows) => { S.security = rows.find((r) => r.id === "security") || null; }));
  }
  if ((S.role === "owner" || S.role === "staff") && !dataWatching) {
    dataWatching = true;
    const w = (col, key, sortFn) => unsubs.push(DB.watch(col, (rows) => { S[key] = sortFn ? rows.sort(sortFn) : rows; if (key === "products") prodReady = true; if (key === "low") lowReady = true; syncLow(); scheduleRender(); }));
    w(COL.products, "products", (a, b) => String(a.name || "").localeCompare(String(b.name || ""), "ar"));
    w(COL.sales, "sales");
    w(COL.emps, "emps", (a, b) => String(a.name || "").localeCompare(String(b.name || ""), "ar"));
    w(COL.att, "att");
    w(COL.cash, "cash");
    w(COL.exp, "exp");
    w(COL.low, "low");
    w(COL.counts, "counts", (a, b) => String(b.date || "").localeCompare(String(a.date || "")));
  }
  route();
}

const isLow = (p) => {
  const q = num(p.qty), m = num(p.minQty);
  return (q <= 0 && p.stockedOnce) || (m > 0 && q <= m);
};

// Opens/closes "low stock" records. A new open record is what the Cloud Function pushes.
function syncLow() {
  if (!dataWatching || (S.role !== "owner" && S.role !== "staff") || !prodReady || !lowReady) return;
  const open = new Set(S.low.filter((x) => x.status === "open").map((x) => x.id));
  for (const p of S.products) {
    const l = isLow(p);
    if (l && !open.has(p.id)) {
      open.add(p.id);
      DB.put(COL.low, p.id, { name: p.name, qty: num(p.qty), minQty: num(p.minQty), status: "open", notifiedMs: 0, ms: Date.now() });
      showLocalNote("⚠️ مادة ناقصة", `${p.name}: ${fmtQty(p, p.qty)}`);
    } else if (!l && open.has(p.id)) {
      open.delete(p.id);
      DB.put(COL.low, p.id, { status: "closed", ms: Date.now() });
    }
  }
}

function showLocalNote(title, body) {
  toast("⚠️ " + title + " — " + body, 5000);
  try {
    if ("Notification" in window && Notification.permission === "granted") {
      const opts = { body, icon: "icon-192.png", tag: "ph-low-" + title, dir: "rtl", lang: "ar" };
      if (navigator.serviceWorker && navigator.serviceWorker.ready) {
        navigator.serviceWorker.ready.then((r) => r.showNotification(title, opts)).catch(() => {});
      } else new Notification(title, opts);
    }
  } catch (e) { /* notifications optional */ }
}

/* ---------- product math ---------- */
function unitInfo(p, unit) {
  const ps = Math.max(1, num(p.perPacket) || 1), pc = Math.max(1, num(p.perCarton) || 1);
  const strips = unit === "strip" ? 1 : unit === "packet" ? ps : ps * pc;
  const pS = num(p.priceStrip), pP = num(p.pricePacket) || pS * ps, pC = num(p.priceCarton) || pP * pc;
  const price = unit === "strip" ? pS : unit === "packet" ? pP : pC;
  const cost = (num(p.costCarton) / (ps * pc)) * strips;
  return { strips, price, cost };
}
function fmtQty(p, strips) {
  const ps = Math.max(1, num(p.perPacket) || 1), pc = Math.max(1, num(p.perCarton) || 1), per = ps * pc;
  let s = Math.round(num(strips));
  const neg = s < 0; s = Math.abs(s);
  const c = Math.floor(s / per); s -= c * per;
  const k = Math.floor(s / ps); s -= k * ps;
  const parts = [c ? `${c} كارتونة` : "", k ? `${k} باكيت` : "", (s || (!c && !k)) ? `${s} شريط` : ""].filter(Boolean);
  return (neg ? "−" : "") + parts.join(" + ");
}
const visProducts = () => S.products.filter((p) => !p.hid);
const findProduct = (code) => (code.startsWith("PHM:") ? visProducts().find((p) => p.id === code.slice(4)) : visProducts().find((p) => p.barcode && p.barcode === code));
const empFromCode = (code) => (code.startsWith("PHE:") ? S.emps.find((e) => e.id === code.slice(4)) : null);
const salesOn = (day) => S.sales.filter((s) => s.date === day);
const attOn = (day) => S.att.filter((a) => a.date === day);
const expOn = (day) => S.exp.filter((e) => e.date === day);

/* ---------- rendering ---------- */
let renderQueued = false;
function scheduleRender() { if (renderQueued) return; renderQueued = true; requestAnimationFrame(() => { renderQueued = false; renderAll(); }); }

function show(id, on) { $("#" + id).classList.toggle("hide", !on); }

function route() {
  const logged = !!S.email;
  if (!authReady) { show("login", false); show("app", false); return; }
  show("login", !logged);
  show("app", logged);
  if (!logged) return showLogin();
  renderAll();
}

function showLogin() {
  const needSetup = !CLOUD && Object.keys(localAccounts()).length === 0;
  setupMode = needSetup;
  $("#ltitle").textContent = needSetup ? "إنشاء حساب المالك" : "الشيخلي";
  $("#lsub").textContent = needSetup ? "أول مرة: أنشئ حساب مالك الصيدلية (يُحفظ على هذا الجهاز)" : "سجّل دخولك";
  $("#lpass2").classList.toggle("hide", !needSetup);
  $("#lbtn").textContent = needSetup ? "إنشاء الحساب" : "دخول";
  $("#lforgot").classList.toggle("hide", needSetup || !CLOUD);
  $("#lpass").autocomplete = needSetup ? "new-password" : "current-password";
  $("#lemail").value = $("#lemail").value || localStorage.getItem(LS_LAST) || "";
  $("#lerr").textContent = CLOUD ? "" : "وضع محلي: البيانات على هذا الجهاز فقط (لم تُعبّأ إعدادات Firebase).";
}

function renderAll() {
  if (!S.email || !authReady) return;
  $("#who").textContent = S.role === "owner" ? (S.isMgr ? "المدير" : "المالك") : S.role === "staff" ? "موظف" : "";
  $("#ver").textContent = APP_V;
  const hl = $("#hlogo");
  const src = S.role === "owner" && S.settings.ownerPhoto ? S.settings.ownerPhoto : "icon-192.png";
  if (hl.getAttribute("src") !== src) hl.setAttribute("src", src);
  if (!S.accessLoaded) return setView(`<div class="empty">جاري تحميل البيانات…</div>`);
  if (S.role !== "owner" && S.role !== "staff") {
    return setView(`<div class="box"><h2>ما عندك صلاحية</h2><p>الحساب (${esc(S.email)}) غير مضاف لهذه الصيدلية، أو لم يتم إعداد الصيدلية بعد (ph_settings/access).</p><div class="acts" style="justify-content:flex-start"><button class="btn sec" data-a="logout">تسجيل الخروج</button></div></div>`);
  }
  const allowed = tabsFor();
  if (!allowed.some((t) => t.k === S.tab)) S.tab = "home";
  const lowN = visProducts().filter(isLow).length;
  $("#nav").innerHTML = allowed.map((t) => `<button type="button" data-a="go" data-t="${t.k}" class="${S.tab === t.k ? "on" : ""}">${t.i} ${t.t}${t.k === "inv" && lowN ? ` (${lowN})` : ""}</button>`).join("");
  const keep = keepVals();
  const views = { home: viewHome, inv: viewInv, sell: viewSell, cash: viewCash, att: viewAtt, staff: viewStaff, settings: viewSettings, hidden: viewHidden };
  setView(views[S.tab]());
  restoreVals(keep);
  afterRender();
}

function tabsFor() {
  return TABS.filter((t) => (!t.own || S.role === "owner") && (!t.hid || S.hidden));
}
function setView(html) { $("#view").innerHTML = html; }
function keepVals() {
  const m = {};
  $$("#view input[id], #view textarea[id], #view select[id]").forEach((el) => { if (el.type !== "file") m[el.id] = { v: el.value, c: el.type === "checkbox" ? el.checked : undefined }; });
  return { tab: S.tab, m };
}
function restoreVals(k) {
  if (!k || k.tab !== S.tab) return;
  Object.entries(k.m).forEach(([id, x]) => { const el = document.getElementById(id); if (el && el.type !== "file" && document.activeElement !== el) el.value = x.v; });
}

function afterRender() {
  if (S.tab === "inv") paintInv();
  if (S.tab === "sell") { paintSellRes(); paintBill(); paintTodaySales(); }
  if (S.tab === "settings") initSigPad();
  if (S.tab === "hidden") { paintHidden(); paintWeek(); }
}

function photoHtml(e, cls = "") {
  return e && e.photo ? `<img class="${cls}" src="${esc(e.photo)}" alt="">` : `<span class="ph ${cls}">👤</span>`;
}
const val = (id) => (document.getElementById(id) ? document.getElementById(id).value : "");

function salesTable(list, withPrint = true) {
  if (!list.length) return `<p class="empty">ماكو فواتير</p>`;
  return `<div style="overflow-x:auto"><table><thead><tr><th>الوقت</th><th>الموظف</th><th>المجموع</th><th>الأصناف</th>${withPrint ? "<th></th>" : ""}</tr></thead><tbody>${list.map((s) => `<tr><td class="n">${esc(fmtDT(s.ms))}</td><td>${esc(s.empName)}</td><td class="n"><b>${money(s.total)}</b></td><td>${s.items.length}</td>${withPrint ? `<td><button class="btn sec sm" data-a="receiptPrint" data-id="${esc(s.id)}">🖨️ الوصل</button></td>` : ""}</tr>`).join("")}</tbody></table></div>`;
}

function viewHome() {
  const day = todayStr();
  const sd = salesOn(day);
  const low = S.products.filter(isLow);
  const present = new Set(attOn(day).filter((a) => a.type === "in").map((a) => a.empId));
  const hint = !CLOUD ? `<div class="box"><b>وضع محلي:</b> البيانات محفوظة على هذا الجهاز فقط. لتفعيل السحابة عبّئ <code>config.js</code> (انظر README-AR.md).</div>` : "";
  return `${hint}<div class="cards">
    <div class="card in"><span>مبيعات اليوم</span><b>${money(sum(sd, (s) => s.total))}</b></div>
    <div class="card"><span>عدد الفواتير</span><b>${sd.length}</b></div>
    <div class="card ${low.length ? "debt" : ""}"><span>مواد نفدت أو قاربت الحد</span><b>${low.length}</b></div>
    <div class="card"><span>موظفون سجّلوا حضور اليوم</span><b>${present.size}</b></div>
  </div>
  ${low.length ? `<div class="box"><h2>⚠️ تنبيه المخزون (${low.length})</h2><div class="acts" style="justify-content:flex-start"><button class="btn sec" data-a="lowWa" type="button">📲 أرسل النواقص والانتهاءات على واتساب</button></div>${low.slice(0, 25).map((p) => `<div class="row" style="justify-content:space-between;padding:4px 0"><span>${esc(p.name)}</span><span class="tag low">${esc(fmtQty(p, p.qty))}</span></div>`).join("")}<div class="acts"><button class="btn sec" data-a="go" data-t="inv">افتح الجرد</button></div></div>` : ""}
  ${expiryBox()}
  <div class="box"><h2>آخر الفواتير</h2>${salesTable(S.sales.slice().sort(byMsDesc).slice(0, 8))}</div>`;
}

function viewInv() {
  const owner = S.role === "owner";
  return `${cntStatusHtml()}<div class="bar">
    <button class="btn sec" data-a="cntStart" type="button">🧮 جرد جديد</button>
    <button class="btn sec" data-a="invCsv" type="button">⬇️ تصدير الجرد (Excel)</button>
    <label style="flex:1 1 220px">بحث بالاسم أو الباركود<input id="invQ" type="search" data-i="invQ" value="${esc(S.invQ)}" placeholder="اكتب اسم المادة" autocomplete="off"></label>
    <button class="btn sec" data-a="scanInv" type="button">📷 امسح الباركود / QR</button>
    ${owner ? `<button class="btn" data-a="prodNew" type="button">➕ مادة جديدة</button><button class="btn sec" data-a="labelsAll" type="button">🖨️ طباعة ملصقات QR</button>` : ""}
  </div>
  <p class="muted">الكمية تُحفظ بالشرائط. الكارتونة = عدد الباكيتات × عدد الشرائط في الباكيت. الأسعار لكل وحدة (شريط / باكيت / كارتونة).</p>
  <div class="box" style="padding:0"><div style="overflow-x:auto"><table><thead><tr><th>المادة</th><th>الكمية</th><th>سعر الشريط</th><th>سعر الباكيت</th><th>سعر الكارتونة</th><th>الربح / شريط</th><th>الحالة</th></tr></thead><tbody id="invRows"></tbody></table></div></div>`;
}
function paintInv() {
  const el = $("#invRows");
  if (!el) return;
  const q = S.invQ.trim().toLowerCase();
  const rows = visProducts().filter((p) => !q || String(p.name || "").toLowerCase().includes(q) || String(p.barcode || "").includes(q));
  if (!rows.length) { el.innerHTML = `<tr><td colspan="7" class="empty">ماكو مواد. ${S.role === "owner" ? "أضف مادة من زر «مادة جديدة» أو امسح QR المصنع." : ""}</td></tr>`; return; }
  el.innerHTML = rows.map((p) => {
    const s = unitInfo(p, "strip"), pk = unitInfo(p, "packet"), c = unitInfo(p, "carton");
    const margin = s.price - s.cost;
    const low = isLow(p);
    return `<tr class="click ${low ? "low" : ""}" data-a="prodOpen" data-id="${esc(p.id)}">
      <td><b>${esc(p.name)}</b><br><small class="muted" dir="ltr">${esc(p.barcode || "")}</small></td>
      <td class="n">${esc(fmtQty(p, p.qty))}</td>
      <td class="n">${money(s.price)}</td><td class="n">${money(pk.price)}</td><td class="n">${money(c.price)}</td>
      <td class="n">${money(margin)}</td>
      <td>${low ? `<span class="tag low">${num(p.qty) <= 0 ? "نفد" : "ناقص"}</span>` : num(p.qty) <= 0 ? `<span class="tag">بدون مخزون</span>` : `<span class="tag ok">متوفر</span>`}</td></tr>`;
  }).join("");
}

function viewSell() {
  const e = S.sellEmp ? S.emps.find((x) => x.id === S.sellEmp) : null;
  return `<div class="grid2">
    <div class="box"><h2>👤 الموظف البائع</h2>
      ${e ? `<div class="emp">${photoHtml(e)}<div><b>${esc(e.name)}</b><small class="muted" style="display:block">${esc(e.job || "")}</small></div></div>`
        : `<p class="muted">امسح بادج الموظف بالكاميرا. ما تحتاج تكتب اسمه.</p>`}
      <div class="acts" style="justify-content:flex-start">
        <button class="btn" data-a="scanEmp" type="button">📷 امسح بادج الموظف</button>
        ${e ? `<button class="btn sec" data-a="empClear" type="button">تغيير / إلغاء</button>` : ""}
      </div>
      ${!S.emps.length ? `<p class="muted">ماكو موظفين مسجّلين بعد. المالك يضيفهم من تبويب الموظفين.</p>` : ""}
    </div>
    <div class="box"><h2>🔍 ابحث عن علاج أو امسح الباركود</h2>
      <div class="row"><input id="sellQ" type="search" data-i="sellQ" value="${esc(S.sellQ)}" placeholder="اسم العلاج أو الباركود" autocomplete="off" style="flex:1 1 180px"><button class="btn sec" data-a="scanSell" type="button">📷</button></div>
      <div id="sellRes" class="search-res"></div>
    </div>
  </div>
  <div class="box"><h2>🧾 الفاتورة</h2><div id="bill"></div></div>
  <div class="box"><h2>مبيعات اليوم</h2><div id="todaySales"></div></div>`;
}
function paintSellRes() {
  const el = $("#sellRes");
  if (!el) return;
  const q = S.sellQ.trim().toLowerCase();
  if (q.length < 1) { el.innerHTML = `<p class="muted">اكتب حرفاً أو أكثر.</p>`; return; }
  const list = visProducts().filter((p) => String(p.name || "").toLowerCase().includes(q) || String(p.barcode || "").includes(q)).slice(0, 15);
  if (!list.length) { el.innerHTML = `<p class="muted">ماكو نتائج.</p>`; return; }
  el.innerHTML = list.map((p) => {
    const btn = (u) => { const info = unitInfo(p, u); const disabled = info.price <= 0 || num(p.qty) < info.strips; return `<button class="btn sm ${u === "strip" ? "sec" : ""}" data-a="sellAdd" data-id="${esc(p.id)}" data-unit="${u}" ${disabled ? "disabled" : ""}>+ ${UNIT_AR[u]} · ${money(info.price)}</button>`; };
    return `<div class="it"><div><b>${esc(p.name)}</b><br><small>المتوفر: ${esc(fmtQty(p, p.qty))}</small></div><div class="row">${btn("strip")}${btn("packet")}${btn("carton")}</div></div>`;
  }).join("");
}
function paintBill() {
  const el = $("#bill");
  if (!el) return;
  if (!S.cart.length) { el.innerHTML = `<p class="empty">الفاتورة فاضية</p>`; return; }
  let tot = 0;
  const rows = S.cart.map((l, i) => {
    const p = S.products.find((x) => x.id === l.pid);
    if (!p) return "";
    const u = unitInfo(p, l.unit), line = u.price * l.qty; tot += line;
    return `<tr><td><b>${esc(p.name)}</b><br><small class="muted">${UNIT_AR[l.unit]} · ${money(u.price)}</small></td>
      <td class="n"><button class="qbtn" type="button" data-a="cartQty" data-idx="${i}" data-d="-1">−</button> ${l.qty} <button class="qbtn" type="button" data-a="cartQty" data-idx="${i}" data-d="1">+</button></td>
      <td class="n">${money(line)}</td><td><button class="btn red sm" type="button" data-a="cartDel" data-idx="${i}">حذف</button></td></tr>`;
  }).join("");
  el.innerHTML = `<div style="overflow-x:auto"><table><thead><tr><th>العلاج</th><th>الكمية</th><th>المجموع</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
    <div class="bill-total">المجموع: ${money(tot)}</div>
    <div class="acts" style="justify-content:flex-start"><button class="btn grn" type="button" data-a="saveSale" ${!S.sellEmp ? "disabled" : ""}>💾 حفظ الفاتورة وطباعة الوصل</button><button class="btn red" type="button" data-a="cartClear">إفراغ الفاتورة</button></div>
    ${!S.sellEmp ? `<p class="muted">امسح بادج الموظف قبل حفظ الفاتورة.</p>` : ""}`;
}
function paintTodaySales() {
  const el = $("#todaySales");
  if (el) el.innerHTML = salesTable(salesOn(todayStr()).slice().sort(byMsDesc));
}

function cashNumbers(day) {
  const c = S.cash.find((x) => x.id === day) || {};
  const sales = sum(salesOn(day), (s) => s.total);
  const out = sum(expOn(day), (e) => e.amount);
  const opening = num(c.opening);
  return { c, sales, out, opening, expected: opening + sales - out };
}
function viewCash() {
  const day = todayStr();
  const n = cashNumbers(day);
  const closed = !!n.c.closed;
  const own = S.role === "owner";
  const past = S.cash.filter((x) => x.closed && x.id !== day).sort((a, b) => (b.id > a.id ? 1 : -1)).slice(0, 30);
  return `<div class="cards">
    <div class="card"><span>المبلغ الافتتاحي</span><b>${money(n.opening)}</b></div>
    <div class="card in"><span>المبيعات (اليوم)</span><b>${money(n.sales)}</b></div>
    <div class="card out"><span>المصروفات</span><b>${money(n.out)}</b></div>
    <div class="card"><span>المفروض بالصندوق</span><b>${money(n.expected)}</b></div>
  </div>
  <div class="grid2">
    <div class="box"><h2>المبلغ الافتتاحي (${esc(day)})</h2>
      <div class="row"><input id="cOpen" type="number" inputmode="numeric" dir="ltr" value="${n.c.opening ?? ""}" ${closed || !own ? "disabled" : ""} placeholder="0"><button class="btn sec" data-a="cashOpen" type="button" ${closed || !own ? "disabled" : ""}>حفظ</button></div>
      <h2 style="margin-top:14px">المصروفات اليوم</h2>
      ${expOn(day).length ? `<div style="overflow-x:auto"><table><tbody>${expOn(day).map((e) => `<tr><td>${esc(e.reason)}</td><td class="n">${money(e.amount)}</td><td>${S.role === "owner" ? `<button class="btn red sm" data-a="expDel" data-id="${esc(e.id)}">حذف</button>` : ""}</td></tr>`).join("")}</tbody></table></div>` : `<p class="muted">ماكو مصروفات اليوم.</p>`}
      <div class="acts" style="justify-content:flex-start"><button class="btn sec" data-a="expNew" type="button" ${closed || !own ? "disabled" : ""}>➕ مصروف</button></div>
    </div>
    <div class="box"><h2>تسكير الصندوق</h2>
      ${!own && !closed ? `<p class="muted">تسكير الصندوق يقوم به المالك. الموظف يعرض المبيعات فقط.</p>` : closed ? `<p>الصندوق مسكّر ✔ — المعدود: <b>${money(n.c.counted)}</b> · الفرق: <b>${n.c.diff ? money(n.c.diff) : "مطابق"}</b></p>
        <p class="muted">سكّره: ${esc(n.c.by || "")} · ${esc(fmtDT(n.c.ms))}</p>
        <div class="acts" style="justify-content:flex-start"><button class="btn sec" data-a="cashPrint" data-id="${esc(day)}" type="button">🖨️ طباعة التسكير</button></div>`
        : `<label>المبلغ المعدود فعلياً بالصندوق<input id="cCounted" type="number" inputmode="numeric" dir="ltr" placeholder="0"></label>
        <label style="margin-top:8px">ملاحظة (اختياري)<input id="cNote" placeholder="مثال: فرق بسيط بالفكّة"></label>
        <div class="acts" style="justify-content:flex-start"><button class="btn grn" data-a="cashClose" type="button">🔒 تسكير الصندوق</button></div>
        <p class="muted">التسكير يحفظ المبيعات والمصروفات والمفروض والمعدود والفرق. الصندوق يُفترض نقدي بالكامل.</p>`}
    </div>
  </div>
  <div class="box"><h2>التسكيرات السابقة</h2>${past.length ? `<div style="overflow-x:auto"><table><thead><tr><th>اليوم</th><th>المبيعات</th><th>المعدود</th><th>الفرق</th><th></th></tr></thead><tbody>${past.map((x) => `<tr><td>${esc(x.id)}</td><td class="n">${money(x.inc)}</td><td class="n">${money(x.counted)}</td><td class="n">${x.diff ? money(x.diff) : "مطابق"}</td><td><button class="btn sec sm" data-a="cashPrint" data-id="${esc(x.id)}" type="button">🖨️</button></td></tr>`).join("")}</tbody></table></div>` : `<p class="muted">ماكو تسكيرات سابقة.</p>`}</div>`;
}

function viewAtt() {
  const day = todayStr();
  const e = S.attEmp ? S.emps.find((x) => x.id === S.attEmp) : null;
  const st = S.settings;
  const geoOk = num(st.lat) !== 0 || num(st.lng) !== 0;
  const list = attOn(day).slice().sort((a, b) => b.ms - a.ms);
  return `<div class="box"><h2>🕘 تسجيل الحضور والانصراف</h2>
    ${!geoOk ? `<p style="color:var(--warn)">⚠️ لم يتم تحديد موقع الصيدلية بعد. المالك يحدّده من الإعدادات.</p>` : ""}
    ${e ? `<div class="emp">${photoHtml(e)}<div><b>${esc(e.name)}</b><small class="muted" style="display:block">${esc(e.job || "")}</small></div></div>` : `<p class="muted">امسح بادج الموظف أولاً.</p>`}
    <div class="acts" style="justify-content:flex-start">
      <button class="btn" data-a="scanAtt" type="button">📷 امسح بادج الموظف</button>
      <button class="btn grn" data-a="attMark" data-type="in" type="button" ${e ? "" : "disabled"}>✅ حضور</button>
      <button class="btn red" data-a="attMark" data-type="out" type="button" ${e ? "" : "disabled"}>🚪 انصراف</button>
    </div>
    <p class="muted">التسجيل يتم فقط إذا كان جهازك داخل نطاق <b>${esc(st.radius || 150)} متر</b> من الصيدلية (بالموقع الجغرافي، وليس بصمة).</p></div>
  <div class="box"><h2>سجل اليوم</h2>${list.length ? `<div style="overflow-x:auto"><table><thead><tr><th>الوقت</th><th>الموظف</th><th>النوع</th><th>المسافة</th></tr></thead><tbody>${list.map((a) => `<tr><td class="n">${fmtT(a.ms)}</td><td>${esc(a.empName)}</td><td><span class="tag ${a.type === "in" ? "ok" : "low"}">${a.type === "in" ? "حضور" : "انصراف"}</span></td><td class="n">${esc(a.dist)} م</td></tr>`).join("")}</tbody></table></div>` : `<p class="empty">ماكو تسجيلات اليوم</p>`}</div>`;
}

function viewStaff() {
  return `<div class="bar"><button class="btn" data-a="empNew" type="button">➕ موظف جديد</button>
    <button class="btn sec" data-a="badgeAll" type="button">🪪 طباعة كل البادجات</button></div>
    ${S.emps.length ? `<div class="grid2">${S.emps.map((e) => `<div class="box"><div class="emp">${photoHtml(e)}<div style="flex:1"><b>${esc(e.name)}</b><small class="muted" style="display:block">${esc(e.job || "")} ${e.phone ? "· " + esc(e.phone) : ""}</small></div></div>
      <div class="row" style="margin-top:8px"><button class="btn sec sm" data-a="empEdit" data-id="${esc(e.id)}" type="button">✏️ تعديل</button><button class="btn sec sm" data-a="badgePrint" data-id="${esc(e.id)}" type="button">🪪 طباعة البادج</button><span class="tag">${esc(e.id.slice(0, 8))}</span></div></div>`).join("")}</div>` : `<p class="empty">ماكو موظفين بعد.</p>`}`;
}

function viewSettings() {
  const st = S.settings, acc = S.access;
  const local = !CLOUD;
  return `<div class="grid2">
  <div class="box"><h2>🏥 معلومات الصيدلية</h2>
    <div class="form" style="grid-template-columns:1fr">
      <label>اسم الصيدلية (يظهر على الوصل)<input id="sName" value="${esc(st.name || "")}"></label>
      <label>هاتف<input id="sPhone" dir="ltr" value="${esc(st.phone || "")}"></label>
      <label>العنوان<input id="sAddr" value="${esc(st.address || "")}"></label>
      <label>اسم صاحب الصيدلية (يظهر تحت التوقيع)<input id="sOwner" value="${esc(st.ownerName || "")}"></label>
      <label>عرض ورق الوصل / الطابعة<select id="sRW"><option value="80" ${st.receiptW !== "58" ? "selected" : ""}>80 ملم</option><option value="58" ${st.receiptW === "58" ? "selected" : ""}>58 ملم</option></select></label>
    </div>
    <div class="acts" style="justify-content:flex-start"><button class="btn" data-a="setSave" type="button">حفظ المعلومات</button></div>
  </div>
  <div class="box"><h2>✍️ توقيع صاحب الصيدلية</h2>
    <p class="muted">ارسم التوقيع بالإصبع أو الماوس، أو ارفع صورة التوقيع. يظهر على الوصولات والتسكير والبادجات.</p>
    <canvas id="sigPad" class="sigpad"></canvas>
    <div class="row" style="margin-top:8px"><button class="btn sec sm" data-a="sigClear" type="button">مسح</button><button class="btn sm" data-a="sigSave" type="button">حفظ التوقيع</button>
    <label class="btn sec sm" style="cursor:pointer">رفع صورة<input type="file" accept="image/*" data-c="sigFile" hidden></label>
    ${st.signature ? `<img src="${esc(st.signature)}" alt="التوقيع المحفوظ" style="max-height:50px;background:#fff;border:1px solid var(--line);border-radius:8px">` : ""}</div>
    <h2 style="margin-top:14px">صورة حسابك (تظهر في القائمة)</h2>
    <label class="btn sec sm" style="cursor:pointer">اختر صورة<input type="file" accept="image/*" data-c="ownerPhoto" hidden></label>
  </div>
  <div class="box"><h2>📍 موقع الصيدلية والحضور</h2>
    <div class="form" style="grid-template-columns:1fr 1fr">
      <label>خط العرض (lat)<input id="sLat" dir="ltr" inputmode="decimal" value="${esc(st.lat ?? "")}"></label>
      <label>خط الطول (lng)<input id="sLng" dir="ltr" inputmode="decimal" value="${esc(st.lng ?? "")}"></label>
      <label class="full">نطاق الحضور بالأمتار<input id="sRad" dir="ltr" inputmode="numeric" value="${esc(st.radius ?? 150)}"></label>
    </div>
    <div class="acts" style="justify-content:flex-start"><button class="btn sec" data-a="locHere" type="button">📍 استخدم موقعي الحالي</button><button class="btn" data-a="setSave" type="button">حفظ الموقع</button></div>
  </div>
  <div class="box"><h2>🔐 كود البحث السري (صفحة التقارير)</h2>
    <p class="muted">اكتب الكود في خانة البحث أعلى الشاشة ويفتح صفحة التقارير المخفية (للمالك فقط). يُحفظ مشفّراً ولا يظهر نصّه. ${S.security ? "الكود الحالي مفعّل." : "لم يُضبط بعد."}</p>
    <div class="row"><input id="secCode" type="password" autocomplete="new-password" dir="ltr" placeholder="٤ أحرف أو أرقام على الأقل"><button class="btn" data-a="secSave" type="button">حفظ الكود</button></div>
    <p class="muted">لتغييره اكتب كوداً جديداً واحفظه؛ القديم يُلغى تلقائياً.</p>
  </div>
  <div class="box"><h2>👥 حسابات الدخول</h2>
    <p class="muted">المالك: <b dir="ltr">${esc(acc.owner || "—")}</b></p>
    <div class="form" style="grid-template-columns:1fr 1fr">
      <label>إيميل الموظف<input id="stEmail" type="email" dir="ltr"></label>
      <label>${local ? "كلمة مرور (٦ أحرف+)" : "كلمة المرور (تُضاف من Firebase)"}<input id="stPass" type="password" dir="ltr" ${local ? "" : "disabled"}></label>
    </div>
    <div class="acts" style="justify-content:flex-start"><button class="btn" data-a="staffAdd" type="button">➕ إضافة حساب موظف</button></div>
    <div style="margin-top:10px">${(acc.staff || []).map((em) => `<div class="row" style="justify-content:space-between;border-bottom:1px solid var(--line);padding:6px 0"><span dir="ltr">${esc(em)}</span><button class="btn red sm" data-a="staffRemove" data-em="${esc(em)}" type="button">إزالة</button></div>`).join("") || `<p class="muted">ماكو حسابات موظفين.</p>`}</div>
    ${CLOUD ? `<p class="muted">في السحابة: أنشئ حساب الموظف من Firebase Authentication، ثم أضف إيميله هنا.</p>` : ""}
  </div>
  <div class="box"><h2>🔔 إشعارات نفاد المواد</h2>
    <p class="muted">تنبيه الهاتف يحتاج Firebase Cloud Messaging و VAPID key وتشغيل Cloud Function (functions/). بدونها يظهر التنبيه داخل التطبيق فقط.</p>
    <div class="acts" style="justify-content:flex-start"><button class="btn" data-a="pushOn" type="button">تفعيل إشعارات الهاتف</button></div>
  </div>
  <div class="box"><h2>🖨️ الطابعة والأجهزة</h2>
    <p class="muted">الطباعة الحالية تستخدم نافذة طباعة المتصفح (window.print): اختر طابعتك هناك. أي طابعة يدعمها النظام تعمل.</p>
    <p class="muted">قارئ QR أو باركود USB يعمل كلوحة مفاتيح، ويكتب الكود في الخانة المفتوحة. ما نضيف ربط Bluetooth بالطابعة الحرارية في هذه النسخة؛ الترقية المقترحة: Web Bluetooth مع أوامر ESC/POS بعد اختبار الجهاز.</p>
  </div>
  <div class="box"><h2>التطبيق</h2>
    <p class="muted">الإصدار ${APP_V} · ${CLOUD ? "وضع سحابي (Firebase)" : "وضع محلي (بدون Firebase)"}</p>
    <div class="row"><button class="btn sec" data-a="refreshApp" type="button">🔄 تحديث التطبيق</button>${!CLOUD ? `<button class="btn red" data-a="localReset" type="button">مسح البيانات المحلية</button>` : ""}</div>
  </div>
  </div>`;
}

let sigDrawing = false;
function initSigPad() {
  const c = $("#sigPad");
  if (!c || c.dataset.init) return;
  c.dataset.init = "1";
  c.width = c.clientWidth * 2; c.height = c.clientHeight * 2;
  const ctx = c.getContext("2d");
  ctx.lineWidth = 4; ctx.lineCap = "round"; ctx.strokeStyle = "#14212e";
  const pos = (e) => { const r = c.getBoundingClientRect(); return [(e.clientX - r.left) * c.width / r.width, (e.clientY - r.top) * c.height / r.height]; };
  c.addEventListener("pointerdown", (e) => { sigDrawing = true; c.setPointerCapture(e.pointerId); const [x, y] = pos(e); ctx.beginPath(); ctx.moveTo(x, y); });
  c.addEventListener("pointermove", (e) => { if (!sigDrawing) return; const [x, y] = pos(e); ctx.lineTo(x, y); ctx.stroke(); });
  const up = () => { sigDrawing = false; };
  c.addEventListener("pointerup", up); c.addEventListener("pointercancel", up);
}

function viewHidden() {
  return `<div class="bar"><label>الفترة<select id="hPeriod" data-i="hPeriod"><option value="today">اليوم</option><option value="month">هذا الشهر</option><option value="all">الكل</option></select></label>
    <button class="btn sec" data-a="csvSales" type="button">⬇️ تصدير الفواتير CSV</button>
    <button class="btn sec" data-a="csvStock" type="button">⬇️ تصدير الجرد CSV</button>
    <button class="btn red" data-a="hidLock" type="button">🔒 قفل الصفحة</button></div>
    <div id="hidBody" class="rep"></div>
    <div class="box"><h2>📅 التقرير (تلقائي)</h2><label>الفترة<select id="wkOff" data-i="wkOff"><option value="w0">هذا الأسبوع (السبت ← اليوم)</option><option value="w1">الأسبوع الماضي</option><option value="m0">هذا الشهر</option><option value="m1">الشهر الماضي</option><option value="h0">آخر 6 أشهر</option><option value="h1">6 أشهر قبلها</option></select></label><div class="acts" style="justify-content:flex-start"><button class="btn sec" data-a="repCsv" type="button">⬇️ تصدير التقرير (Excel)</button></div><div id="hidWeek"></div></div>`;
}
function periodFilter(p) {
  const day = todayStr(), month = day.slice(0, 7);
  return (date) => (p === "today" ? date === day : p === "month" ? String(date || "").startsWith(month) : true);
}
function paintHidden() {
  const el = $("#hidBody");
  if (!el) return;
  const p = $("#hPeriod") ? $("#hPeriod").value : "today";
  const inP = periodFilter(p);
  const sales = S.sales.filter((s) => inP(s.date));
  const rev = sum(sales, (s) => s.total), cost = sum(sales, (s) => s.cost), profit = rev - cost;
  const byEmp = {};
  sales.forEach((s) => { const r = (byEmp[s.empName] ||= { n: 0, t: 0 }); r.n++; r.t += s.total; });
  const items = {};
  sales.forEach((s) => s.items.forEach((it) => { const r = (items[it.name] ||= { q: 0, t: 0 }); r.q += it.qty; r.t += it.total; }));
  const topItems = Object.entries(items).sort((a, b) => b[1].t - a[1].t).slice(0, 15);
  const att = {};
  S.att.filter((a) => inP(a.date) && a.type === "in").forEach((a) => { const r = (att[a.empName] ||= new Set()); r.add(a.date); });
  const low = S.products.filter(isLow);
  const hiddenP = S.products.filter((p) => p.hid);
  el.innerHTML = `<div class="cards">
      <div class="card"><span>عدد الفواتير</span><b>${sales.length}</b></div>
      <div class="card in"><span>الإيرادات</span><b>${money(rev)}</b></div>
      <div class="card"><span>التكلفة</span><b>${money(cost)}</b></div>
      <div class="card in"><span>الربح</span><b>${money(profit)}</b></div>
    </div>
    <div class="box"><h2>🙈 المواد المخفية (${hiddenP.length})</h2>${hiddenP.length ? hiddenP.map((p) => `<div class="row" style="justify-content:space-between"><span>${esc(p.name)}</span><button class="btn sm sec" data-a="prodHide" data-id="${esc(p.id)}" type="button">👁️ إرجاع للجرد</button></div>`).join("") : `<p class="empty">ماكو مواد مخفية</p>`}</div>
    <div class="box"><h2>المبيعات حسب الموظف</h2>${Object.keys(byEmp).length ? `<table><thead><tr><th>الموظف</th><th>الفواتير</th><th>المجموع</th></tr></thead><tbody>${Object.entries(byEmp).map(([n, r]) => `<tr><td>${esc(n)}</td><td class="n">${r.n}</td><td class="n">${money(r.t)}</td></tr>`).join("")}</tbody></table>` : `<p class="empty">ماكو مبيعات بهذه الفترة</p>`}</div>
    <div class="box"><h2>أكثر المواد مبيعاً (حسب المبلغ)</h2>${topItems.length ? `<table><thead><tr><th>المادة</th><th>الكمية</th><th>المجموع</th></tr></thead><tbody>${topItems.map(([n, r]) => `<tr><td>${esc(n)}</td><td class="n">${r.q}</td><td class="n">${money(r.t)}</td></tr>`).join("")}</tbody></table>` : `<p class="empty">ماكو بيانات</p>`}</div>
    <div class="box"><h2>المواد الناقصة / المنتهية (${low.length})</h2>${low.length ? low.map((p) => `<div class="row" style="justify-content:space-between"><span>${esc(p.name)}</span><span class="tag low">${esc(fmtQty(p, p.qty))}</span></div>`).join("") : `<p class="empty">كل المواد متوفرة</p>`}</div>
    <div class="box"><h2>أيام الحضور</h2>${Object.keys(att).length ? `<table><tbody>${Object.entries(att).map(([n, set]) => `<tr><td>${esc(n)}</td><td class="n">${set.size} يوم</td></tr>`).join("")}</tbody></table>` : `<p class="empty">ماكو حضور بهذه الفترة</p>`}</div>`;
}


/* ---------- weekly report (automatic, computed when opened) ---------- */
const AR_MONTHS = ["يناير", "فبراير", "مارس", "أبريل", "مايو", "يونيو", "يوليو", "أغسطس", "سبتمبر", "أكتوبر", "نوفمبر", "ديسمبر"];
function periodRange(v) {
  const now = new Date(); now.setHours(12, 0, 0, 0);
  const y = now.getFullYear(), m = now.getMonth();
  const firstOf = (yy, mm) => new Date(yy, mm, 1, 12);
  const lastOf = (yy, mm) => new Date(yy, mm + 1, 0, 12);
  if (v[0] === "w") return { ...weekRange(Number(v[1])), label: "تقرير الأسبوع", isLong: false };
  if (v === "m0" || v === "m1") {
    const d0 = firstOf(y, v === "m0" ? m : m - 1), d1 = lastOf(d0.getFullYear(), d0.getMonth());
    return { start: todayStr(d0), end: todayStr(d1), label: `تقرير الشهر: ${AR_MONTHS[d0.getMonth()]} ${d0.getFullYear()}`, isLong: true };
  }
  const d0 = firstOf(y, v === "h0" ? m - 5 : m - 11);
  const d1 = v === "h0" ? now : lastOf(y, m - 6);
  return { start: todayStr(d0), end: todayStr(d1), label: `تقرير آخر 6 أشهر: ${AR_MONTHS[d0.getMonth()]} ${d0.getFullYear()} - ${AR_MONTHS[d1.getMonth()]} ${d1.getFullYear()}`, isLong: true };
}
function weekRange(off) {
  const t = new Date(); t.setHours(12, 0, 0, 0);
  t.setDate(t.getDate() - ((t.getDay() + 1) % 7) - 7 * off);
  const start = todayStr(t);
  t.setDate(t.getDate() + 6);
  return { start, end: todayStr(t) };
}
let lastRep = null;
function paintWeek() {
  const el = $("#hidWeek");
  if (!el) return;
  const pv = $("#wkOff") ? $("#wkOff").value : "w0";
  const { start, end, label, isLong } = periodRange(pv);
  const inW = (d) => String(d || "") >= start && String(d || "") <= end;
  const sales = S.sales.filter((x) => inW(x.date));
  const exps = S.exp.filter((x) => inW(x.date));
  const rev = sum(sales, (x) => x.total);
  const cogs = sum(sales, (x) => sum(x.items || [], (it) => it.cost || 0));
  const spent = sum(exps, (x) => x.amount);
  const profit = rev - cogs - spent;
  const mat = {};
  sales.forEach((x) => (x.items || []).forEach((it) => { const r = (mat[it.name] ||= { q: 0, t: 0 }); r.q += it.qty; r.t += it.total; }));
  const matRows = Object.entries(mat).sort((a, b) => b[1].t - a[1].t);
  const closings = S.cash.filter((x) => x.closed && inW(x.id)).sort((a, b) => (a.id > b.id ? 1 : -1));
  const today = todayStr(), in30 = todayStr(new Date(Date.now() + 30 * 864e5));
  const low = S.products.filter(isLow);
  const expiring = S.products.filter((p) => p.expiry && p.expiry <= in30);
  const byDay = {};
  sales.forEach((x) => { const r = (byDay[x.date] ||= { n: 0, t: 0 }); r.n++; r.t += x.total; });
  const dayKeys = [...new Set([...sales.map((x) => x.date), ...exps.map((x) => x.date), ...closings.map((x) => x.id)])].filter(Boolean).sort();
  const dailyTable = dayKeys.length ? `<div style="overflow-x:auto"><table><thead><tr><th>اليوم</th><th>فواتير</th><th>المبيعات</th><th>المصروفات</th><th>فرق الصندوق</th></tr></thead><tbody>${dayKeys.map((d) => { const ss = sales.filter((x) => x.date === d), ee = exps.filter((x) => x.date === d), cc = closings.find((x) => x.id === d); return `<tr><td>${esc(d)}</td><td class="n">${ss.length}</td><td class="n">${money(sum(ss, (x) => x.total))}</td><td class="n">${money(sum(ee, (x) => x.amount))}</td><td class="n">${cc ? (cc.diff ? money(cc.diff) : "مطابق") : "—"}</td></tr>`; }).join("")}</tbody></table></div>` : `<p class="empty">ماكو بيانات بهذه الفترة</p>`;
  lastRep = { label, start, end, rows: [
    ["التقرير", label], ["من", start], ["إلى", end], [],
    ["المبيعات", rev], ["تكلفة البضاعة", cogs], ["المصروفات", spent], ["الربح الصافي", profit], [],
    ["المادة", "الكمية المباعة", "المجموع", "المتبقي بالمخزن"],
    ...matRows.map(([n, r]) => { const p = S.products.find((x) => x.name === n); return [n, r.q, r.t, p ? fmtQty(p, p.qty) : ""]; }),
    [], ["التاريخ", "المصروف", "المبلغ"],
    ...exps.map((x) => [x.date, x.reason, x.amount]),
    [], ["التاريخ", "عدد الفواتير", "المبيعات", "المصروفات"],
    ...dayKeys.map((d) => [d, sales.filter((x) => x.date === d).length, sum(sales.filter((x) => x.date === d), (x) => x.total), sum(exps.filter((x) => x.date === d), (x) => x.amount)])
  ] };
  el.innerHTML = `<p class="muted" style="margin:6px 0"><b>${esc(label)}</b> · من ${esc(start)} إلى ${esc(end)}</p>
    <div class="cards">
      <div class="card in"><span>المبيعات</span><b>${money(rev)}</b></div>
      <div class="card"><span>تكلفة البضاعة المباعة</span><b>${money(cogs)}</b></div>
      <div class="card out"><span>المصروفات</span><b>${money(spent)}</b></div>
      <div class="card in"><span>الربح الصافي</span><b>${money(profit)}</b></div>
    </div>
    <div class="box"><h2>${isLong ? "ملخص يومي للفترة" : "تسكيرات الصندوق بالأسبوع"}</h2>${isLong ? dailyTable : closings.length ? `<div style="overflow-x:auto"><table><thead><tr><th>اليوم</th><th>المبيعات</th><th>المصروفات</th><th>المفروض</th><th>المعدود</th><th>الفرق</th></tr></thead><tbody>${closings.map((x) => `<tr><td>${esc(x.id)}</td><td class="n">${money(x.inc)}</td><td class="n">${money(x.out)}</td><td class="n">${money(x.expected)}</td><td class="n">${money(x.counted)}</td><td class="n">${x.diff ? money(x.diff) : "مطابق"}</td></tr><tr><td colspan="6" style="font-size:13px"><b>المواد المباعة ذلك اليوم:</b> ${(() => { const m = {}; salesOn(x.id).forEach((sl) => (sl.items || []).forEach((it) => { m[it.name] = (m[it.name] || 0) + it.qty; })); const e = Object.entries(m); return e.length ? e.map(([n, q]) => `${esc(n)} × ${q}`).join("، ") : "ماكو"; })()}</td></tr>`).join("")}</tbody></table></div>` : `<p class="empty">ماكو تسكيرات بهذا الأسبوع</p>`}</div>
    <div class="box"><h2>المصروفات بالأسبوع</h2>${exps.length ? `<div style="overflow-x:auto"><table><tbody>${exps.map((x) => `<tr><td class="n">${esc(x.date)}</td><td>${esc(x.reason)}</td><td class="n">${money(x.amount)}</td></tr>`).join("")}</tbody></table></div>` : `<p class="empty">ماكو مصروفات بهذا الأسبوع</p>`}</div>
    <div class="box"><h2>المواد المباعة وبقيتها</h2>${matRows.length ? `<div style="overflow-x:auto"><table><thead><tr><th>المادة</th><th>المباع (كمية)</th><th>المجموع</th><th>المتبقي بالمخزن</th></tr></thead><tbody>${matRows.map(([n, r]) => { const p = S.products.find((x) => x.name === n); return `<tr><td>${esc(n)}</td><td class="n">${r.q}</td><td class="n">${money(r.t)}</td><td class="n">${p ? esc(fmtQty(p, p.qty)) : "—"}</td></tr>`; }).join("")}</tbody></table></div>` : `<p class="empty">ماكو مبيعات بهذا الأسبوع</p>`}</div>
    <div class="box"><h2>المبيعات حسب اليوم</h2>${Object.keys(byDay).length ? `<table><tbody>${Object.entries(byDay).sort((a, b) => (a[0] > b[0] ? 1 : -1)).map(([d, r]) => `<tr><td>${esc(d)}</td><td class="n">${r.n} فاتورة</td><td class="n">${money(r.t)}</td></tr>`).join("")}</tbody></table>` : `<p class="empty">ماكو مبيعات</p>`}</div>
    <div class="box"><h2>النواقص والمنتهية والقريبة من الانتهاء</h2>
      ${low.length ? low.map((p) => `<div class="row" style="justify-content:space-between"><span>${esc(p.name)}</span><span class="tag low">ناقص: ${esc(fmtQty(p, p.qty))}</span></div>`).join("") : `<p class="muted">ما فيه مواد ناقصة</p>`}
      ${expiring.length ? expiring.map((p) => `<div class="row" style="justify-content:space-between"><span>${esc(p.name)}</span><span class="tag low">${p.expiry < today ? "منتهية" : "تنتهي"}: ${esc(p.expiry)}</span></div>`).join("") : `<p class="muted">ما فيه مواد منتهية أو قريبة من الانتهاء</p>`}
    </div>`;
}

/* ---------- modals & toast ---------- */
let modalClose = null, toastT = 0;
function openModal(html, onClose) { modalClose = onClose || null; $("#mbox").innerHTML = html; show("modal", true); }
function closeModal() { const f = modalClose; modalClose = null; if (f) f(); show("modal", false); }
function toast(msg, ms = 3200) {
  const t = $("#toast");
  t.textContent = msg; t.classList.remove("hide");
  clearTimeout(toastT); toastT = setTimeout(() => t.classList.add("hide"), ms);
}

/* ---------- QR & printing ---------- */
function qrSvg(text, px = 120) {
  if (typeof qrcode !== "function") return `<span style="font-size:10pt">QR غير متاح (تحقق من الاتصال)</span>`;
  const q = qrcode(0, "M"); q.addData(text); q.make();
  const n = q.getModuleCount(), m = 2, N = n + 2 * m;
  let d = "";
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (q.isDark(r, c)) d += `M${c + m},${r + m}h1v1h-1z`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${N} ${N}" width="${px}" height="${px}" shape-rendering="crispEdges"><rect width="${N}" height="${N}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}
function printHtml(html, title) {
  const pa = $("#printArea");
  pa.innerHTML = html;
  const old = document.title; if (title) document.title = title;
  pa.style.display = "block";
  setTimeout(() => { window.print(); setTimeout(() => { document.title = old; pa.style.display = ""; pa.innerHTML = ""; }, 300); }, 50);
}
function labelHtml(p) {
  const s = unitInfo(p, "strip"), pk = unitInfo(p, "packet"), c = unitInfo(p, "carton");
  return `<div class="lbl"><div class="qr">${qrSvg("PHM:" + p.id, 110)}</div><div><b>${esc(p.name)}</b><div>شريط: ${money(s.price)}</div><div>باكيت: ${money(pk.price)}</div><div>كارتونة: ${money(c.price)}</div><div dir="ltr" style="font-size:7pt">${esc(p.barcode || "")}</div></div></div>`;
}
function badgeHtml(e) {
  const st = S.settings;
  return `<div class="bdg">${e.photo ? `<img src="${esc(e.photo)}" alt="">` : `<div style="width:20mm;height:20mm;border-radius:50%;border:1px solid #000;display:grid;place-items:center">👤</div>`}
    <div style="flex:1"><b>${esc(e.name)}</b><div>${esc(e.job || "")}</div><div>${esc(st.name || "الصيدلية")}</div>
    ${st.signature ? `<img src="${esc(st.signature)}" alt="" style="height:8mm;display:block">` : ""}
    <div style="font-size:7pt">توقيع صاحب الصيدلية</div></div>
    <div class="qr">${qrSvg("PHE:" + e.id, 100)}</div></div>`;
}
function receiptHtml(sale) {
  const st = S.settings;
  const rows = sale.items.map((it) => `<tr><td>${esc(it.name)}</td><td>${UNIT_AR[it.unit]}</td><td>${it.qty}</td><td>${money(it.total)}</td></tr>`).join("");
  return `<div class="rcpt ${st.receiptW === "58" ? "rw58" : "rw80"}">
    <div class="c"><b>${esc(st.name || "الصيدلية")}</b><div>${esc(st.address || "")}</div><div>${esc(st.phone || "")}</div><div>${esc(fmtDT(sale.ms))}</div><div>رقم الوصل: ${esc(sale.id.slice(0, 8))}</div></div>
    <div>الموظف: ${esc(sale.empName)}</div>
    <table><thead><tr><th>المادة</th><th>الوحدة</th><th>الكمية</th><th>المجموع</th></tr></thead><tbody>${rows}</tbody></table>
    <div class="tot">المجموع: ${money(sale.total)}</div>
    <div class="sig">${st.signature ? `<img src="${esc(st.signature)}" alt="">` : "<div>&nbsp;</div>"}<div>توقيع صاحب الصيدلية</div><div>${esc(st.ownerName || "")}</div></div>
  </div>`;
}
function cashHtml(day) {
  const n = cashNumbers(day), c = n.c, st = S.settings;
  return `<div class="rcpt ${st.receiptW === "58" ? "rw58" : "rw80"}"><div class="c"><b>${esc(st.name || "الصيدلية")}</b><div>تسكير صندوق: ${esc(day)}</div></div>
    <table><tbody><tr><td>الافتتاحي</td><td>${money(n.opening)}</td></tr><tr><td>المبيعات</td><td>${money(n.sales)}</td></tr><tr><td>المصروفات</td><td>${money(n.out)}</td></tr><tr><td>المفروض</td><td>${money(n.expected)}</td></tr><tr><td>المعدود</td><td>${money(c.counted)}</td></tr><tr><td>الفرق</td><td>${c.diff ? money(c.diff) : "مطابق"}</td></tr></tbody></table>
    ${c.note ? `<div>ملاحظة: ${esc(c.note)}</div>` : ""}
    <div class="sig">${st.signature ? `<img src="${esc(st.signature)}" alt="">` : "<div>&nbsp;</div>"}<div>توقيع صاحب الصيدلية</div><div>${esc(st.ownerName || "")}</div></div></div>`;
}

/* ---------- camera scanner ---------- */
let camStream = null, camTimer = null, scanCb = null;
function scanOpen(title, cb) {
  scanCb = cb;
  openModal(`<h2>${esc(title)}</h2>
    <video id="cam" class="pmcam" playsinline muted></video>
    <p class="muted" id="camMsg"></p>
    <label>أو اكتب / الصق الكود يدوياً<input id="manCode" dir="ltr" autocomplete="off"></label>
    <div class="acts"><button class="btn sec" data-a="close" type="button">إغلاق</button><button class="btn" data-a="manOk" type="button">تأكيد</button></div>`, stopCam);
  startCam();
}
async function startCam() {
  const msg = $("#camMsg");
  if (!("BarcodeDetector" in window) || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    msg.textContent = "الكاميرا أو قارئ الباركود غير مدعوم في هذا المتصفح. اكتب الكود يدوياً، أو وصّل قارئ USB (يكتب الكود مثل لوحة المفاتيح).";
    return;
  }
  try {
    camStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false });
    const v = $("#cam"); if (!v) return stopCam();
    v.srcObject = camStream; await v.play();
    const det = new BarcodeDetector({ formats: ["qr_code", "code_128", "code_39", "ean_13", "ean_8"] });
    let busy = false;
    camTimer = setInterval(async () => {
      if (busy || !$("#cam")) return;
      busy = true;
      try { const codes = await det.detect($("#cam")); if (codes.length) return finishScan(codes[0].rawValue); } catch (e) { /* keep scanning */ }
      finally { busy = false; }
    }, 400);
    msg.textContent = "وجّه الكاميرا نحو الكود…";
  } catch (e) {
    msg.textContent = "ما قدرت أفتح الكاميرا. تأكد من الصلاحية، وأن التطبيق يعمل على HTTPS.";
  }
}
function stopCam() {
  clearInterval(camTimer); camTimer = null;
  if (camStream) { camStream.getTracks().forEach((t) => t.stop()); camStream = null; }
  scanCb = null;
}
function finishScan(txt) {
  const cb = scanCb;
  stopCam(); closeModal();
  if (cb) cb(String(txt || "").trim());
}

/* ---------- attendance (geolocation) ---------- */
function getPos() {
  return new Promise((res, rej) => {
    if (!navigator.geolocation) return rej(new Error("no-geo"));
    navigator.geolocation.getCurrentPosition((p) => res(p.coords), rej, { enableHighAccuracy: true, timeout: 15000, maximumAge: 0 });
  });
}
function distM(a, b, c, d) {
  const R = 6371000, t = (x) => (x * Math.PI) / 180;
  const h = Math.sin(t(c - a) / 2) ** 2 + Math.cos(t(a)) * Math.cos(t(c)) * Math.sin(t(d - b) / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(h));
}
async function attMark(type) {
  const e = S.attEmp ? S.emps.find((x) => x.id === S.attEmp) : null;
  if (!e) return toast("امسح بادج الموظف أولاً");
  const st = S.settings;
  if (!(num(st.lat) || num(st.lng))) return toast("المالك لازم يحدّد موقع الصيدلية من الإعدادات");
  const today = attOn(todayStr()).filter((a) => a.empId === e.id).sort((a, b) => a.ms - b.ms);
  const last = today[today.length - 1];
  if (type === "in" && last && last.type === "in") return toast("مسجّل حضور من قبل");
  if (type === "out" && (!last || last.type === "out")) return toast("لازم تسجّل الحضور أولاً");
  toast("جاري تحديد الموقع…", 2000);
  let c;
  try { c = await getPos(); } catch (err) { return toast("ما قدرت أحدد الموقع. اسمح للمتصفح بالوصول للموقع."); }
  const dist = Math.round(distM(c.latitude, c.longitude, num(st.lat), num(st.lng)));
  const R = num(st.radius) || 150;
  if (dist > R) return toast(`خارج نطاق الصيدلية (${dist} م). المسموح ${R} م.`, 5000);
  await DB.put(COL.att, uid(), { empId: e.id, empName: e.name, type, ms: Date.now(), date: todayStr(), dist });
  toast(type === "in" ? "✅ تم تسجيل الحضور" : "🚪 تم تسجيل الانصراف");
}

/* ---------- cart ---------- */
function addToCart(pid, unit) {
  const p = S.products.find((x) => x.id === pid);
  if (!p) return;
  const info = unitInfo(p, unit);
  if (info.price <= 0) return toast("حدّد سعر هذه الوحدة أولاً (من الجرد)");
  const idx = S.cart.findIndex((l) => l.pid === pid && l.unit === unit);
  const alreadyStrips = S.cart.reduce((a, l) => (l.pid === pid ? a + unitInfo(p, l.unit).strips * l.qty : a), 0);
  if (alreadyStrips + info.strips > num(p.qty)) return toast("الكمية ما تكفي بالمخزون");
  if (idx >= 0) S.cart[idx].qty += 1; else S.cart.push({ pid, unit, qty: 1 });
  paintBill(); paintSellRes();
}

/* ---------- secret page ---------- */
let gT = 0, hidT = 0;
async function checkSecret(text) {
  if (!S.security || text.length < 4) return false;
  return (await pbkdf2(text, S.security.salt)) === S.security.hash;
}
function openHidden() {
  if (S.role !== "owner" && S.role !== "staff") return toast("هذه الصفحة غير متاحة لحسابك");
  S.hidden = true; S.tab = "hidden";
  resetHidTimer();
  renderAll();
  toast("🔓 فُتحت صفحة التقارير");
}
function lockHidden(msg) {
  clearTimeout(hidT);
  if (!S.hidden) return;
  S.hidden = false;
  if (S.tab === "hidden") S.tab = "home";
  renderAll();
  if (msg) toast("🔒 انقفلت صفحة التقارير");
}
function resetHidTimer() { clearTimeout(hidT); if (S.hidden) hidT = setTimeout(() => lockHidden(true), HID_SEC * 1000); }

/* ---------- actions ---------- */
A.go = (d) => { closeModal(); if (d.t === "hidden" && !S.hidden) return; S.tab = d.t; renderAll(); window.scrollTo(0, 0); };
A.close = () => closeModal();
A.manOk = () => { const v = val("manCode").trim(); if (!v) return toast("اكتب الكود أولاً"); finishScan(v); };
A.logout = () => { closeModal(); signOutNow(); };
A.switchAcc = () => { closeModal(); signOutNow(); };
A.refreshApp = () => refreshApp();
A.avatar = () => {
  const role = S.role === "owner" ? "المالك" : "موظف";
  const img = S.role === "owner" && S.settings.ownerPhoto ? S.settings.ownerPhoto : "icon-192.png";
  openModal(`<div class="pmh"><img src="${esc(img)}" alt=""><div><b dir="ltr">${esc(S.email)}</b><small>${role}</small></div></div>
    <div class="pml">
      ${S.role === "owner" ? `<button class="pmi" data-a="goLoc" type="button"><span>📍</span>موقع الصيدلية</button>` : ""}
      ${S.role === "owner" ? `<button class="pmi" data-a="go" data-t="staff" type="button"><span>👥</span>الموظفين</button>` : ""}
      ${S.role === "owner" ? `<button class="pmi" data-a="go" data-t="settings" type="button"><span>⚙️</span>الإعدادات</button>` : ""}
      <button class="pmi" data-a="theme" type="button"><span>🎨</span>المظهر</button>
      <button class="pmi" data-a="lockSet" type="button"><span>🔒</span>قفل التطبيق (هذا الجهاز)</button>
      <button class="pmi" data-a="switchAcc" type="button"><span>🔁</span>تبديل الحساب</button>
      <button class="pmi" data-a="refreshApp" type="button"><span>🔄</span>تحديث التطبيق</button>
      <button class="pmi" data-a="logout" type="button"><span>🚪</span>تسجيل الخروج</button>
    </div>
    <p class="muted" style="text-align:center">الإصدار ${APP_V}</p>
    <div class="acts"><button class="btn sec" data-a="close" type="button">إغلاق</button></div>`);
};
A.hidLock = () => { closeModal(); lockHidden(true); };
A.goLoc = () => { closeModal(); S.tab = "settings"; renderAll(); setTimeout(() => document.getElementById("sLat")?.scrollIntoView({ behavior: "smooth", block: "center" }), 200); };

/* ---------- المظهر (لكل جهاز) ---------- */
const LS_THEME = "ph_theme_v1";
const THEME_COLORS = [["#1e5a8c", "أزرق"], ["#1f7a52", "أخضر"], ["#7b3f9e", "بنفسجي"], ["#b7791f", "ذهبي"], ["#c0392b", "أحمر"]];
function themeGet() { try { return JSON.parse(localStorage.getItem(LS_THEME)) || {}; } catch (e) { return {}; } }
function themeSave(patch) { localStorage.setItem(LS_THEME, JSON.stringify({ ...themeGet(), ...patch })); themeApply(); }
function themeApply() {
  const t = themeGet(), r = document.documentElement.style, dark = t.mode === "dark";
  document.documentElement.dataset.mode = dark ? "dark" : "light";
  if (dark) Object.entries({ "--bg": "#0f1720", "--card": "#1a2530", "--ink": "#e8eef4", "--mut": "#9aa9b6", "--line": "#2c3a47", "--pri2": "#1d2f40" }).forEach(([k, v]) => r.setProperty(k, v));
  else ["--bg", "--card", "--ink", "--mut", "--line", "--pri2"].forEach((k) => r.removeProperty(k));
  r.setProperty("--pri", t.color || "#1e5a8c");
}
A.theme = () => openModal(`<h2>🎨 المظهر (هذا الجهاز فقط)</h2>
  <div class="row"><button class="btn sec sm" data-a="themeMode" data-m="light" type="button">☀️ فاتح</button><button class="btn sec sm" data-a="themeMode" data-m="dark" type="button">🌙 داكن</button></div>
  <p class="muted">اللون الأساسي:</p>
  <div class="row">${THEME_COLORS.map(([c, n]) => `<button class="btn sm" data-a="themeColor" data-col="${c}" style="background:${c}" type="button">${n}</button>`).join("")}</div>
  <div class="acts"><button class="btn sec" data-a="close" type="button">إغلاق</button></div>`);
A.themeMode = (d) => themeSave({ mode: d.m });
A.themeColor = (d) => themeSave({ color: d.col });

/* ---------- قفل التطبيق (رمز على هذا الجهاز، لكل حساب) ---------- */
const LOCK_IDLE_MS = 5 * 60 * 1000;
const lockKey = (em) => "ph_lock_v1_" + em;
function lockGet(em) { try { return JSON.parse(localStorage.getItem(lockKey(em))); } catch (e) { return null; } }
let lockLastAct = Date.now(), lockBad = 0, lockWaitUntil = 0, lockChecked = false;
function lockBuild() {
  if ($("#lockScr")) return;
  const d = document.createElement("div");
  d.id = "lockScr"; d.className = "hide";
  d.setAttribute("style", "position:fixed;inset:0;z-index:9000;background:var(--bg);display:flex;align-items:center;justify-content:center;padding:20px");
  d.innerHTML = `<div style="background:var(--card);border-radius:16px;padding:24px;max-width:320px;width:100%;text-align:center;box-shadow:0 8px 30px #0003">
    <div style="font-size:34px">🔒</div><h2 style="margin:6px 0">التطبيق مقفل</h2>
    <p class="muted" id="lockMsg">اكتب رمز القفل للدخول</p>
    <input id="lockIn" type="password" inputmode="numeric" dir="ltr" autocomplete="off" style="width:100%;font-size:22px;text-align:center;letter-spacing:8px;padding:10px;border:1px solid var(--line);border-radius:10px;background:var(--card);color:var(--ink)">
    <div class="acts" style="justify-content:center"><button class="btn" data-a="lockOk" type="button">فتح</button></div>
    <button class="link" data-a="lockOut" type="button">تسجيل الخروج</button></div>`;
  document.body.appendChild(d);
  $("#lockIn").addEventListener("keydown", (e) => { if (e.key === "Enter") A.lockOk(); });
}
function lockShow(on) { lockBuild(); $("#lockScr").classList.toggle("hide", !on); if (on) setTimeout(() => $("#lockIn").focus(), 50); }
function lockMaybe() { if (S.email && lockGet(S.email)) lockShow(true); }
A.lockOk = async () => {
  const rec = lockGet(S.email); if (!rec) return lockShow(false);
  if (Date.now() < lockWaitUntil) return ($("#lockMsg").textContent = "محاولات كثيرة، انتظر 30 ثانية");
  const pin = $("#lockIn").value; if (!pin) return;
  $("#lockIn").value = "";
  if ((await pbkdf2(pin, rec.salt)) === rec.hash) { lockBad = 0; lockLastAct = Date.now(); $("#lockMsg").textContent = "اكتب رمز القفل للدخول"; lockShow(false); return; }
  lockBad++;
  if (lockBad >= 5) { lockBad = 0; lockWaitUntil = Date.now() + 30000; $("#lockMsg").textContent = "محاولات كثيرة، انتظر 30 ثانية"; }
  else $("#lockMsg").textContent = "الرمز غير صحيح، حاول مرة ثانية";
};
A.lockOut = () => { lockShow(false); signOutNow(); };
A.lockSet = () => {
  const has = !!lockGet(S.email);
  openModal(`<h2>🔒 قفل التطبيق (هذا الجهاز)</h2>
    <p class="muted">يُطلب الرمز عند فتح التطبيق، وبعد 5 دقائق بدون استعمال. الرمز محفوظ على هذا الجهاز لهذا الحساب فقط ومشفّر.</p>
    <div class="form" style="grid-template-columns:1fr"><label>رمز القفل (٤ أرقام أو أكثر)<input id="lkPin" type="password" inputmode="numeric" dir="ltr" autocomplete="new-password"></label></div>
    <div class="acts" style="justify-content:flex-start">
      <button class="btn" data-a="lockSave" type="button">${has ? "تغيير الرمز" : "تفعيل القفل"}</button>
      ${has ? `<button class="btn red" data-a="lockOff" type="button">إلغاء القفل</button>` : ""}
      <button class="btn sec" data-a="close" type="button">إغلاق</button></div>`);
};
A.lockSave = async () => {
  const p = val("lkPin").trim();
  if (!/^\d{4,}$/.test(p)) return toast("الرمز لازم ٤ أرقام على الأقل");
  const salt = newSalt();
  localStorage.setItem(lockKey(S.email), JSON.stringify({ salt, hash: await pbkdf2(p, salt) }));
  closeModal(); toast("✅ انحفظ قفل التطبيق على هذا الجهاز");
};
A.lockOff = () => { if (!confirm("تلغي قفل التطبيق على هذا الجهاز؟")) return; localStorage.removeItem(lockKey(S.email)); closeModal(); toast("انلغى القفل"); };
// قفل تلقائي بعد 5 دقائق بدون لمس/كتابة، أو عند عودة التطبيق بعد خروج طويل
["pointerdown", "keydown"].forEach((ev) => document.addEventListener(ev, () => { lockLastAct = Date.now(); }));
setInterval(() => { if (S.email && lockGet(S.email) && $("#lockScr")?.classList.contains("hide") && Date.now() - lockLastAct > LOCK_IDLE_MS) lockShow(true); }, 15000);
document.addEventListener("visibilitychange", () => { if (!document.hidden && Date.now() - lockLastAct > LOCK_IDLE_MS) lockMaybe(); });
themeApply();

/* ---------- جرد دوري (يومي / أسبوعي / شهري) ---------- */
const CNT_T = { daily: "يومي", weekly: "أسبوعي", monthly: "شهري" };
function cntStatusHtml() {
  const L = S.counts || [];
  const last = (k) => L.filter((c) => c.period === k).sort((a, b) => b.ms - a.ms)[0];
  const mon = todayStr().slice(0, 7);
  const monthTotal = L.filter((c) => String(c.date || "").startsWith(mon)).reduce((t, c) => t + num(c.diffValue), 0);
  const row = (k) => {
    const c = last(k);
    return `<div class="row" style="justify-content:space-between"><span>🧮 جرد ${CNT_T[k]}</span><span class="muted">${c ? `آخر جرد: ${esc(c.date)} · عدّه: ${esc(c.byName || c.by || "")}` : "ما انعمل بعد"}</span></div>`;
  };
  return `<div class="box"><h2>🧮 الجرد الدوري</h2>${row("daily")}${row("weekly")}${row("monthly")}<p class="muted" style="margin:6px 0 0">مجموع فروقات الشهر: <b>${money(monthTotal)}</b></p></div>`;
}
A.cntStart = () => {
  const items = visProducts().filter((p) => String(p.name || "").trim());
  if (!items.length) return toast("ماكو مواد للجرد");
  openModal(`<h2>🧮 جرد جديد</h2><div class="form">
    <label>نوع الجرد<select id="cntPeriod"><option value="daily">يومي</option><option value="weekly">أسبوعي</option><option value="monthly">شهري</option></select></label>
    <label>اسم الشخص اللي يعد<input id="cntBy" value="${esc(S.email || "")}" dir="ltr"></label></div>
    <p class="muted">الكمية بالشرائط. إذا تغيّرت الكمية، اكتب سبب الفرق بجنبها.</p>
    <div style="max-height:55vh;overflow:auto">${items.map((p) => `<div class="row" style="align-items:center;gap:6px;border-bottom:1px solid var(--line);padding:6px 0"><span style="flex:1"><b>${esc(p.name)}</b><br><small class="muted">المسجّل: ${esc(fmtQty(p, p.qty))}</small></span><input type="number" step="1" data-cq="${esc(p.id)}" value="${Math.round(num(p.qty))}" style="width:90px" dir="ltr"><input data-cr="${esc(p.id)}" placeholder="السبب" style="width:120px"></div>`).join("")}</div>
    <div class="acts"><button class="btn sec" data-a="close" type="button">إلغاء</button><button class="btn" data-a="cntSave" type="button">حفظ الجرد</button></div>`);
};
A.cntSave = async () => {
  const period = val("cntPeriod") || "daily", by = (val("cntBy") || S.email || "").trim();
  if (!by) return toast("اكتب اسم الشخص اللي يعد");
  const items = visProducts().filter((p) => String(p.name || "").trim());
  const lines = [];
  items.forEach((p) => {
    const inp = document.querySelector(`[data-cq="${CSS.escape(p.id)}"]`);
    const rs = document.querySelector(`[data-cr="${CSS.escape(p.id)}"]`);
    const counted = inp ? num(inp.value) : num(p.qty), exp = num(p.qty), diff = counted - exp;
    lines.push({ pid: p.id, name: p.name, expected: exp, counted, diff, reason: (rs?.value || "").trim(), cost: unitInfo(p, "strip").cost });
  });
  const missing = lines.filter((l) => l.diff !== 0 && !l.reason);
  if (missing.length) return toast("اكتب سبب الفرق لـ: " + missing.slice(0, 3).map((l) => l.name).join("، "));
  const diffValue = Math.round(lines.reduce((t, l) => t + l.diff * l.cost, 0));
  const date = todayStr(), ms = Date.now(), id = uid();
  try {
    await DB.put(COL.counts, id, { period, date, by: S.email, byName: by, ms, lines: lines.map(({ cost, ...r }) => r), diffValue, total: lines.length });
    for (const l of lines) if (l.diff !== 0) await DB.put(COL.products, l.pid, { qty: l.counted, ms });
    audit("count_adjust", { countId: id, period, lines: JSON.stringify(lines.filter((l) => l.diff !== 0).map((l) => ({ n: l.name, from: l.expected, to: l.counted, why: l.reason }))) });
  } catch (e) { return toast("ما انحفظ: " + (e.code || e.message)); }
  const st = S.settings || {};
  const ph = String(st.phone || "").replace(/\D/g, "").replace(/^0/, "");
  const diffs = lines.filter((l) => l.diff !== 0).map((l) => `• ${l.name}: فرق ${l.diff > 0 ? "+" : ""}${l.diff} (${l.reason})`).join("\n") || "ما في فروقات";
  const msg = `🧮 جرد ${CNT_T[period]} - ${st.name || "الصيدلية"}\nالتاريخ: ${date}\nعدّه: ${by}\nعدد المواد: ${lines.length}\nمجموع الفروقات: ${money(diffValue)}\n${diffs}`;
  openModal(`<h2>✅ انحفظ الجرد</h2><p>فروقات: <b>${money(diffValue)}</b></p>
    <div class="acts">${ph ? `<a class="btn" href="https://wa.me/964${ph}?text=${encodeURIComponent(msg)}" target="_blank" rel="noopener">📲 أرسل التقرير على واتساب</a>` : `<p class="muted">ما في رقم بالإعدادات للإرسال</p>`}<button class="btn sec" data-a="close" type="button">إغلاق</button></div>`);
};

// products
A.prodOpen = (d) => {
  const p = S.products.find((x) => x.id === d.id);
  if (!p) return;
  if (S.role !== "owner") {
    const s = unitInfo(p, "strip"), pk = unitInfo(p, "packet"), c = unitInfo(p, "carton");
    return openModal(`<h2>📦 ${esc(p.name)}</h2><p>المتوفر: <b>${esc(fmtQty(p, p.qty))}</b></p>
      <p>شريط: <b>${money(s.price)}</b> · باكيت: <b>${money(pk.price)}</b> · كارتونة: <b>${money(c.price)}</b></p>
      <div class="acts"><button class="btn sec" data-a="close" type="button">إغلاق</button><button class="btn" data-a="sellFrom" data-id="${esc(p.id)}" type="button">إضافة للفاتورة</button><button class="btn red" data-a="prodHide" data-id="${esc(p.id)}" type="button">🙈 إخفاء من الجرد</button></div>`);
  }
  prodForm(p);
};
A.sellFrom = (d) => { closeModal(); S.tab = "sell"; renderAll(); addToCart(d.id, "strip"); };
A.prodNew = () => prodForm({});
function prodForm(p, prefillBarcode = "") {
  const v = (k, dflt = "") => esc(p[k] ?? dflt);
  const ps = p.perPacket || 10, pc = p.perCarton || 10;
  openModal(`<h2>${p.id ? "تعديل مادة" : "مادة جديدة"}</h2>
    <div class="form">
      <label class="full">اسم المادة *<input id="pName" value="${v("name")}"></label>
      <label class="full">الباركود أو QR المصنع<div class="row"><input id="pBar" dir="ltr" value="${esc(p.barcode || prefillBarcode)}"><button class="btn sec sm" type="button" data-a="scanProdBar">📷</button></div></label>
      <label>عدد الشرائط في الباكيت<input id="pPS" type="number" inputmode="numeric" dir="ltr" value="${ps}" data-i="margin"></label>
      <label>عدد الباكيتات في الكارتونة<input id="pPC" type="number" inputmode="numeric" dir="ltr" value="${pc}" data-i="margin"></label>
      <label>تكلفة الكارتونة (شراء)<input id="pCost" type="number" dir="ltr" value="${p.costCarton ?? ""}" data-i="margin"></label>
      <label>سعر الشريط<input id="pPriceS" type="number" dir="ltr" value="${p.priceStrip ?? ""}" data-i="margin"></label>
      <label>سعر الباكيت (فارغ = محسوب)<input id="pPriceP" type="number" dir="ltr" value="${p.pricePacket ?? ""}"></label>
      <label>سعر الكارتونة (فارغ = محسوب)<input id="pPriceC" type="number" dir="ltr" value="${p.priceCarton ?? ""}"></label>
      <label>قيمة الربح لكل شريط<output id="pMargin" class="out">—</output></label>
      <label>تنبيه عند الوصول إلى (بالشرائط)<input id="pMin" type="number" dir="ltr" value="${p.minQty ?? 0}"></label>
      <label>الكمية الحالية: <b>${esc(fmtQty(p, p.qty || 0))}</b> (تصحيح بالشرائط)<input id="pQty" type="number" dir="ltr" value="${p.qty ?? 0}"></label>
      <label>تاريخ الانتهاء (اختياري)<input id="pExp" type="date" value="${v("expiry")}"></label>
      <label class="full">إضافة مخزون الآن (وصلت بضاعة)
        <div class="row"><input id="pAddC" type="number" inputmode="numeric" placeholder="كارتونة"><input id="pAddP" type="number" inputmode="numeric" placeholder="باكيت"><input id="pAddS" type="number" inputmode="numeric" placeholder="شريط"></div></label>
    </div>
    <div class="acts">${p.id ? `<button class="btn sec" data-a="prodHide" data-id="${esc(p.id)}" type="button">${p.hid ? "👁️ إرجاع للجرد" : "🙈 إخفاء من الجرد"}</button>` : ""}${p.id ? `<button class="btn red" data-a="prodDel" data-id="${esc(p.id)}" type="button">حذف</button>` : ""}${p.id ? `<button class="btn sec" data-a="labelOne" data-id="${esc(p.id)}" type="button">🖨️ ملصق QR</button>` : ""}<button class="btn sec" data-a="close" type="button">إلغاء</button><button class="btn" data-a="prodSave" data-id="${esc(p.id || "")}" type="button">حفظ</button></div>`);
  paintMargin();
}
function paintMargin() {
  const el = $("#pMargin"); if (!el) return;
  const ps = num(val("pPS")) || 1, pc = num(val("pPC")) || 1;
  const costS = num(val("pCost")) / (ps * pc);
  el.textContent = num(val("pPriceS")) ? money(num(val("pPriceS")) - costS) : "—";
}
I.margin = () => paintMargin();
function readProdDraft() {
  const id = document.querySelector("[data-a=prodSave]")?.dataset.id || "";
  return { id, name: val("pName"), barcode: val("pBar"), perPacket: num(val("pPS")), perCarton: num(val("pPC")), costCarton: num(val("pCost")),
    priceStrip: num(val("pPriceS")) || "", pricePacket: num(val("pPriceP")) || "", priceCarton: num(val("pPriceC")) || "", minQty: num(val("pMin")), qty: num(val("pQty")), expiry: val("pExp") };
}
A.scanProdBar = () => {
  const draft = readProdDraft();
  scanOpen("امسح باركود المادة", (code) => { const old = S.products.find((x) => x.id === draft.id); prodForm({ ...draft, stockedOnce: old?.stockedOnce }, code); });
};
A.prodSave = async (d) => {
  if (S.role !== "owner") return;
  const name = val("pName").trim();
  if (!name) return toast("اكتب اسم المادة");
  const ps = Math.max(1, Math.round(num(val("pPS")))), pc = Math.max(1, Math.round(num(val("pPC"))));
  const priceS = num(val("pPriceS"));
  if (!priceS) return toast("اكتب سعر الشريط");
  const priceP = num(val("pPriceP")) || priceS * ps;
  const priceC = num(val("pPriceC")) || priceP * pc;
  const id = d.id || uid();
  const barcode = val("pBar").trim();
  if (barcode && S.products.some((x) => x.barcode === barcode && x.id !== id)) return toast("هذا الباركود مسجّل لمادة ثانية");
  const old = S.products.find((x) => x.id === id);
  const addC = num(val("pAddC")) * ps * pc, addP = num(val("pAddP")) * ps, addS = num(val("pAddS"));
  const qty = num(val("pQty")) + addC + addP + addS;
  await DB.put(COL.products, id, {
    name, barcode, perPacket: ps, perCarton: pc, costCarton: num(val("pCost")),
    priceStrip: priceS, pricePacket: priceP, priceCarton: priceC, qty,
    minQty: num(val("pMin")), expiry: val("pExp"), stockedOnce: !!(old?.stockedOnce || qty > 0), ms: Date.now()
  });
  if (old) {
    const ch = {};
    if (num(old.priceStrip) !== priceS) ch.priceStrip = [num(old.priceStrip), priceS];
    if (num(old.pricePacket) !== priceP) ch.pricePacket = [num(old.pricePacket), priceP];
    if (num(old.qty) !== qty) ch.qty = [num(old.qty), qty];
    if (Object.keys(ch).length) audit("edit_product", { pid: id, product: name, changes: JSON.stringify(ch) });
  } else audit("add_product", { pid: id, product: name });
  closeModal(); toast("✅ انحفظت المادة");
};
A.prodHide = async (d) => {
  const p = S.products.find((x) => x.id === d.id);
  if (!p) return;
  const hid = !p.hid;
  try { await DB.put(COL.products, p.id, { hid, ms: Date.now() }); audit(hid ? "hide_product" : "show_product", { pid: p.id, product: p.name }); closeModal(); toast(hid ? "🙈 انخفت، تلكاها بالصفحة المخفية" : "👁️ رجعت للجرد"); }
  catch (e) { toast("ما انحفظ: " + (e.code || e.message)); }
};
A.prodDel = async (d) => {
  if (S.role !== "owner" || !confirm("تحذف هذه المادة من الجرد؟")) return;
  audit("delete_product", { pid: d.id, product: S.products.find((x) => x.id === d.id)?.name || "" });
  await DB.del(COL.products, d.id); await DB.del(COL.low, d.id);
  closeModal(); toast("انحذفت");
};
A.labelOne = (d) => { const p = S.products.find((x) => x.id === d.id); if (p) printHtml(labelHtml(p), "ملصق " + p.name); };
A.labelsAll = () => printHtml(`<div class="lbl-sheet">${S.products.map(labelHtml).join("")}</div>`, "ملصقات QR");
A.scanInv = () => scanOpen("امسح QR أو الباركود", (code) => {
  const p = findProduct(code);
  if (p) return A.prodOpen({ id: p.id });
  if (S.role !== "owner") return toast("هذا الكود غير مسجّل بالجرد");
  prodForm({}, code);
  toast("مادة جديدة: الباركود انكتب تلقائياً");
});

// sell
A.scanEmp = () => scanOpen("امسح بادج الموظف", (code) => {
  const e = empFromCode(code);
  if (!e) return toast("هذا ليس بادج موظف بالصيدلية");
  S.sellEmp = e.id; renderAll(); toast("✔ الموظف: " + e.name);
});
A.empClear = () => { S.sellEmp = null; renderAll(); };
A.scanSell = () => scanOpen("امسح QR العلاج أو الباركود", (code) => {
  const p = findProduct(code);
  if (!p) return toast("هذا الكود غير مسجّل بالجرد");
  addToCart(p.id, "strip");
});
I.sellQ = (el) => { S.sellQ = el.value; paintSellRes(); };
A.sellAdd = (d) => addToCart(d.id, d.unit);
A.cartQty = (d) => {
  const l = S.cart[+d.idx]; if (!l) return;
  const p = S.products.find((x) => x.id === l.pid); if (!p) return;
  const next = l.qty + (+d.d);
  if (next <= 0) { S.cart.splice(+d.idx, 1); return paintBill(); }
  const strips = unitInfo(p, l.unit).strips;
  const other = S.cart.reduce((a, x, i) => (x.pid === l.pid && i !== +d.idx ? a + unitInfo(p, x.unit).strips * x.qty : a), 0);
  if (other + strips * next > num(p.qty)) return toast("الكمية ما تكفي بالمخزون");
  l.qty = next; paintBill();
};
A.cartDel = (d) => { S.cart.splice(+d.idx, 1); paintBill(); };
A.cartClear = () => { S.cart = []; paintBill(); };
A.saveSale = async () => {
  const emp = S.emps.find((x) => x.id === S.sellEmp);
  if (!emp) return toast("امسح بادج الموظف أولاً");
  if (!S.cart.length) return toast("الفاتورة فاضية");
  const items = [], deltas = {};
  let total = 0, cost = 0;
  for (const l of S.cart) {
    const p = S.products.find((x) => x.id === l.pid);
    if (!p) return toast("مادة غير موجودة بالجرد");
    const u = unitInfo(p, l.unit), line = u.price * l.qty;
    total += line; cost += u.cost * l.qty;
    deltas[p.id] = (deltas[p.id] || 0) - u.strips * l.qty;
    items.push({ pid: p.id, name: p.name, unit: l.unit, qty: l.qty, price: u.price, total: line, cost: u.cost * l.qty });
  }
  const sale = { id: uid(), ms: Date.now(), date: todayStr(), empId: emp.id, empName: emp.name, items, total, cost, profit: total - cost, by: S.email };
  try {
    await DB.commitSale(sale, Object.entries(deltas).map(([id, strips]) => ({ id, strips })));
  } catch (e) {
    const m = String(e.message || "");
    return toast(m.startsWith("NOSTOCK:") ? "المخزون ما يكفي: " + m.slice(8) : "صار خطأ بالحفظ: " + m, 5000);
  }
  S.cart = [];
  toast("✅ انحفظت الفاتورة");
  printHtml(receiptHtml(sale), "وصل");
};
A.receiptPrint = (d) => { const s = S.sales.find((x) => x.id === d.id); if (s) printHtml(receiptHtml(s), "وصل"); };

// cash
A.cashOpen = async () => {
  if (S.role !== "owner") return toast("الصندوق للمالك فقط");
  if (cashNumbers(todayStr()).c.closed) return;
  await DB.put(COL.cash, todayStr(), { opening: num(val("cOpen")) });
  toast("✅ حُفظ الافتتاحي");
};
A.expNew = () => S.role !== "owner" ? toast("المصروفات للمالك فقط") : openModal(`<h2>مصروف جديد</h2><div class="form">
  <label class="full">السبب<input id="xReason" placeholder="مثال: كهرباء، توصيل"></label>
  <label>المبلغ<input id="xAmt" type="number" dir="ltr" inputmode="numeric"></label></div>
  <div class="acts"><button class="btn sec" data-a="close" type="button">إلغاء</button><button class="btn" data-a="expSave" type="button">حفظ</button></div>`);
A.expSave = async () => {
  if (S.role !== "owner") return;
  const amount = num(val("xAmt"));
  if (!amount) return toast("اكتب المبلغ");
  await DB.put(COL.exp, uid(), { date: todayStr(), reason: val("xReason").trim() || "مصروف", amount, by: S.email, ms: Date.now() });
  closeModal(); toast("انحفظ المصروف");
};
A.expDel = async (d) => { if (S.role !== "owner") return; await DB.del(COL.exp, d.id); toast("انحذف"); };
A.cashClose = async () => {
  if (S.role !== "owner") return toast("تسكير الصندوق للمالك فقط");
  const day = todayStr();
  if (cashNumbers(day).c.closed) return toast("الصندوق مسكّر");
  if (!val("cCounted").trim()) return toast("اكتب المبلغ المعدود");
  const n = cashNumbers(day);
  const counted = num(val("cCounted"));
  const diff = counted - n.expected;
  await DB.put(COL.cash, day, { opening: n.opening, inc: n.sales, out: n.out, expected: n.expected, counted, diff, note: val("cNote"), closed: true, by: S.email, ms: Date.now() });
  toast(diff ? `⚠️ فرق: ${money(diff)}` : "✅ الصندوق مطابق");
  printHtml(cashHtml(day), "تسكير الصندوق");
};
A.cashPrint = (d) => {
  if (d.id === todayStr()) return printHtml(cashHtml(d.id), "تسكير");
  const c = S.cash.find((x) => x.id === d.id);
  if (!c) return;
  printHtml(`<div class="rcpt rw80"><div class="c"><b>${esc(S.settings.name || "الصيدلية")}</b><div>تسكير صندوق: ${esc(d.id)}</div></div><table><tbody><tr><td>المبيعات</td><td>${money(c.inc)}</td></tr><tr><td>المصروفات</td><td>${money(c.out)}</td></tr><tr><td>المفروض</td><td>${money(c.expected)}</td></tr><tr><td>المعدود</td><td>${money(c.counted)}</td></tr><tr><td>الفرق</td><td>${c.diff ? money(c.diff) : "مطابق"}</td></tr></tbody></table><div class="sig">${S.settings.signature ? `<img src="${esc(S.settings.signature)}" alt="">` : ""}<div>توقيع صاحب الصيدلية</div></div></div>`, "تسكير");
};

// attendance
A.scanAtt = () => scanOpen("امسح بادج الموظف", (code) => {
  const e = empFromCode(code);
  if (!e) return toast("هذا ليس بادج موظف");
  S.attEmp = e.id; renderAll(); toast("✔ الموظف: " + e.name);
});
A.attMark = (d) => attMark(d.type);

// staff
function empForm(e = {}) {
  DRAFT.photo = e.photo || "";
  openModal(`<h2>${e.id ? "تعديل موظف" : "موظف جديد"}</h2>
    <div class="form">
      <label class="full">الاسم الكامل *<input id="eName" value="${esc(e.name || "")}"></label>
      <label>الوظيفة<input id="eJob" value="${esc(e.job || "")}"></label>
      <label>الهاتف<input id="ePhone" dir="ltr" value="${esc(e.phone || "")}"></label>
      <label class="full">الصورة<div class="row">${photoHtml(e)}<label class="btn sec sm" style="cursor:pointer">اختر صورة<input type="file" accept="image/*" data-c="empPhoto" hidden></label></div></label>
    </div>
    ${e.id ? `<p class="muted">رقم البادج: <span dir="ltr">PHE:${esc(e.id)}</span></p>` : ""}
    <div class="acts">${e.id ? `<button class="btn red" data-a="empDel" data-id="${esc(e.id)}" type="button">حذف</button>` : ""}<button class="btn sec" data-a="close" type="button">إلغاء</button><button class="btn" data-a="empSave" data-id="${esc(e.id || "")}" type="button">حفظ</button></div>`);
}
const DRAFT = { photo: "" };
A.empNew = () => empForm({});
A.empEdit = (d) => { const e = S.emps.find((x) => x.id === d.id); if (e) empForm(e); };
A.empSave = async (d) => {
  if (S.role !== "owner") return;
  const name = val("eName").trim();
  if (!name) return toast("اكتب اسم الموظف");
  const id = d.id || uid();
  await DB.put(COL.emps, id, { name, job: val("eJob").trim(), phone: val("ePhone").trim(), photo: DRAFT.photo || "", ms: Date.now() });
  DRAFT.photo = "";
  closeModal(); toast("✅ انحفظ الموظف");
};
A.empDel = async (d) => { if (S.role !== "owner" || !confirm("تحذف هذا الموظف؟")) return; await DB.del(COL.emps, d.id); closeModal(); toast("انحذف"); };
A.badgePrint = (d) => { const e = S.emps.find((x) => x.id === d.id); if (e) printHtml(badgeHtml(e), "بادج"); };
A.badgeAll = () => printHtml(`<div class="lbl-sheet">${S.emps.map(badgeHtml).join("")}</div>`, "بادجات");

// settings
A.setSave = async () => {
  if (S.role !== "owner") return;
  const patch = { name: val("sName").trim(), phone: val("sPhone").trim(), address: val("sAddr").trim(), ownerName: val("sOwner").trim(), receiptW: val("sRW") };
  if (document.getElementById("sLat")) {
    const lat = num(val("sLat")), lng = num(val("sLng"));
    if ((val("sLat") && !Number.isFinite(parseFloat(val("sLat")))) || Math.abs(lat) > 90 || Math.abs(lng) > 180) return toast("إحداثيات غير صحيحة");
    Object.assign(patch, { lat, lng, radius: Math.max(20, num(val("sRad")) || 150) });
  }
  await DB.put(COL.set, "pharmacy", patch);
  toast("✅ انحفظت الإعدادات");
};
A.sigClear = () => { const c = $("#sigPad"); if (c) c.getContext("2d").clearRect(0, 0, c.width, c.height); };
A.sigSave = async () => {
  const c = $("#sigPad");
  if (!c) return;
  await DB.put(COL.set, "pharmacy", { signature: c.toDataURL("image/png") });
  toast("✅ حُفظ التوقيع");
};
C.sigFile = (el) => readImage(el.files[0], 600, (u) => DB.put(COL.set, "pharmacy", { signature: u }).then(() => toast("✅ حُفظ التوقيع")));
C.ownerPhoto = (el) => readImage(el.files[0], 256, (u) => DB.put(COL.set, "pharmacy", { ownerPhoto: u }).then(() => toast("✅ حُفظت الصورة")));
C.empPhoto = (el) => readImage(el.files[0], 256, (u) => {
  DRAFT.photo = u;
  const box = el.closest(".row"); const old = box && box.querySelector("img, .ph");
  const im = document.createElement("img"); im.src = u; im.alt = "";
  if (old) old.replaceWith(im);
  toast("الصورة جاهزة، اضغط حفظ");
});
function readImage(file, maxPx, done) {
  if (!file || !file.type.startsWith("image/")) return toast("اختر ملف صورة");
  const r = new FileReader();
  r.onload = () => {
    const img = new Image();
    img.onload = () => {
      const k = Math.min(1, maxPx / Math.max(img.width, img.height));
      const cv = document.createElement("canvas");
      cv.width = Math.round(img.width * k); cv.height = Math.round(img.height * k);
      cv.getContext("2d").drawImage(img, 0, 0, cv.width, cv.height);
      done(cv.toDataURL(file.type === "image/png" ? "image/png" : "image/jpeg", 0.85));
    };
    img.src = r.result;
  };
  r.readAsDataURL(file);
}
A.locHere = () => {
  if (!navigator.geolocation) return toast("المتصفح ما يدعم الموقع");
  navigator.geolocation.getCurrentPosition((p) => {
    DB.put(COL.set, "pharmacy", { lat: +p.coords.latitude.toFixed(6), lng: +p.coords.longitude.toFixed(6) }).then(() => toast("✅ حُفظ موقع الصيدلية من جهازك الحالي"));
  }, () => toast("ما قدرت أحدد الموقع"), { enableHighAccuracy: true, timeout: 15000 });
};
A.secSave = async () => {
  if (S.role !== "owner") return;
  const code = val("secCode");
  if (code.length < 4) return toast("الكود لازم ٤ أحرف أو أرقام على الأقل");
  const salt = newSalt();
  await DB.put(COL.sec, "security", { salt, hash: await pbkdf2(code, salt), ms: Date.now() });
  const el = $("#secCode"); if (el) el.value = "";
  toast("✅ حُفظ كود البحث السري");
};
A.staffAdd = async () => {
  if (S.role !== "owner") return;
  const em = val("stEmail").trim().toLowerCase();
  if (!/^\S+@\S+\.\S+$/.test(em)) return toast("اكتب إيميل صحيح");
  const list = (S.access.staff || []).map((x) => String(x).toLowerCase());
  if (em === String(S.access.owner || "").toLowerCase()) return toast("هذا إيميل المالك");
  if (!CLOUD) {
    const pw = val("stPass");
    if (pw.length < 6) return toast("كلمة المرور ٦ أحرف على الأقل");
    const a = localAuth(); const salt = newSalt();
    a.accounts = { ...(a.accounts || {}), [em]: { salt, hash: await pbkdf2(pw, salt) } };
    localStorage.setItem(LS_AUTH, JSON.stringify(a));
  }
  if (!list.includes(em)) await DB.put(COL.set, "access", { owner: S.access.owner, staff: [...(S.access.staff || []), em], managers: S.access.managers || [] });
  const p = $("#stPass"); if (p) p.value = "";
  toast("✅ تمت إضافة الحساب");
};
A.staffRemove = async (d) => {
  if (S.role !== "owner" || !confirm("تشيل هذا الحساب من الصيدلية؟")) return;
  await DB.put(COL.set, "access", { owner: S.access.owner, staff: (S.access.staff || []).filter((x) => x !== d.em), managers: S.access.managers || [] });
  if (!CLOUD) { const a = localAuth(); if (a.accounts) delete a.accounts[d.em]; localStorage.setItem(LS_AUTH, JSON.stringify(a)); }
  toast("انشالت");
};
A.localReset = () => {
  if (!confirm("تمسح كل البيانات المحلية على هذا الجهاز (الجرد، المبيعات، الموظفين، الحسابات)؟")) return;
  ["ph_local_db_v1", "ph_local_auth_v1", "ph_last_email"].forEach((k) => localStorage.removeItem(k));
  sessionStorage.removeItem(SS_SESS);
  location.reload();
};
A.pushOn = async () => {
  if (!CLOUD) return toast("الإشعارات تحتاج تفعيل Firebase أولاً");
  if (!CFG.vapidKey) return toast("ضع vapidKey في config.js");
  if (S.role !== "owner" && S.role !== "staff") return;
  try {
    const { getMessaging, getToken, isSupported } = await import(FBU + "firebase-messaging.js");
    if (!(await isSupported())) return toast("جهازك أو متصفحك ما يدعم الإشعارات");
    if ((await Notification.requestPermission()) !== "granted") return toast("لازم تسمح بالإشعارات");
    const reg = await navigator.serviceWorker.ready;
    const token = await getToken(getMessaging(fbApp), { vapidKey: CFG.vapidKey, serviceWorkerRegistration: reg });
    if (!token) return toast("ما انسجل الجهاز");
    await DB.put(COL.dev, token, { token, email: S.email, ms: Date.now() });
    toast("✅ الجهاز مسجّل لإشعارات النفاد");
  } catch (e) { toast("تعذّر تفعيل الإشعارات: " + (e.code || e.message), 5000); }
};

// reports
I.hPeriod = () => paintHidden();
I.wkOff = () => paintWeek();
I.wkOff = () => paintWeek();
function download(name, text) {
  const b = new Blob(["\ufeff" + text], { type: "text/csv;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(b); a.download = name; document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
const csvCell = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
A.csvSales = () => {
  const rows = [["التاريخ", "الوقت", "الموظف", "المادة", "الوحدة", "الكمية", "السعر", "المجموع"]];
  S.sales.slice().sort((a, b) => a.ms - b.ms).forEach((s) => s.items.forEach((it) => rows.push([s.date, fmtDT(s.ms), s.empName, it.name, UNIT_AR[it.unit], it.qty, it.price, it.total])));
  download(`sales-${todayStr()}.csv`, rows.map((r) => r.map(csvCell).join(",")).join("\n"));
};
A.csvStock = () => {
  const rows = [["المادة", "الباركود", "الكمية (شرائط)", "الكمية", "سعر الشريط", "سعر الباكيت", "سعر الكارتونة", "التكلفة/كارتونة"]];
  S.products.forEach((p) => rows.push([p.name, p.barcode, p.qty, fmtQty(p, p.qty), unitInfo(p, "strip").price, unitInfo(p, "packet").price, unitInfo(p, "carton").price, p.costCarton]));
  download(`stock-${todayStr()}.csv`, rows.map((r) => r.map(csvCell).join(",")).join("\n"));
};

/* ---------- inputs ---------- */
I.invQ = (el) => { S.invQ = el.value; paintInv(); };
let gsT = 0;
document.getElementById("gsearch").addEventListener("input", (e) => {
  const v = e.target.value.trim();
  clearTimeout(gsT);
  gsT = setTimeout(async () => {
    if (v.length >= 4 && S.security && (await checkSecret(v))) { e.target.value = ""; return openHidden(); }
    if (!v || !S.email || S.role === "none" || !S.role) return;
    if (S.tab !== "inv") S.tab = "inv";
    S.invQ = v; renderAll();
    const inp = document.getElementById("gsearch"); if (inp) inp.focus();
  }, 350);
});

document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-a]");
  if (!el) return;
  const fn = A[el.dataset.a];
  if (fn) { e.preventDefault(); try { const r = fn(el.dataset, el, e); if (r && r.catch) r.catch(showErr); } catch (err) { showErr(err); } }
});
function showErr(err) {
  const m = String(err && (err.message || err) || "");
  toast(m.startsWith("ROLE:") ? "🔒 هذا الإجراء للمالك فقط" : "صار خطأ: " + (err.code || m), 5000);
}
window.addEventListener("unhandledrejection", (e) => { showErr(e.reason); e.preventDefault(); });
document.addEventListener("input", (e) => {
  const t = e.target;
  if (t.dataset && t.dataset.i && I[t.dataset.i]) I[t.dataset.i](t);
});
document.addEventListener("change", (e) => {
  const t = e.target;
  if (t.dataset && t.dataset.c && C[t.dataset.c] && t.files) { C[t.dataset.c](t); t.value = ""; }
});
["pointerdown", "keydown"].forEach((ev) => document.addEventListener(ev, () => { if (S.hidden) resetHidTimer(); }));

// login form
$("#lform").addEventListener("submit", async (e) => {
  e.preventDefault();
  const email = $("#lemail").value.trim().toLowerCase(), pw = $("#lpass").value;
  $("#lerr").textContent = "";
  try {
    if (setupMode) {
      if (pw !== $("#lpass2").value) throw new Error("mismatch");
      if (pw.length < 6) throw new Error("short");
      await localSetupOwner(email, pw);
    } else await signIn(email, pw);
    localStorage.setItem(LS_LAST, email);
    $("#lpass").value = ""; $("#lpass2").value = "";
  } catch (err) {
    const c = String(err.code || err.message || "");
    $("#lerr").textContent =
      err.message === "mismatch" ? "كلمتا المرور غير متطابقتين" :
      err.message === "short" ? "كلمة المرور لازم ٦ أحرف على الأقل" :
      c.includes("local/no-account") ? "هذا الإيميل غير مسجّل على هذا الجهاز" :
      c.includes("local/bad-pass") ? "كلمة المرور غير صحيحة" :
      c.includes("invalid-credential") || c.includes("wrong-password") || c.includes("user-not-found") ? "البريد أو كلمة المرور غير صحيحة" :
      c.includes("too-many-requests") ? "محاولات كثيرة. انتظر قليلاً" :
      "صار خطأ بالدخول: " + c;
  }
});
$("#lforgot").addEventListener("click", async () => {
  const em = $("#lemail").value.trim();
  if (!em) return ($("#lerr").textContent = "اكتب إيميلك أولاً");
  if (!CLOUD) return ($("#lerr").textContent = "استعادة كلمة المرور تتوفر بعد ربط التطبيق بالسحابة");
  try { const { sendPasswordResetEmail } = await import(FBU + "firebase-auth.js"); await sendPasswordResetEmail(fsAuth, em); $("#lerr").textContent = "✅ أرسلنا رابط تغيير كلمة المرور لإيميلك. افتح الرسالة واتبع الخطوات، ثم ارجع وسجّل دخولك."; }
  catch (err) {
    const c = String(err.code || err.message || "");
    $("#lerr").textContent = c.includes("invalid-email") ? "الإيميل غير صحيح" :
      c.includes("user-not-found") ? "هذا الإيميل غير مسجّل بالتطبيق" :
      c.includes("too-many-requests") ? "محاولات كثيرة، انتظر قليلاً ثم حاول مرة ثانية" :
      "ما قدرنا نرسل الرابط الآن، تأكد من الاتصال بالإنترنت وحاول مرة ثانية";
  }
});

/* ---------- refresh (F5, pull-down, menu) ---------- */
async function refreshApp() {
  toast("جاري التحديث…", 1500);
  try { const reg = await navigator.serviceWorker?.getRegistration(); await reg?.update(); } catch (e) { /* offline */ }
  try { const ks = await caches.keys(); await Promise.all(ks.map((k) => caches.delete(k))); } catch (e) { /* ignore */ }
  setTimeout(() => location.reload(), 250);
}
window.addEventListener("keydown", (e) => {
  if (e.key === "F5" || ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "r")) { e.preventDefault(); refreshApp(); }
});
let pullY0 = null, pullDy = 0;
window.addEventListener("touchstart", (e) => { pullY0 = (window.scrollY <= 0 && e.touches.length === 1) ? e.touches[0].clientY : null; pullDy = 0; }, { passive: true });
window.addEventListener("touchmove", (e) => {
  if (pullY0 === null) return;
  pullDy = e.touches[0].clientY - pullY0;
  const ptr = $("#ptr");
  ptr.classList.toggle("go", pullDy > 20);
  ptr.style.transform = `translate(-50%, ${Math.min(pullDy * 0.5, 90) - 44}px)`;
}, { passive: true });
window.addEventListener("touchend", () => {
  const ok = pullY0 !== null && pullDy * 0.5 >= 90;
  pullY0 = null;
  const ptr = $("#ptr"); ptr.classList.remove("go"); ptr.style.transform = "";
  if (ok) refreshApp();
});

/* ---------- boot ---------- */
(async function boot() {
  const intro = $("#intro");
  if (document.documentElement.classList.contains("no-intro")) {
    intro?.remove();
  } else {
    try { sessionStorage.setItem("ph_intro_seen", "1"); } catch (e) { /* ignore */ }
    const hideIntro = () => { intro.classList.add("out"); setTimeout(() => intro.remove(), 900); };
    $("#iskip").addEventListener("click", hideIntro);
    setTimeout(hideIntro, 3200);
  }
  if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "localhost" || location.hostname === "127.0.0.1")) {
    navigator.serviceWorker.register("sw.js").catch(() => {});
    let rl = false; const had = !!navigator.serviceWorker.controller;
    navigator.serviceWorker.addEventListener("controllerchange", () => { if (!rl && had) { rl = true; location.reload(); } });
  }
  try {
    if (CLOUD) await initCloud();
    else {
      authReady = true;
      const s = sessionStorage.getItem(SS_SESS);
      if (s && localAccounts()[s]) onSession(s); else route();
    }
  } catch (e) {
    authReady = true;
    show("app", false); show("login", true);
    $("#lerr").textContent = "تعذّر الاتصال بالسحابة: " + (e.message || e);
  }
})();
