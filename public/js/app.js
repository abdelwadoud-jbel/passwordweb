import { initializeApp } from "https://www.gstatic.com/firebasejs/11.6.1/firebase-app.js";
import { getAuth, createUserWithEmailAndPassword, signInWithEmailAndPassword, sendPasswordResetEmail, signOut, onAuthStateChanged, updatePassword, deleteUser, EmailAuthProvider, reauthenticateWithCredential } from "https://www.gstatic.com/firebasejs/11.6.1/firebase-auth.js";
import { getFirestore, collection, doc, getDoc, setDoc, updateDoc, deleteDoc, getDocs, onSnapshot, serverTimestamp, query, where } from "https://www.gstatic.com/firebasejs/11.6.1/firebase-firestore.js";

const app = initializeApp({ apiKey: "AIzaSyAzbTpw7p17k11QwnDSijm1sE3pVUdDKMc", authDomain: "my-web-app-ece2b.firebaseapp.com", projectId: "my-web-app-ece2b", storageBucket: "my-web-app-ece2b.firebasestorage.app", messagingSenderId: "203232246272", appId: "1:203232246272:web:3fdf11e0d54c4acd0ab6e5", measurementId: "G-K1FFH2JDCY" });
const auth = getAuth(app), db = getFirestore(app);
const $ = s => document.querySelector(s), enc = new TextEncoder(), dec = new TextDecoder();
const S = { user: null, dek: null, meta: null, entries: [], cat: "*", cats: [], leaks: {}, conns: [], bridgeErr: 0, unsub: null, lockT: null, mode: "unlock" };
const DEF = [["عام", "#d8a94a"], ["بريد", "#4aa8e0"], ["مال", "#5fc59a"], ["عمل", "#a58af0"], ["اجتماعي", "#e87aa5"], ["ترفيه", "#e8895a"]].map(([n, c]) => ({ id: n, name: n, color: c }));
const PAL = ["#d8a94a", "#4aa8e0", "#5fc59a", "#a58af0", "#e87aa5", "#e8895a", "#e5645a", "#7bd0d6", "#b7c94a", "#9aa7b4"];
S.cats = DEF.map(c => ({ ...c }));
let P = { lock: 5, clip: 20, hide: 1, glen: 20, sym: 1, view: "list", theme: "dark", accent: "", dense: 0, sort: "new" }; try { Object.assign(P, JSON.parse(localStorage.getItem("vp") || "{}")); } catch {}
try { if (localStorage.getItem("vt") === "light" && !JSON.parse(localStorage.getItem("vp") || "{}").theme) P.theme = "light"; } catch {}
let scanning = false, brMsg = "";
const savePrefs = () => { try { localStorage.setItem("vp", JSON.stringify(P)); } catch {} };
const catOf = id => S.cats.find(c => c.id === id);
const ITER = 600000;
const mcpOrigin = () => String(P.mcpOrigin || "").replace(/\/+$/, ""); // عنوان خادم MCP (يُحفظ من الإعدادات)

/* ---------- أدوات ---------- */
const b64 = u => btoa(String.fromCharCode(...u)), unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const esc = v => String(v ?? "").replace(/[&<>"']/g, ch => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
let tt; const toast = (m, e) => { const t = $("#toast"); clearTimeout(tt); t.textContent = m; t.className = "toast show" + (e ? " err" : ""); tt = setTimeout(() => t.className = "toast", 3200); };
const say = (el, m, ok) => { el.textContent = m; el.className = "msg" + (ok ? " ok" : ""); };
const ERR = { "auth/invalid-credential": "البريد أو كلمة المرور غير صحيحين.", "auth/email-already-in-use": "هذا البريد مسجّل مسبقاً.", "auth/weak-password": "كلمة المرور ضعيفة.", "auth/too-many-requests": "محاولات كثيرة، حاول لاحقاً.", "auth/network-request-failed": "تحقق من الاتصال بالإنترنت.", "auth/requires-recent-login": "سجّل الدخول من جديد ثم أعد المحاولة.", "auth/invalid-email": "صيغة البريد غير صحيحة.", "permission-denied": "رُفض الوصول: انشر ملف firestore.rules في Firebase Console ثم أعد المحاولة." };
const fe = e => ERR[e.code] || ERR[(e.code || "").replace("firestore/", "")] || `حدث خطأ: ${e.message}`;
addEventListener("unhandledrejection", e => toast(fe(e.reason || {}), 1));
function strength(p) { let pool = 0; if (/[a-z]/.test(p)) pool += 26; if (/[A-Z]/.test(p)) pool += 26; if (/\d/.test(p)) pool += 10; if (/[^\w]/.test(p)) pool += 32; const bits = p.length * Math.log2(pool || 1); return { bits, lvl: bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4 }; }
function gen(n) { const c = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789" + (P.sym ? "!@#$%^&*_-+=" : ""); let o = ""; while (o.length < n) { const v = crypto.getRandomValues(new Uint32Array(1))[0]; if (v < 4294967296 - (4294967296 % c.length)) o += c[v % c.length]; } return o; }
async function copy(t, m) { try { await navigator.clipboard.writeText(t); toast(P.clip ? m + ` (تُمسح بعد ${P.clip} ثانية)` : m); if (P.clip) setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), P.clip * 1000); } catch { toast("تعذّر النسخ", 1); } }

/* ---------- التشفير: DEK عشوائي ملفوف بمفتاح الكلمة الرئيسية ومفتاح الاسترداد ---------- */
async function kek(pw, salt, iter) { const m = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveKey"]); return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: iter, hash: "SHA-256" }, m, { name: "AES-GCM", length: 256 }, false, ["wrapKey", "unwrapKey"]); }
const rkKey = raw => crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["wrapKey", "unwrapKey"]);
async function wrap(dek, k) { const iv = rnd(12); return { iv: b64(iv), ct: b64(new Uint8Array(await crypto.subtle.wrapKey("raw", dek, k, { name: "AES-GCM", iv }))) }; }
const unwrap = (w, k) => crypto.subtle.unwrapKey("raw", unb64(w.ct), k, { name: "AES-GCM", iv: unb64(w.iv) }, "AES-GCM", true, ["encrypt", "decrypt"]);
const metaRef = () => doc(db, "users", S.user.uid);
const vaultCol = () => collection(db, "users", S.user.uid, "vault");
const aad = id => ({ additionalData: enc.encode(`${S.user.uid}:${id}`) });
async function seal(id, obj) { const iv = rnd(12); const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, ...aad(id) }, S.dek, enc.encode(JSON.stringify(obj))); return { v: 2, cipherText: b64(new Uint8Array(ct)), iv: b64(iv) }; }
async function open(id, d) { if (d.v === 2) return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(d.iv), ...aad(id) }, S.dek, unb64(d.cipherText)))); return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(d.iv) }, await legacyKey(), unb64(d.cipherText)))); }
async function legacyKey() { const m = await crypto.subtle.importKey("raw", enc.encode(`vault-key-${S.user.uid}-2026`), "PBKDF2", false, ["deriveKey"]); return crypto.subtle.deriveKey({ name: "PBKDF2", salt: enc.encode(`vault-salt-${S.user.uid}`), iterations: 100000, hash: "SHA-256" }, m, { name: "AES-GCM", length: 256 }, false, ["decrypt"]); }


/* ---------- قرص الخزنة ---------- */
const NS = "http://www.w3.org/2000/svg";
function dialInit() {
  document.querySelectorAll(".dial").forEach(svg => {
    let t = ""; for (let i = 0; i < 60; i++) { const a = i * 6, big = i % 5 === 0; t += `<line x1="100" y1="${big ? 22 : 26}" x2="100" y2="34" stroke="currentColor" stroke-width="${big ? 2.4 : 1.2}" transform="rotate(${a} 100 100)"/>`; }
    svg.innerHTML = `<defs><linearGradient id="g${svg.parentNode.parentNode.id}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#f6dc94"/><stop offset=".5" stop-color="#c9973a"/><stop offset="1" stop-color="#7d5518"/></linearGradient></defs><circle cx="100" cy="100" r="96" fill="url(#g${svg.parentNode.parentNode.id})"/><circle cx="100" cy="100" r="84" fill="#0d151d"/><g class="ring" style="color:#d8a94a">${t}<text x="100" y="62" fill="#d8a94a" font-size="13" text-anchor="middle">0</text><text x="138" y="104" fill="#d8a94a" font-size="13" text-anchor="middle">25</text><text x="100" y="146" fill="#d8a94a" font-size="13" text-anchor="middle">50</text><text x="62" y="104" fill="#d8a94a" font-size="13" text-anchor="middle">75</text></g><circle cx="100" cy="100" r="34" fill="url(#g${svg.parentNode.parentNode.id})"/><circle cx="100" cy="100" r="8" fill="#0d151d"/><path d="M100 2 L108 18 L92 18Z" fill="#e5645a"/>`;
  });
}
const turn = (n) => document.querySelectorAll(".dial .ring").forEach(r => r.style.transform = `rotate(${n}deg)`);
document.addEventListener("input", e => { if (e.target.type === "password" || e.target.type === "email") turn(e.target.value.length * 27); });
function openDoor(cb) { const d = $("#gate .door"), ds = document.querySelectorAll(".dial"); ds.forEach(x => x.classList.add("spin")); turn(360); d.classList.add("open"); setTimeout(() => { d.classList.remove("open"); ds.forEach(x => x.classList.remove("spin")); turn(0); cb(); }, 450); }
dialInit();

/* ---------- البوابة: إنشاء/فتح الخزنة ---------- */
function show(id) { for (const x of ["#auth", "#gate", "#app"]) $(x).classList.toggle("hidden", x !== id); }
function gate(mode) {
  S.mode = mode; const setup = mode === "setup", rec = mode === "recover";
  $("#gT").textContent = setup ? "أنشئ كلمتك الرئيسية" : rec ? "افتح بمفتاح الاسترداد" : "افتح الخزنة";
  $("#gD").textContent = setup ? "هي التي تشفّر بياناتك. لا تُرسل إلى أي خادم ولا يمكن استرجاعها بدون مفتاح الاسترداد." : rec ? "الصق مفتاح الاسترداد، ثم ستضع كلمة رئيسية جديدة." : "أدخل كلمتك الرئيسية.";
  $("#gP").placeholder = rec ? "مفتاح الاسترداد" : setup ? "الكلمة الرئيسية (10 أحرف فأكثر)" : "الكلمة الرئيسية"; $("#gP").type = "password"; document.querySelectorAll("#gate .eye").forEach(b => b.textContent = "إظهار");
  $("#gP2").classList.toggle("hidden", !setup); $("#gM").classList.toggle("hidden", !setup);
  $("#gB").textContent = setup ? "إنشاء الخزنة" : "فتح"; $("#recBtn").classList.toggle("hidden", setup || rec);
  $("#fGate").reset(); say($("#gMsg"), ""); show("#gate"); $("#gP").focus();
}
$("#gP").addEventListener("input", e => { if (S.mode === "setup") $("#gM").value = strength(e.target.value).lvl; });
$("#recBtn").onclick = () => gate("recover"); $("#gOut").onclick = () => signOut(auth);
$("#fGate").onsubmit = async e => {
  e.preventDefault(); const pw = $("#gP").value, m = $("#gMsg"), btn = $("#gB"); btn.disabled = true; say(m, "جارٍ المعالجة…", 1);
  try {
    if (S.mode === "setup") {
      if (pw.length < 10) return say(m, "الكلمة الرئيسية 10 أحرف على الأقل.");
      if (pw !== $("#gP2").value) return say(m, "الكلمتان غير متطابقتين.");
      const dek = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
      const rk = rnd(32), salt = rnd(16);
      S.meta = { v: 1, salt: b64(salt), iter: ITER, w: await wrap(dek, await kek(pw, salt, ITER)), r: await wrap(dek, await rkKey(rk)) };
      await setDoc(metaRef(), S.meta); S.dek = dek;
      $("#recKey").textContent = b64(rk).match(/.{1,8}/g).join("-"); $("#rec").showModal();
    } else if (S.mode === "recover") {
      let raw; try { raw = unb64(pw.replace(/-|\s/g, "")); } catch { return say(m, "مفتاح غير صالح."); }
      let dek; try { dek = await unwrap(S.meta.r, await rkKey(raw)); } catch { return say(m, "مفتاح الاسترداد غير صحيح."); }
      S.dek = dek; const np = prompt("اختر كلمة رئيسية جديدة (10 أحرف فأكثر):"); if (!np || np.length < 10) { S.dek = null; return say(m, "لم تُحدَّث الكلمة الرئيسية."); }
      await rewrap(np); openDoor(enter);
    } else {
      let dek; try { dek = await unwrap(S.meta.w, await kek(pw, unb64(S.meta.salt), S.meta.iter)); } catch { return say(m, "الكلمة الرئيسية غير صحيحة."); }
      S.dek = dek; openDoor(enter);
    }
  } catch (err) { say(m, fe(err)); } finally { btn.disabled = false; }
};
$("#recCopy").onclick = () => copy($("#recKey").textContent, "تم نسخ المفتاح");
$("#recOk").onclick = () => { $("#rec").close(); $("#recKey").textContent = ""; if (!S.unsub) openDoor(enter); };
async function rewrap(np) { const salt = rnd(16); S.meta = { ...S.meta, salt: b64(salt), iter: ITER, w: await wrap(S.dek, await kek(np, salt, ITER)) }; await setDoc(metaRef(), S.meta); }

/* ---------- الخزنة ---------- */
function enter() {
  $("#who").textContent = S.user.email; show("#app"); view("v"); armLock(); S.unsub?.(); startBridge();
  S.unsub = onSnapshot(vaultCol(), async snap => {
    const out = [];
    for (const d of snap.docs) { const x = d.data(); if (d.id === "_cats") { try { S.cats = (await open(d.id, x)).list || []; } catch {} continue; } if (d.id === "_mcp") { try { const mm = Object.assign(defMcp(), await open(d.id, x)); if (Date.now() > (S.mcpHold || 0)) S.mcp = mm; } catch {} continue; } try { const e = await open(d.id, x); out.push({ ...e, id: d.id, t: x.updatedAt?.toMillis?.() ?? Date.now() }); if (x.v !== 2) upgrade(d.id, e, x); } catch { console.warn("تعذّر فك تشفير سجل", d.id); } }
    S.entries = out.sort((a, b) => b.t - a.t); render();
  }, e => toast(fe(e), 1));
}
async function upgrade(id, e, x) { try { await setDoc(doc(db, "users", S.user.uid, "vault", id), { ...(await seal(id, e)), createdAt: x.createdAt ?? serverTimestamp(), updatedAt: x.updatedAt ?? serverTimestamp() }); } catch (err) { console.warn(err); } }
function lock() { S.unsub?.(); S.unsub = null; stopBridge(); S.dek = null; S.mcp = defMcp(); S.entries = []; S.leaks = {}; brMsg = ""; $("#grid").innerHTML = ""; $("#dlg").close(); if (S.user && S.meta) gate("unlock"); }
function armLock() { clearTimeout(S.lockT); if (P.lock) S.lockT = setTimeout(lock, P.lock * 60000); }
["pointerdown", "keydown"].forEach(ev => addEventListener(ev, () => S.dek && armLock()));
document.addEventListener("visibilitychange", () => { if (document.hidden && S.dek && P.lock && P.hide) { clearTimeout(S.lockT); S.lockT = setTimeout(lock, 60000); } else if (S.dek) armLock(); });

function render() {
  const lk = e => { const x = S.leaks[e.id]; return x && x.pw === e.password ? x.n : 0; }; const leakN = S.entries.filter(lk).length; if (S.cat === "!" && !leakN) S.cat = "*";
  if (!["*", "★", "", "!"].includes(S.cat) && !catOf(S.cat)) S.cat = "*";
  const q = $("#q").value.trim().toLowerCase(), cnt = {}; S.entries.forEach(e => { cnt[e.password] = (cnt[e.password] || 0) + 1; });
  const weak = S.entries.filter(e => strength(e.password).lvl <= 1).length, dup = S.entries.filter(e => cnt[e.password] > 1).length, tot = S.entries.length;
  $("#nAll").textContent = tot; $("#nWeak").textContent = weak; $("#nDup").textContent = dup; $("#nFav").textContent = S.entries.filter(e => e.fav).length; $("#tWeak").classList.toggle("w", weak > 0); $("#tDup").classList.toggle("w", dup > 0);
  const sc = tot ? Math.max(0, Math.round(100 * (1 - (weak + dup * .7 + leakN) / tot))) : 100;
  $("#score").style.setProperty("--p", sc); $("#scoreN").textContent = sc; $("#scoreT").textContent = !tot ? "أضف أول حساب لتبدأ" : sc >= 90 && !leakN ? "ممتازة، لا مشاكل تُذكر" : weak + dup + leakN ? `عالج ${weak} ضعيفة و${dup} مكررة${leakN ? " و" + leakN + " مسرّبة" : ""} لترفع النتيجة` : "جيدة";
  const num = f => S.entries.filter(f).length;
  const items = [{ id: "*", name: "الكل", n: tot }, { id: "★", name: "★ المفضلة", n: num(e => e.fav) }, ...S.cats.map(c => ({ ...c, n: num(e => e.cat === c.id) }))];
  const un = num(e => !catOf(e.cat)); if (un && S.cats.length) items.push({ id: "", name: "بدون تصنيف", n: un }); if (leakN) items.push({ id: "!", name: "⚠ مسرّبة", n: leakN, color: "#e5645a" });
  $("#chips").innerHTML = items.map(i => `<button class="${i.id === S.cat ? "on" : ""}" data-c="${esc(i.id)}"><span class="dot" data-col="${esc(i.color || "")}"></span><span class="nm">${esc(i.name)}</span><em>${i.n}</em></button>`).join("") + '<button class="addcat" data-c="__add">+ تصنيف جديد</button>';
  $("#grid").className = "grid" + (P.view === "list" ? " list" : ""); $("#bView").textContent = P.view === "list" ? "▦ بطاقات" : "☰ قائمة";
  const inCat = e => S.cat === "*" || (S.cat === "★" ? e.fav : S.cat === "!" ? lk(e) : S.cat === "" ? !catOf(e.cat) : e.cat === S.cat);
  const list = S.entries.filter(e => inCat(e) && `${e.service} ${e.username} ${e.notes} ${e.url}`.toLowerCase().includes(q)).sort((a, b) => (b.fav ? 1 : 0) - (a.fav ? 1 : 0) || (P.sort === "name" ? (a.service || "").localeCompare(b.service || "", "ar") : P.sort === "old" ? a.t - b.t : b.t - a.t));
  $("#empty").classList.toggle("hidden", list.length > 0); $("#empty").textContent = tot ? "لا نتائج. جرّب بحثاً أو تصنيفاً آخر." : "الخزنة فارغة. أضف أول حساب ليُحفظ مشفّراً.";
  $("#grid").innerHTML = (P.view === "list" && list.length ? '<div class="lhead"><span>الحساب</span><span>كلمة المرور</span><span>التصنيف</span><span>الإجراءات</span></div>' : "") + list.map(e => { const l = strength(e.password).lvl, c = catOf(e.cat); return `<article class="card" data-col="${esc(c ? c.color : "")}"><div class="head"><i class="av">${esc((e.service || "?").trim().charAt(0).toUpperCase())}</i><div><h3 title="${esc("آخر تعديل: " + new Date(e.t).toLocaleDateString("ar") + (e.notes ? " — " + e.notes : ""))}">${esc(e.service)}</h3><div class="u">${esc(e.username)}</div></div><button class="fav" data-a="fav" data-id="${e.id}" aria-label="مفضلة">${e.fav ? "★" : "☆"}</button></div><div class="pw" data-a="cp" data-id="${e.id}" title="اضغط للنسخ"><code data-p="${e.id}">••••••••••••</code><span class="sb l${l}"></span></div><div class="meta">${c ? `<span class="tag">${esc(c.name)}</span>` : ""}${l <= 1 ? '<span class="flag">ضعيفة</span>' : ""}${Date.now() - e.t > 365 * 864e5 ? '<span class="flag old" title="لم تُحدَّث منذ أكثر من سنة">قديمة</span>' : ""}${lk(e) ? `<span class="flag leak" title="ظهرت في تسريبات ${lk(e)} مرة">مسرّبة</span>` : ""}${cnt[e.password] > 1 ? '<span class="flag">مكررة</span>' : ""}</div><div class="acts"><button class="btn small" data-a="cp" data-id="${e.id}">نسخ</button><button class="ghost" data-a="cu" data-id="${e.id}">المستخدم</button><button class="ghost" data-a="sh" data-id="${e.id}">إظهار</button>${/^https?:\/\//.test(e.url || "") ? `<a class="ghost" href="${esc(e.url)}" target="_blank" rel="noopener noreferrer">فتح</a>` : ""}<button class="ghost" data-a="ed" data-id="${e.id}">تعديل</button><button class="ghost" data-a="rm" data-id="${e.id}">حذف</button></div></article>`; }).join("");
  document.querySelectorAll("#chips [data-col], #grid [data-col]").forEach(el => { if (el.dataset.col) el.style.setProperty("--c", el.dataset.col); });
  if (!$("#catMgr").contains(document.activeElement)) $("#catMgr").innerHTML = S.cats.length ? S.cats.map((c, i) => `<div class="catrow" data-i="${i}"><input type="color" data-k="col" value="${esc(c.color)}" aria-label="اللون"><input data-k="name" value="${esc(c.name)}" maxlength="24" aria-label="الاسم"><button class="ghost" data-k="up" aria-label="أعلى">▲</button><button class="ghost" data-k="dn" aria-label="أسفل">▼</button><button class="ghost" data-k="del">حذف</button></div>`).join("") : '<p class="mut">لا توجد تصنيفات. أضف تصنيفك الأول بالأسفل.</p>';
  const bad = S.entries.filter(e => lk(e) || strength(e.password).lvl <= 1 || cnt[e.password] > 1 || Date.now() - e.t > 365 * 864e5);
  $("#audit").innerHTML = bad.length ? bad.map(e => `<div class="arow"><span>${esc(e.service)} <small>${lk(e) ? "مسرّبة " : ""}${strength(e.password).lvl <= 1 ? "ضعيفة " : ""}${cnt[e.password] > 1 ? "مكررة " : ""}${Date.now() - e.t > 365 * 864e5 ? "قديمة" : ""}</small></span><button class="ghost" data-id="${e.id}">تعديل</button></div>`).join("") : '<p class="mut">لا توجد مشاكل، خزنتك بحالة جيدة.</p>';
  $("#accI").textContent = `${S.user?.email || ""} · ${tot} سجل`;
  if (!scanning) $("#brSt").textContent = leakN ? `وُجدت ${leakN} كلمة مسرّبة، غيّرها فوراً` : brMsg || (P.brLast ? "آخر فحص: " + new Date(P.brLast).toLocaleDateString("ar") : "");
  $("#bBreachReset").classList.toggle("hidden", !leakN); renderAi();
  const stale = tot && !scanning && (!P.brLast || Date.now() - P.brLast > 30 * 864e5) && Date.now() - (P.brSnooze || 0) > 7 * 864e5, nb = $("#note");
  nb.className = "note" + (leakN ? " bad" : stale ? "" : " hidden");
  if (leakN) { $("#noteTxt").textContent = `⚠ ${leakN} من كلمات مرورك ظهرت في تسريبات معروفة، غيّرها فوراً.`; $("#noteA").textContent = "عرضها"; $("#noteA").dataset.k = "show"; $("#noteB").textContent = "إعادة تعيين"; $("#noteB").dataset.k = "reset"; }
  else if (stale) { $("#noteTxt").textContent = P.brLast ? "مرّ أكثر من 30 يوماً على آخر فحص للتسريبات." : "لم تفحص كلمات مرورك ضد التسريبات المعروفة بعد."; $("#noteA").textContent = "افحص الآن"; $("#noteA").dataset.k = "scan"; $("#noteB").textContent = "لاحقاً"; $("#noteB").dataset.k = "snooze"; }
}
$("#chips").onclick = e => { const c = e.target.closest("[data-c]")?.dataset.c; if (c === "__add") { addCat(); return; } if (c !== undefined) { S.cat = c; view("v"); render(); } };
$("#q").oninput = render;
$("#grid").onclick = async e => {
  const b = e.target.closest("[data-a]"); if (!b) return; const en = S.entries.find(x => x.id === b.dataset.id); if (!en) return; const a = b.dataset.a;
  if (a === "cp") copy(en.password, "تم نسخ كلمة المرور"); if (a === "cu") copy(en.username, "تم نسخ المستخدم");
  if (a === "sh") { const c = document.querySelector(`[data-p="${en.id}"]`), v = c.textContent === "••••••••••••"; c.textContent = v ? en.password : "••••••••••••"; b.textContent = v ? "إخفاء" : "إظهار"; if (v) setTimeout(() => { c.textContent = "••••••••••••"; b.textContent = "إظهار"; }, 15000); }
  if (a === "ed") edit(en);
  if (a === "fav") { try { const { id, t, ...rest } = en; rest.fav = !en.fav; await updateDoc(doc(db, "users", S.user.uid, "vault", id), { ...(await seal(id, rest)), updatedAt: serverTimestamp() }); } catch (err) { toast(fe(err), 1); } }
  if (a === "rm" && confirm(`حذف «${en.service}» نهائياً؟`)) { try { await deleteDoc(doc(db, "users", S.user.uid, "vault", en.id)); toast("تم حذف السجل"); } catch (err) { toast(fe(err), 1); } }
};

/* ---------- نافذة السجل ---------- */
let editing = null;
function edit(en) {
  editing = en || null; $("#fE").reset(); fillCats(en ? (catOf(en.cat) ? en.cat : "") : (S.cats[0]?.id ?? "")); $("#eL").value = P.glen; $("#eLo").textContent = P.glen; $("#eT").textContent = en ? "تعديل الحساب" : "إضافة حساب";
  if (en) { $("#eS").value = en.service; $("#eU").value = en.username; $("#eP").value = en.password; $("#eW").value = en.url || ""; $("#eN").value = en.notes || ""; }
  $("#eP").type = "password"; $("#eM").value = strength($("#eP").value).lvl; $("#dlg").showModal();
}
$("#bAdd").onclick = () => edit(); $("#eX").onclick = () => $("#dlg").close();
$("#eP").oninput = e => $("#eM").value = strength(e.target.value).lvl;
$("#eShow").onclick = () => { const p = $("#eP"); p.type = p.type === "password" ? "text" : "password"; };
$("#eL").oninput = e => $("#eLo").textContent = e.target.value;
$("#eGen").onclick = () => { const p = $("#eP"); p.value = gen(+$("#eL").value); p.type = "text"; $("#eM").value = strength(p.value).lvl; };
$("#fE").onsubmit = async e => {
  e.preventDefault(); const id = editing ? editing.id : doc(vaultCol()).id;
  const o = { service: $("#eS").value.trim(), username: $("#eU").value.trim(), password: $("#eP").value, url: $("#eW").value.trim(), cat: $("#eC").value, notes: $("#eN").value.trim(), fav: editing?.fav || false };
  try { const s = await seal(id, o), r = doc(db, "users", S.user.uid, "vault", id); if (editing) await updateDoc(r, { ...s, updatedAt: serverTimestamp() }); else await setDoc(r, { ...s, createdAt: serverTimestamp(), updatedAt: serverTimestamp() }); $("#dlg").close(); toast(editing ? "تم تحديث الحساب" : "تم حفظ الحساب مشفّراً"); } catch (err) { toast(fe(err), 1); }
};

/* ---------- التنقل والإعدادات ---------- */
function view(v) { $("#vaultV").classList.toggle("hidden", v !== "v"); $("#setV").classList.toggle("hidden", v === "v"); }
$("#bSet").onclick = () => view("s"); $("#bBack").onclick = () => view("v"); $("#bLock").onclick = lock; $("#bOut").onclick = () => signOut(auth);
$("#bTheme").onclick = () => { P.theme = document.documentElement.dataset.t === "light" ? "dark" : "light"; savePrefs(); $("#pTheme").value = P.theme; applyLook(); };

$("#bExp").onclick = () => { if (!confirm("الملف سيحوي كلمات مرورك بنص واضح. متابعة؟")) return; const data = { v: 2, cats: S.cats, entries: S.entries.map(({ id, t, ...r }) => r) }; const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" })); a.download = "vault-backup.json"; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); };
$("#bImp").onclick = () => $("#fImp").click();
$("#fImp").onchange = async e => { const f = e.target.files[0]; e.target.value = ""; if (!f) return; try { const txt = await f.text(); let jj = {}, arr; if (/\.csv$/i.test(f.name)) arr = parseCsv(txt); else { jj = JSON.parse(txt); arr = Array.isArray(jj) ? jj : jj.entries || []; } toast("جارٍ الاستيراد…"); if (jj.cats) { for (const c of jj.cats) if (c.id && c.name && !catOf(c.id)) S.cats.push({ id: String(c.id).slice(0, 30), name: String(c.name).slice(0, 24), color: /^#[0-9a-f]{6}$/i.test(c.color) ? c.color : "#d8a94a" }); await saveCats(); } let n = 0; for (const o of arr) { if (!o.service || !o.username || !o.password) continue; const id = doc(vaultCol()).id; await setDoc(doc(db, "users", S.user.uid, "vault", id), { ...(await seal(id, { service: String(o.service).slice(0, 80), username: String(o.username).slice(0, 160), password: String(o.password).slice(0, 300), url: String(o.url || "").slice(0, 200), cat: catOf(o.cat) ? o.cat : "", notes: String(o.notes || "").slice(0, 1000), fav: !!o.fav })), createdAt: serverTimestamp(), updatedAt: serverTimestamp() }); n++; } toast(`تم استيراد ${n} من ${arr.length}`); } catch (err) { toast("ملف غير صالح: " + err.message, 1); } };
$("#fMaster").onsubmit = async e => { e.preventDefault(); try { await rewrap($("#mP").value); e.target.reset(); toast("تم تحديث الكلمة الرئيسية. لم تتغير بياناتك."); } catch (err) { toast(fe(err), 1); } };
$("#fAcc").onsubmit = async e => { e.preventDefault(); try { await reauthenticateWithCredential(S.user, EmailAuthProvider.credential(S.user.email, $("#aC").value)); await updatePassword(S.user, $("#aN").value); e.target.reset(); toast("تم تغيير كلمة مرور الحساب"); } catch (err) { toast(fe(err), 1); } };
$("#bDel").onclick = async () => {
  if (!confirm("حذف الحساب وكل بياناته نهائياً؟")) return;
  try { await reauthenticateWithCredential(S.user, EmailAuthProvider.credential(S.user.email, $("#dP").value)); S.unsub?.(); const u = S.user; const snap = await getDocs(vaultCol()); await Promise.all(snap.docs.map(d => deleteDoc(d.ref))); await deleteDoc(metaRef()); await deleteUser(u); toast("تم حذف حسابك"); } catch (err) { toast(fe(err), 1); }
};

/* ---------- الدخول ---------- */
document.querySelectorAll("[data-tab]").forEach(b => b.onclick = () => { document.querySelectorAll("[data-tab]").forEach(x => x.classList.toggle("on", x === b)); $("#fIn").classList.toggle("hidden", b.dataset.tab !== "in"); $("#fUp").classList.toggle("hidden", b.dataset.tab !== "up"); say($("#msg"), ""); });
$("#fIn").onsubmit = async e => { e.preventDefault(); try { await signInWithEmailAndPassword(auth, $("#inE").value.trim(), $("#inP").value); } catch (err) { say($("#msg"), fe(err)); } };
$("#fUp").onsubmit = async e => { e.preventDefault(); if ($("#upP").value !== $("#upP2").value) return say($("#msg"), "كلمتا المرور غير متطابقتين."); try { await createUserWithEmailAndPassword(auth, $("#upE").value.trim(), $("#upP").value); } catch (err) { say($("#msg"), fe(err)); } };
$("#forgot").onclick = async () => { const m = $("#inE").value.trim(); if (!m) return say($("#msg"), "اكتب بريدك أولاً."); try { await sendPasswordResetEmail(auth, m); say($("#msg"), "أُرسل رابط الاسترجاع إلى بريدك. هذا يخص الحساب فقط، أما الخزنة فتحتاج كلمتك الرئيسية.", 1); } catch (err) { say($("#msg"), fe(err)); } };
onAuthStateChanged(auth, async u => {
  S.user = u; S.unsub?.(); S.unsub = null; stopBridge(); S.mcp = defMcp(); S.dek = null; S.meta = null; S.leaks = {}; brMsg = ""; clearTimeout(S.lockT);
  if (!u) { $("#fIn").reset(); $("#fUp").reset(); return show("#auth"); }
  try { const s = await getDoc(metaRef()); S.meta = s.exists() ? s.data() : null; gate(S.meta ? "unlock" : "setup"); } catch (err) { show("#auth"); say($("#msg"), fe(err)); }
});

/* ---------- اختصارات وإظهار كلمات المرور ---------- */
addEventListener("keydown", e => { const t = e.target.tagName; if (!S.dek || /INPUT|TEXTAREA|SELECT/.test(t) || $("#dlg").open || e.ctrlKey || e.metaKey) return; if (e.key === "/") { e.preventDefault(); $("#q").focus(); } if (e.key.toLowerCase() === "n") { e.preventDefault(); edit(); } });
document.querySelectorAll('input[type="password"]').forEach(i => { if (i.id === "eP") return; const w = document.createElement("span"), b = document.createElement("button"); w.className = "pwwrap"; b.type = "button"; b.className = "eye"; b.textContent = "إظهار"; i.replaceWith(w); w.append(i, b); b.onclick = () => { const s = i.type === "password"; i.type = s ? "text" : "password"; b.textContent = s ? "إخفاء" : "إظهار"; }; });

/* ---------- التصنيفات المخصصة ---------- */
function fillCats(sel) { $("#eC").innerHTML = S.cats.map(c => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join("") + '<option value="">بدون تصنيف</option><option value="__new">＋ تصنيف جديد…</option>'; if (sel !== undefined) $("#eC").value = sel; }
async function saveCats() { try { await setDoc(doc(db, "users", S.user.uid, "vault", "_cats"), { ...(await seal("_cats", { list: S.cats })), createdAt: serverTimestamp(), updatedAt: serverTimestamp() }); } catch (err) { toast(fe(err), 1); } }
async function addCat(name) { name = (name ?? prompt("اسم التصنيف الجديد:") ?? "").trim(); if (!name) return null; const c = { id: "c" + b64(rnd(5)).replace(/\W/g, ""), name: name.slice(0, 24), color: PAL[S.cats.length % PAL.length] }; S.cats.push(c); render(); await saveCats(); toast("تمت إضافة التصنيف"); return c; }
$("#eC").onchange = async e => { if (e.target.value !== "__new") return; const c = await addCat(); fillCats(c ? c.id : (S.cats[0]?.id ?? "")); };
$("#catAdd").onclick = async () => { const c = await addCat($("#catNew").value); if (c) $("#catNew").value = ""; else toast("اكتب اسم التصنيف أولاً", 1); };
$("#catDef").onclick = () => { if (confirm("استبدال تصنيفاتك بالافتراضية؟ حساباتك لن تُحذف.")) { S.cats = DEF.map(c => ({ ...c })); render(); saveCats(); } };
$("#catClr").onclick = () => { if (confirm("حذف كل التصنيفات؟ ستبقى حساباتك بدون تصنيف.")) { S.cats = []; render(); saveCats(); } };
$("#catMgr").onchange = e => { const r = e.target.closest(".catrow"), c = r && S.cats[+r.dataset.i]; if (!c) return; if (e.target.dataset.k === "col") c.color = e.target.value; if (e.target.dataset.k === "name") { const v = e.target.value.trim(); if (!v) { e.target.value = c.name; return; } c.name = v.slice(0, 24); } render(); saveCats(); };
$("#catMgr").onclick = e => { const b = e.target.closest("button[data-k]"); if (!b) return; const i = +b.closest(".catrow").dataset.i, k = b.dataset.k; if (k === "del") { if (!confirm(`حذف التصنيف «${S.cats[i].name}»؟ ستبقى حساباته بدون تصنيف.`)) return; S.cats.splice(i, 1); } else { const t = k === "up" ? i - 1 : i + 1; if (t < 0 || t >= S.cats.length) return; [S.cats[i], S.cats[t]] = [S.cats[t], S.cats[i]]; } render(); saveCats(); };
$("#audit").onclick = e => { const b = e.target.closest("[data-id]"), en = b && S.entries.find(x => x.id === b.dataset.id); if (en) edit(en); };

/* ---------- تفضيلات الإعدادات ---------- */
$("#pLock").value = P.lock; $("#pClip").value = P.clip; $("#pHide").checked = !!P.hide; $("#pLen").value = P.glen; $("#pLenO").textContent = P.glen; $("#pSym").checked = !!P.sym;
$("#pLock").onchange = e => { P.lock = +e.target.value; savePrefs(); if (S.dek) armLock(); lockUI(); };
$("#pClip").onchange = e => { P.clip = +e.target.value; savePrefs(); };
$("#pHide").onchange = e => { P.hide = e.target.checked ? 1 : 0; savePrefs(); };
$("#pLen").oninput = e => { P.glen = +e.target.value; $("#pLenO").textContent = P.glen; savePrefs(); };
$("#pSym").onchange = e => { P.sym = e.target.checked ? 1 : 0; savePrefs(); };
$("#bRec").onclick = async () => { if (!confirm("سيُلغى مفتاح الاسترداد القديم. متابعة؟")) return; try { const rk = rnd(32); S.meta = { ...S.meta, r: await wrap(S.dek, await rkKey(rk)) }; await setDoc(metaRef(), S.meta); $("#recKey").textContent = b64(rk).match(/.{1,8}/g).join("-"); $("#rec").showModal(); } catch (err) { toast(fe(err), 1); } };

$("#bView").onclick = () => { P.view = P.view === "list" ? "grid" : "list"; savePrefs(); render(); };
$("#sTabs").onclick = e => { const b = e.target.closest("[data-s]"); if (!b) return; document.querySelectorAll("#sTabs button").forEach(x => x.classList.toggle("on", x === b)); document.querySelectorAll(".panel").forEach(p => p.classList.toggle("hidden", p.dataset.p !== b.dataset.s)); };

/* ---------- المظهر والترتيب والاستيراد ---------- */
const ACCS = ["", "#4aa8e0", "#3fbf8a", "#a58af0", "#e87aa5"];
$("#pAccent").innerHTML = ACCS.map(c => `<button type="button" class="accsw" data-a="${c}" data-col="${c || "#d8a94a"}" aria-label="لون"></button>`).join("");
$("#pAccent").querySelectorAll("[data-col]").forEach(b => b.style.setProperty("--c", b.dataset.col));
function applyLook() {
  const r = document.documentElement, t = P.theme === "auto" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : P.theme;
  r.dataset.t = t;
  if (P.accent) { r.style.setProperty("--ac", P.accent); r.style.setProperty("--br", `linear-gradient(135deg,color-mix(in srgb,#fff 40%,${P.accent}),${P.accent} 50%,color-mix(in srgb,#000 35%,${P.accent}))`); r.style.setProperty("--on", "#10161d"); } else ["--ac", "--br", "--on"].forEach(k => r.style.removeProperty(k));
  document.body.classList.toggle("dense", !!P.dense);
  document.querySelectorAll("#pAccent button").forEach(b => b.classList.toggle("on", b.dataset.a === P.accent));
}
function lockUI() { $("#pHide").disabled = !P.lock; $("#pHide").closest(".srow").classList.toggle("off", !P.lock); $("#pLockD").textContent = P.lock ? "بعد مدة من عدم النشاط." : "الخزنة تبقى مفتوحة حتى تقفلها يدوياً أو تغلق الصفحة."; }
$("#pTheme").value = P.theme; $("#pDense").checked = !!P.dense; $("#sortSel").value = P.sort;
$("#pTheme").onchange = e => { P.theme = e.target.value; savePrefs(); applyLook(); };
$("#pDense").onchange = e => { P.dense = e.target.checked ? 1 : 0; savePrefs(); applyLook(); };
$("#pAccent").onclick = e => { const b = e.target.closest("[data-a]"); if (!b) return; P.accent = b.dataset.a; savePrefs(); applyLook(); };
$("#sortSel").onchange = e => { P.sort = e.target.value; savePrefs(); render(); };
matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => P.theme === "auto" && applyLook());
function parseCsv(t) {
  const rows = []; let r = [], c = "", q = false;
  for (let i = 0; i < t.length; i++) { const ch = t[i];
    if (q) { if (ch === '"') { if (t[i + 1] === '"') { c += '"'; i++; } else q = false; } else c += ch; }
    else if (ch === '"') q = true; else if (ch === ",") { r.push(c); c = ""; }
    else if (ch === "\n" || ch === "\r") { if (ch === "\r" && t[i + 1] === "\n") i++; r.push(c); c = ""; rows.push(r); r = []; } else c += ch; }
  if (c || r.length) { r.push(c); rows.push(r); }
  const h = (rows.shift() || []).map(x => x.trim().toLowerCase().replace(/^\ufeff/, "")), g = (row, ...k) => { for (const n of k) { const i = h.indexOf(n); if (i >= 0 && row[i]) return row[i]; } return ""; };
  return rows.filter(x => x.length > 1).map(x => ({ service: g(x, "name", "title", "site") || (() => { try { return new URL(g(x, "url", "origin")).hostname; } catch { return ""; } })(), username: g(x, "username", "login", "email"), password: g(x, "password"), url: g(x, "url", "origin"), notes: g(x, "note", "notes") }));
}
applyLook(); lockUI();

/* ---------- فحص التسريبات (k-anonymity عبر Have I Been Pwned) ---------- */
const hibp = new Map();
async function pwned(pw) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-1", enc.encode(pw)));
  const hex = [...d].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase(), pre = hex.slice(0, 5), suf = hex.slice(5);
  if (!hibp.has(pre)) { const r = await fetch(`https://api.pwnedpasswords.com/range/${pre}`, { headers: { "Add-Padding": "true" }, referrerPolicy: "no-referrer", cache: "no-store" }); if (!r.ok) throw new Error("HTTP " + r.status); hibp.set(pre, await r.text()); }
  for (const line of hibp.get(pre).split("\n")) { const [s, n] = line.trim().split(":"); if (s === suf) return +n || 0; }
  return 0;
}
if (P.brLast) $("#brSt").textContent = "آخر فحص: " + new Date(P.brLast).toLocaleDateString("ar");
$("#bBreach").onclick = async () => {
  if (scanning) return; const list = S.entries.filter(e => e.password); if (!list.length) return toast("لا توجد حسابات لفحصها", 1);
  if (!P.brOk && !confirm("سيُرسل أول 5 خانات فقط من بصمة (SHA-1) كل كلمة مرور إلى خدمة Have I Been Pwned، ولن تغادر كلمات المرور نفسها متصفحك. متابعة؟")) return;
  P.brOk = 1; savePrefs(); scanning = true; brMsg = ""; render(); toast("بدأ فحص التسريبات…"); const btn = $("#bBreach"), st = $("#brSt"); btn.disabled = true; let hits = 0, i = 0;
  try {
    for (const e of list) { i++; st.textContent = `جارٍ فحص ${i} من ${list.length}…`; const n = await pwned(e.password); if (n > 0) { S.leaks[e.id] = { n, pw: e.password }; hits++; } else delete S.leaks[e.id]; if (i % 4 === 0) render(); await new Promise(r => setTimeout(r, 80)); }
    P.brLast = Date.now(); savePrefs(); brMsg = hits ? "" : "لا توجد كلمات مسرّبة ✓"; toast(hits ? `⚠ ${hits} كلمة مرور ظهرت في تسريبات` : "كلمات مرورك غير موجودة في التسريبات المعروفة", hits ? 1 : 0);
  } catch (err) { brMsg = "تعذّر الاتصال بالخدمة"; toast("تعذّر الفحص: " + err.message, 1); } finally { scanning = false; btn.disabled = false; render(); }
};

function resetLeaks() { S.leaks = {}; brMsg = ""; if (S.cat === "!") S.cat = "*"; render(); toast("تم مسح تنبيهات التسريب حتى الفحص القادم"); }
$("#bBreachReset").onclick = resetLeaks;
$("#note").onclick = e => { const k = e.target.closest("[data-k]")?.dataset.k; if (k === "show") { S.cat = "!"; render(); } else if (k === "reset") resetLeaks(); else if (k === "scan") $("#bBreach").click(); else if (k === "snooze") { P.brSnooze = Date.now(); savePrefs(); render(); } };

/* ---------- جسر الذكاء الاصطناعي (MCP): التنفيذ يتم هنا فقط، داخل الخزنة المفتوحة ---------- */
function defMcp() { return { on: 0, consent: 0, perm: { read: 1, reveal: 1, write: 1, delete: 1 }, log: [] }; }
S.mcp = defMcp();
const seenJobs = new Set(), QL = ["", "weak", "fair", "good", "strong"];
const PERM = { vault_status: "read", list_accounts: "read", get_account: "read", list_categories: "read", audit_vault: "read", get_password: "reveal", add_account: "write", update_account: "write", delete_account: "delete" };
async function saveMcp() { try { await setDoc(doc(db, "users", S.user.uid, "vault", "_mcp"), { ...(await seal("_mcp", S.mcp)), createdAt: serverTimestamp(), updatedAt: serverTimestamp() }); } catch (err) { toast(fe(err), 1); } }
function logAdd(tool, ok, note) { S.mcpHold = Date.now() + 3500; S.mcp.log.unshift({ t: Date.now(), tool, ok, note }); S.mcp.log.length = Math.min(S.mcp.log.length, 30); clearTimeout(S.logT); S.logT = setTimeout(saveMcp, 1500); renderAi(); }
function startBridge() {
  stopBridge(); S.bridgeErr = 0; const u = S.user.uid;
  S.bridge = onSnapshot(query(collection(db, "users", u, "mcp_jobs"), where("status", "==", "pending")), snap => snap.docChanges().forEach(ch => ch.type === "added" && runJob(ch.doc)), () => { S.bridgeErr = 1; renderAi(); });
  S.connUnsub = onSnapshot(collection(db, "users", u, "mcp_conns"), snap => { S.conns = snap.docs.map(d => ({ id: d.id, ...d.data() })).sort((a, b) => b.created - a.created); renderAi(); }, () => {});
}
function stopBridge() { S.bridge?.(); S.bridge = null; S.connUnsub?.(); S.connUnsub = null; S.conns = []; }
async function runJob(d) {
  if (seenJobs.has(d.id)) return; seenJobs.add(d.id); const j = d.data();
  if (!j || !S.dek || Date.now() - j.createdMs > 45000) return;
  let res; try { res = await runTool(j.tool, j.args || {}); } catch (e) { res = { error: "failed", message: String(e.message || e) }; }
  const a = j.args || {}; logAdd(j.tool, !res.error, [res.error, a.service || a.name || a.query || a.id || ""].filter(Boolean).join(" · ").slice(0, 80));
  try { await updateDoc(d.ref, { status: "done", result: JSON.stringify(res), doneAt: serverTimestamp() }); } catch {}
}
const pubE = e => ({ id: e.id, service: e.service, username: e.username, url: e.url || "", category: catOf(e.cat)?.name ?? null, favorite: !!e.fav, strength: QL[strength(e.password).lvl], updated: new Date(e.t).toISOString() });
const byName = n => S.cats.find(c => c.name.trim().toLowerCase() === String(n ?? "").trim().toLowerCase());
async function catId(name) { if (name === undefined) return undefined; if (!name) return ""; const c = byName(name) || await addCat(String(name)); return c ? c.id : ""; }
async function saveEntry(id, o, isNew) { const s = await seal(id, o), r = doc(db, "users", S.user.uid, "vault", id); if (isNew) await setDoc(r, { ...s, createdAt: serverTimestamp(), updatedAt: serverTimestamp() }); else await updateDoc(r, { ...s, updatedAt: serverTimestamp() }); }
async function runTool(tool, a) {
  const m = S.mcp; if (!m.on || !mcpOrigin()) return { error: "disabled", message: "The AI bridge is turned off in the Vault settings." };
  const need = tool === "manage_category" ? (a.action === "delete" ? "delete" : "write") : PERM[tool];
  if (!need) return { error: "unknown_tool" };
  if (!m.perm[need]) return { error: "permission_denied", message: `The user has not granted the '${need}' permission.` };
  const find = id => S.entries.find(e => e.id === id), str = (v, n) => String(v ?? "").slice(0, n), old = e => Date.now() - e.t > 365 * 864e5, weak = e => strength(e.password).lvl <= 1;
  switch (tool) {
    case "vault_status": { const cnt = {}; S.entries.forEach(e => { cnt[e.password] = (cnt[e.password] || 0) + 1; }); return { accounts: S.entries.length, favorites: S.entries.filter(e => e.fav).length, weak: S.entries.filter(weak).length, duplicate: S.entries.filter(e => cnt[e.password] > 1).length, old: S.entries.filter(old).length, categories: S.cats.map(c => ({ name: c.name, count: S.entries.filter(e => e.cat === c.id).length })) }; }
    case "list_accounts": { const q = str(a.query, 100).toLowerCase(), cat = a.category ? byName(a.category) : null; if (a.category && !cat) return { count: 0, accounts: [] }; const l = S.entries.filter(e => (!q || `${e.service} ${e.username} ${e.url} ${e.notes}`.toLowerCase().includes(q)) && (!cat || e.cat === cat.id) && (!a.favorites_only || e.fav)); return { count: l.length, accounts: l.slice(0, Math.min(200, Math.max(1, +a.limit || 50))).map(pubE) }; }
    case "get_account": { const e = find(a.id); return e ? { ...pubE(e), notes: e.notes || "" } : { error: "not_found" }; }
    case "get_password": { const e = find(a.id); return e ? { id: e.id, service: e.service, username: e.username, password: e.password } : { error: "not_found" }; }
    case "add_account": {
      const service = str(a.service, 80).trim(), username = str(a.username, 160).trim(); if (!service || !username) return { error: "invalid_args", message: "service and username are required" };
      let pw = a.password ? str(a.password, 300) : "", gened = false; if (!pw) { pw = gen(Math.min(64, Math.max(8, +a.length || P.glen))); gened = true; }
      const id = doc(vaultCol()).id, cat = await catId(a.category);
      await saveEntry(id, { service, username, password: pw, url: str(a.url, 200), cat: cat ?? "", notes: str(a.notes, 1000), fav: !!a.favorite }, true);
      return { ok: true, id, ...(gened && m.perm.reveal ? { password: pw } : {}) };
    }
    case "update_account": {
      const e = find(a.id); if (!e) return { error: "not_found" }; const { id, t, ...o } = e;
      if (a.service !== undefined) o.service = str(a.service, 80).trim(); if (a.username !== undefined) o.username = str(a.username, 160).trim();
      if (a.url !== undefined) o.url = str(a.url, 200); if (a.notes !== undefined) o.notes = str(a.notes, 1000); if (a.favorite !== undefined) o.fav = !!a.favorite;
      if (a.category !== undefined) o.cat = await catId(a.category);
      let pw; if (a.generate_password) { pw = gen(P.glen); o.password = pw; } else if (a.password !== undefined) o.password = str(a.password, 300);
      if (!o.service || !o.username || !o.password) return { error: "invalid_args", message: "service, username and password cannot be empty" };
      await saveEntry(e.id, o, false); return { ok: true, id: e.id, ...(pw && m.perm.reveal ? { password: pw } : {}) };
    }
    case "delete_account": { const e = find(a.id); if (!e) return { error: "not_found" }; await deleteDoc(doc(db, "users", S.user.uid, "vault", e.id)); return { ok: true, deleted: e.service }; }
    case "list_categories": return { categories: S.cats.map(c => ({ name: c.name, color: c.color, count: S.entries.filter(e => e.cat === c.id).length })) };
    case "manage_category": {
      const nm = str(a.name, 24).trim(); if (!nm) return { error: "invalid_args", message: "name is required" };
      const col = /^#[0-9a-f]{6}$/i.test(a.color || "") ? a.color : null;
      if (a.action === "create") { if (byName(nm)) return { error: "exists" }; const c = await addCat(nm); if (col) { c.color = col; render(); await saveCats(); } return { ok: true, name: c.name }; }
      const c = byName(nm); if (!c) return { error: "not_found" };
      if (a.action === "rename") { const nn = str(a.new_name, 24).trim(); if (!nn && !col) return { error: "invalid_args", message: "new_name or color required" }; if (nn) c.name = nn; if (col) c.color = col; render(); await saveCats(); return { ok: true }; }
      if (a.action === "delete") { S.cats = S.cats.filter(x => x !== c); render(); await saveCats(); return { ok: true }; }
      return { error: "invalid_args", message: "action must be create, rename or delete" };
    }
    case "audit_vault": { const g = {}; S.entries.forEach(e => { (g[e.password] = g[e.password] || []).push(e.service); }); return { weak: S.entries.filter(weak).map(pubE), duplicate_groups: Object.values(g).filter(x => x.length > 1), old: S.entries.filter(old).map(pubE), leaked: S.entries.filter(e => S.leaks[e.id] && S.leaks[e.id].pw === e.password).map(pubE) }; }
  }
  return { error: "unknown_tool" };
}
function renderAi() {
  const m = S.mcp, fmt = t => new Date(t).toLocaleString("ar", { dateStyle: "short", timeStyle: "short" });
  $("#aiConsent").checked = !!m.consent; $("#aiOn").checked = !!m.on && !!mcpOrigin(); $("#aiOn").disabled = !m.consent || !mcpOrigin();
  for (const [id, k] of [["#aiRead", "read"], ["#aiReveal", "reveal"], ["#aiWrite", "write"], ["#aiDelete", "delete"]]) { $(id).checked = !!m.perm[k]; $(id).disabled = !m.on; }
  $("#aiState").textContent = !mcpOrigin() ? "الخادم غير مُعدّ حالياً: الربط يحتاج خادم MCP منفصلاً (انظر README)." : S.bridgeErr ? "تعذّر تشغيل الجسر: انشر firestore.rules المحدّثة في Firebase." : m.on ? "نشط: هذا التبويب يستقبل الطلبات طالما الخزنة مفتوحة." : m.consent ? "معطّل." : "وافق على التحذير أولاً.";
  if (document.activeElement !== $("#aiOrigin")) $("#aiOrigin").value = mcpOrigin(); $("#aiUrl").value = mcpOrigin() ? mcpOrigin() + "/mcp" : ""; $("#aiUrl").placeholder = "غير متاح حتى نشر الخادم"; $("#aiCopy").disabled = !mcpOrigin();
  $("#aiConns").innerHTML = S.conns.length ? S.conns.map(c => `<div class="arow"><span>${esc(c.name)} <small class="mut">${fmt(c.created)}${c.lastUsed ? " · آخر استخدام " + fmt(c.lastUsed) : ""}</small></span><button class="ghost" data-conn="${esc(c.id)}">قطع</button></div>`).join("") : '<p class="mut">لا توجد اتصالات.</p>';
  $("#aiLog").innerHTML = m.log.length ? m.log.map(l => `<div class="arow"><span>${l.ok ? "✓" : "✗"} ${esc(l.tool)} <small class="mut">${esc(l.note || "")}</small></span><span class="mut">${fmt(l.t)}</span></div>`).join("") : '<p class="mut">لا يوجد نشاط بعد.</p>';
}
const setMcp = f => { S.mcpHold = Date.now() + 3500; f(S.mcp); renderAi(); saveMcp(); };
$("#aiConsent").onchange = e => setMcp(m => { m.consent = e.target.checked ? 1 : 0; if (!m.consent) m.on = 0; });
$("#aiOn").onchange = e => setMcp(m => { m.on = e.target.checked ? 1 : 0; });
for (const [id, k] of [["#aiRead", "read"], ["#aiReveal", "reveal"], ["#aiWrite", "write"], ["#aiDelete", "delete"]]) $(id).onchange = e => setMcp(m => { m.perm[k] = e.target.checked ? 1 : 0; });
$("#aiCopy").onclick = () => copy($("#aiUrl").value, "تم نسخ الرابط");
$("#aiLogClr").onclick = () => setMcp(m => { m.log = []; });
$("#aiConns").onclick = async e => { const id = e.target.closest("[data-conn]")?.dataset.conn; if (id) { try { await deleteDoc(doc(db, "users", S.user.uid, "mcp_conns", id)); toast("تم قطع الاتصال"); } catch (err) { toast(fe(err), 1); } } };
$("#aiKill").onclick = async () => { if (!S.conns.length || !confirm("قطع كل الاتصالات؟")) return; try { await Promise.all(S.conns.map(c => deleteDoc(doc(db, "users", S.user.uid, "mcp_conns", c.id)))); toast("تم قطع كل الاتصالات"); } catch (err) { toast(fe(err), 1); } };

$("#aiOriginSave").onclick = () => {
  const v = $("#aiOrigin").value.trim().replace(/\/+$/, "");
  if (v && !/^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(v)) return toast("العنوان يجب أن يبدأ بـ https:// بدون مسار، مثل https://اسمك.vercel.app", 1);
  P.mcpOrigin = v; savePrefs(); renderAi(); toast(v ? "تم حفظ عنوان الخادم" : "تم مسح عنوان الخادم");
};
