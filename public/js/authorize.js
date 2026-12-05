import { initializeApp } from "https://www.gstatic.com/firebasejs/11.6.1/firebase-app.js";
import { getAuth, onAuthStateChanged, signInWithEmailAndPassword } from "https://www.gstatic.com/firebasejs/11.6.1/firebase-auth.js";
const app = initializeApp({ apiKey: "AIzaSyAzbTpw7p17k11QwnDSijm1sE3pVUdDKMc", authDomain: "my-web-app-ece2b.firebaseapp.com", projectId: "my-web-app-ece2b", storageBucket: "my-web-app-ece2b.firebasestorage.app", messagingSenderId: "203232246272", appId: "1:203232246272:web:3fdf11e0d54c4acd0ab6e5", measurementId: "G-K1FFH2JDCY" });
const auth = getAuth(app), $ = s => document.querySelector(s), q = Object.fromEntries(new URLSearchParams(location.search));
const say = m => { $("#msg").textContent = m; };
async function call(extra) {
  const t = await auth.currentUser.getIdToken();
  const r = await fetch("/oauth/approve", { method: "POST", headers: { "Content-Type": "application/json", Authorization: "Bearer " + t }, body: JSON.stringify({ client_id: q.client_id, redirect_uri: q.redirect_uri, state: q.state, code_challenge: q.code_challenge, code_challenge_method: q.code_challenge_method, ...extra }) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error_description || d.error || "HTTP " + r.status);
  return d;
}
onAuthStateChanged(auth, async u => {
  $("#fl").classList.toggle("hidden", !!u); $("#ok").classList.add("hidden"); say("");
  if (!q.client_id || !q.redirect_uri || !q.code_challenge) { $("#st").textContent = "طلب ربط غير صالح."; $("#fl").classList.add("hidden"); return; }
  if (!u) { $("#st").textContent = "سجّل الدخول بحساب الخزنة لمتابعة الربط."; return; }
  try { const d = await call({ dry: true }); $("#st").textContent = ""; $("#who").textContent = `التطبيق «${d.client_name}» (${d.redirect_host}) يطلب الاتصال بخزنة ${d.email}.`; $("#ok").classList.remove("hidden"); }
  catch (e) { $("#st").textContent = ""; say(e.message); }
});
$("#fl").onsubmit = async e => { e.preventDefault(); try { await signInWithEmailAndPassword(auth, $("#em").value.trim(), $("#pw").value); } catch { say("بيانات الدخول غير صحيحة."); } };
$("#ck").onchange = e => { $("#yes").disabled = !e.target.checked; };
$("#yes").onclick = async () => { $("#yes").disabled = true; try { location.href = (await call({})).redirect; } catch (e) { say(e.message); } };
$("#no").onclick = async () => { try { location.href = (await call({ deny: true })).redirect; } catch (e) { say(e.message); } };
