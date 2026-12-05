"use strict";
// خادم MCP + OAuth 2.1 (PKCE). لا يحمل أي مفتاح تشفير: ينقل الطلبات إلى تبويب الخزنة المفتوح ليُنفَّذ هناك.
const crypto = require("crypto");
let _db = null, _auth = null;
function init() {
  if (_db) return;
  const admin = require("firebase-admin");
  if (!admin.apps.length) {
    const raw = (process.env.FIREBASE_SERVICE_ACCOUNT || "").trim();
    if (!raw) throw new Error("FIREBASE_SERVICE_ACCOUNT is not set");
    admin.initializeApp({ credential: admin.credential.cert(JSON.parse(raw.startsWith("{") ? raw : Buffer.from(raw, "base64").toString())) });
  }
  _db = admin.firestore(); _auth = admin.auth();
}
exports.__inject = (db, auth) => { _db = db; _auth = auth; };

const SUPPORTED = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const HOSTS = new Set(["oauth-redirect.googleusercontent.com", "oauth-redirect-sandbox.googleusercontent.com", "oauth-redirect-test.googleusercontent.com", "gemini.google.com", "claude.ai", "claude.com", ...(process.env.MCP_ALLOWED_HOSTS || "").split(",").map(s => s.trim()).filter(Boolean)]);
const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "authorization, content-type, mcp-protocol-version, mcp-session-id", "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS" };
const okRedirect = u => { try { const x = new URL(u); return x.protocol === "https:" && HOSTS.has(x.hostname); } catch { return false; } };
const sha = s => crypto.createHash("sha256").update(s).digest("hex");
const rand = n => crypto.randomBytes(n).toString("base64url");
const j = (code, body) => ({ statusCode: code, headers: { ...CORS, "Content-Type": "application/json", "Cache-Control": "no-store" }, body: JSON.stringify(body) });
const base = ev => process.env.SITE_URL || "https://" + (ev.headers["x-forwarded-host"] || ev.headers.host);
const bodyOf = ev => { const raw = ev.isBase64Encoded ? Buffer.from(ev.body || "", "base64").toString() : ev.body || ""; if ((ev.headers["content-type"] || "").includes("application/x-www-form-urlencoded")) return Object.fromEntries(new URLSearchParams(raw)); try { return JSON.parse(raw || "{}"); } catch { return {}; } };
const addQ = (u, o) => { const x = new URL(u); for (const [k, v] of Object.entries(o)) if (v !== undefined) x.searchParams.set(k, v); return x.toString(); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const conns = uid => _db.collection("users").doc(uid).collection("mcp_conns");

/* ---------- الأدوات ---------- */
const O = (props, req = []) => ({ type: "object", properties: props, required: req, additionalProperties: false });
const s = d => ({ type: "string", description: d }), b = d => ({ type: "boolean", description: d }), n = d => ({ type: "number", description: d });
const RO = { readOnlyHint: true };
const TOOLS = [
  { name: "vault_status", description: "Summary of the user's password vault: account counts, weak/duplicate/old passwords and categories.", inputSchema: O({}), annotations: RO },
  { name: "list_accounts", description: "List or search saved accounts (passwords are not included).", inputSchema: O({ query: s("Matches service, username, url, notes"), category: s("Category name"), favorites_only: b("Only favorites"), limit: n("Max results, default 50, max 200") }), annotations: RO },
  { name: "get_account", description: "Details of one account by id, including notes, without the password.", inputSchema: O({ id: s("Account id") }, ["id"]), annotations: RO },
  { name: "get_password", description: "Reveal the password of one account. Use only when the user explicitly asks for it.", inputSchema: O({ id: s("Account id") }, ["id"]), annotations: RO },
  { name: "add_account", description: "Add an account. If no password is given a strong one is generated and stored.", inputSchema: O({ service: s("Service name"), username: s("Username or email"), password: s("Optional password"), length: n("Length of generated password"), url: s("Website URL"), category: s("Category name (created if missing)"), notes: s("Notes"), favorite: b("Mark as favorite") }, ["service", "username"]) },
  { name: "update_account", description: "Update fields of an account. Set generate_password to replace its password with a new strong one.", inputSchema: O({ id: s("Account id"), service: s("New service name"), username: s("New username"), password: s("New password"), generate_password: b("Generate a new strong password"), url: s("URL"), category: s("Category name, empty string to clear"), notes: s("Notes"), favorite: b("Favorite flag") }, ["id"]) },
  { name: "delete_account", description: "Permanently delete an account. Irreversible.", inputSchema: O({ id: s("Account id") }, ["id"]), annotations: { destructiveHint: true } },
  { name: "list_categories", description: "List the user's categories with account counts.", inputSchema: O({}), annotations: RO },
  { name: "manage_category", description: "Create, rename or delete a category. Deleting keeps its accounts, uncategorized.", inputSchema: O({ action: { type: "string", enum: ["create", "rename", "delete"] }, name: s("Category name"), new_name: s("New name (rename)"), color: s("Hex color like #4aa8e0") }, ["action", "name"]) },
  { name: "audit_vault", description: "Security audit: weak passwords, duplicate groups, old passwords and leaked passwords (from the last leak scan).", inputSchema: O({}), annotations: RO },
  { name: "generate_password", description: "Generate a strong random password without saving it.", inputSchema: O({ length: n("8-128, default 24"), symbols: b("Include symbols, default true") }), annotations: RO },
];
function gen(len, sym) { const c = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789" + (sym === false ? "" : "!@#$%^&*_-+="); let o = ""; while (o.length < len) o += c[crypto.randomInt(c.length)]; return o; }
const wrap = r => ({ content: [{ type: "text", text: JSON.stringify(r) }], isError: !!r.error });

async function relay(ctx, tool, args) {
  const ref = _db.collection("users").doc(ctx.uid).collection("mcp_jobs").doc();
  await ref.set({ tool, args, status: "pending", createdMs: Date.now(), conn: ctx.name });
  conns(ctx.uid).doc(ctx.connId).update({ lastUsed: Date.now() }).catch(() => {});
  const end = Date.now() + (+process.env.RELAY_TIMEOUT_MS || 8000);
  while (Date.now() < end) {
    await sleep(300);
    const d = (await ref.get()).data();
    if (d && d.status === "done") { await ref.delete().catch(() => {}); try { return JSON.parse(d.result); } catch { return { error: "bad_result" }; } }
  }
  await ref.delete().catch(() => {});
  return { error: "no_open_vault_tab", message: "The vault is locked or its browser tab is not open. Ask the user to open the Password Vault site and unlock the vault, then retry." };
}
async function rpc(m, ctx) {
  const { id, method, params = {} } = m || {};
  if (id === undefined || id === null) return null;
  const ok = result => ({ jsonrpc: "2.0", id, result }), err = (code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });
  if (method === "initialize") return ok({ protocolVersion: SUPPORTED.includes(params.protocolVersion) ? params.protocolVersion : SUPPORTED[0], capabilities: { tools: { listChanged: false } }, serverInfo: { name: "password-vault", version: "1.0.0" }, instructions: "Tools operate on the user's end-to-end encrypted password vault through their open browser tab. If a tool returns no_open_vault_tab, ask the user to open the site and unlock the vault. Never repeat passwords unless the user asked for them." });
  if (method === "ping") return ok({});
  if (method === "tools/list") return ok({ tools: TOOLS });
  if (method === "tools/call") {
    const t = TOOLS.find(x => x.name === params.name); if (!t) return err(-32602, "Unknown tool");
    const a = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
    if (t.name === "generate_password") return ok(wrap({ password: gen(Math.min(128, Math.max(8, +a.length || 24)), a.symbols) }));
    return ok(wrap(await relay(ctx, t.name, a)));
  }
  return err(-32601, "Method not found");
}
async function mcp(ev) {
  const B = base(ev);
  const unauth = () => ({ statusCode: 401, headers: { ...CORS, "Content-Type": "application/json", "WWW-Authenticate": `Bearer resource_metadata="${B}/.well-known/oauth-protected-resource"` }, body: JSON.stringify({ error: "unauthorized" }) });
  const tk = (ev.headers.authorization || "").replace(/^Bearer /i, "");
  if (!tk) return unauth();
  const ts = await _db.collection("mcp_tokens").doc(sha(tk)).get(), d = ts.exists && ts.data();
  if (!d || d.type !== "access" || d.exp < Date.now()) return unauth();
  const cs = await conns(d.uid).doc(d.connId).get(); if (!cs.exists) return unauth();
  if (ev.httpMethod !== "POST") return { statusCode: 405, headers: { ...CORS, Allow: "POST" }, body: "" };
  const msg = bodyOf(ev), ctx = { uid: d.uid, connId: d.connId, name: cs.data().name }, out = [];
  for (const m of Array.isArray(msg) ? msg : [msg]) { const x = await rpc(m, ctx); if (x) out.push(x); }
  return out.length ? j(200, Array.isArray(msg) ? out : out[0]) : { statusCode: 202, headers: CORS, body: "" };
}

/* ---------- OAuth 2.1 ---------- */
async function issue(uid, connId) {
  const a = rand(32), r = rand(32), t = Date.now(), tk = _db.collection("mcp_tokens");
  await tk.doc(sha(a)).set({ uid, connId, type: "access", exp: t + 3600e3 });
  await tk.doc(sha(r)).set({ uid, connId, type: "refresh", exp: t + 30 * 864e5 });
  return { access_token: a, token_type: "Bearer", expires_in: 3600, refresh_token: r, scope: "vault" };
}
async function register(ev) {
  const p = bodyOf(ev), uris = Array.isArray(p.redirect_uris) ? p.redirect_uris : [];
  if (!uris.length) return j(400, { error: "invalid_redirect_uri", error_description: "redirect_uris required" });
  const bad = uris.filter(u => !okRedirect(u));
  if (bad.length) return j(400, { error: "invalid_redirect_uri", error_description: "Redirect not allowed: " + bad.join(", ") + ". Add its host to MCP_ALLOWED_HOSTS in Netlify." });
  const id = rand(12), name = String(p.client_name || "MCP client").slice(0, 60);
  await _db.collection("mcp_clients").doc(id).set({ redirect_uris: uris, name, created: Date.now() });
  return j(201, { client_id: id, client_name: name, redirect_uris: uris, grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], token_endpoint_auth_method: "none", client_id_issued_at: Math.floor(Date.now() / 1000) });
}
async function approve(ev) {
  let u; try { u = await _auth.verifyIdToken((ev.headers.authorization || "").replace(/^Bearer /i, "")); } catch { return j(401, { error: "unauthorized" }); }
  const p = bodyOf(ev), cs = await _db.collection("mcp_clients").doc(String(p.client_id || "_")).get();
  if (!cs.exists) return j(400, { error: "invalid_client" });
  const c = cs.data();
  if (!c.redirect_uris.includes(p.redirect_uri) || !okRedirect(p.redirect_uri)) return j(400, { error: "invalid_redirect_uri", error_description: "Redirect not allowed: " + p.redirect_uri });
  if (p.dry) return j(200, { client_name: c.name, redirect_host: new URL(p.redirect_uri).hostname, email: u.email || "" });
  if (p.deny) return j(200, { redirect: addQ(p.redirect_uri, { error: "access_denied", state: p.state }) });
  if (!p.code_challenge || p.code_challenge_method !== "S256") return j(400, { error: "invalid_request", error_description: "PKCE S256 required" });
  const code = rand(24);
  await _db.collection("mcp_codes").doc(sha(code)).set({ uid: u.uid, client_id: cs.id, redirect_uri: p.redirect_uri, challenge: p.code_challenge, exp: Date.now() + 300000 });
  return j(200, { redirect: addQ(p.redirect_uri, { code, state: p.state }) });
}
async function token(ev) {
  const p = bodyOf(ev);
  if (p.grant_type === "authorization_code") {
    const ref = _db.collection("mcp_codes").doc(sha(String(p.code || ""))), cs = await ref.get();
    if (!cs.exists) return j(400, { error: "invalid_grant" });
    const d = cs.data(); await ref.delete();
    const ch = crypto.createHash("sha256").update(String(p.code_verifier || "")).digest("base64url");
    if (d.exp < Date.now() || d.client_id !== p.client_id || d.redirect_uri !== p.redirect_uri || ch !== d.challenge) return j(400, { error: "invalid_grant" });
    const cl = (await _db.collection("mcp_clients").doc(d.client_id).get()).data() || {}, connId = rand(9);
    await conns(d.uid).doc(connId).set({ name: cl.name || "MCP client", created: Date.now(), lastUsed: 0 });
    return j(200, await issue(d.uid, connId));
  }
  if (p.grant_type === "refresh_token") {
    const ref = _db.collection("mcp_tokens").doc(sha(String(p.refresh_token || ""))), rs = await ref.get();
    if (!rs.exists) return j(400, { error: "invalid_grant" });
    const d = rs.data(); await ref.delete();
    if (d.type !== "refresh" || d.exp < Date.now() || !(await conns(d.uid).doc(d.connId).get()).exists) return j(400, { error: "invalid_grant" });
    return j(200, await issue(d.uid, d.connId));
  }
  return j(400, { error: "unsupported_grant_type" });
}
async function revoke(ev) {
  const p = bodyOf(ev), rs = await _db.collection("mcp_tokens").doc(sha(String(p.token || ""))).get();
  if (rs.exists) { const d = rs.data(), all = await _db.collection("mcp_tokens").where("connId", "==", d.connId).get(); await Promise.all(all.docs.map(x => x.ref.delete())); await conns(d.uid).doc(d.connId).delete(); }
  return j(200, {});
}

exports.handler = async ev => {
  const r = (ev.queryStringParameters || {}).r;
  if (ev.httpMethod === "OPTIONS") return { statusCode: 204, headers: CORS, body: "" };
  try {
    const B = base(ev);
    if (r === "meta") return j(200, { issuer: B, authorization_endpoint: B + "/oauth/authorize", token_endpoint: B + "/oauth/token", registration_endpoint: B + "/oauth/register", revocation_endpoint: B + "/oauth/revoke", response_types_supported: ["code"], grant_types_supported: ["authorization_code", "refresh_token"], code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["none"], scopes_supported: ["vault"] });
    if (r === "resource") return j(200, { resource: B + "/mcp", authorization_servers: [B], bearer_methods_supported: ["header"], scopes_supported: ["vault"] });
    init();
    if (r === "mcp") return await mcp(ev);
    if (ev.httpMethod !== "POST") return j(405, { error: "method_not_allowed" });
    if (r === "register") return await register(ev);
    if (r === "approve") return await approve(ev);
    if (r === "token") return await token(ev);
    if (r === "revoke") return await revoke(ev);
    return j(404, { error: "not_found" });
  } catch (e) { console.error(e); return j(500, { error: "server_error", error_description: String(e.message || e) }); }
};
