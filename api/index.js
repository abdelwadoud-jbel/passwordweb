// محوّل Vercel: يشغّل نفس معالج الخادم (netlify/functions/api.js) دون تعديل منطقه.
process.env.RELAY_TIMEOUT_MS = process.env.RELAY_TIMEOUT_MS || "20000";
const { handler } = require("../netlify/functions/api.js");

module.exports = async (req, res) => {
  let body = "";
  if (req.body !== undefined && req.body !== null) {
    body = typeof req.body === "string" ? req.body : Buffer.isBuffer(req.body) ? req.body.toString() :
      (req.headers["content-type"] || "").includes("x-www-form-urlencoded") ? new URLSearchParams(req.body).toString() : JSON.stringify(req.body);
  } else {
    const chunks = []; for await (const c of req) chunks.push(c); body = Buffer.concat(chunks).toString("utf8");
  }
  const query = Object.fromEntries(new URL(req.url, "http://x").searchParams);
  const out = await handler({ httpMethod: req.method, headers: req.headers, queryStringParameters: query, body, isBase64Encoded: false });
  res.statusCode = out.statusCode;
  for (const [k, v] of Object.entries(out.headers || {})) res.setHeader(k, v);
  res.end(out.body || "");
};
module.exports.config = { api: { bodyParser: false } };
