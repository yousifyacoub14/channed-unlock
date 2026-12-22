// Chann-ed web unlock.
// Holds the app key server-side so the public page never contains it.
// Actions: unlock | check | register | unbind
//
// Storage: Upstash Redis REST (KV_REST_API_* or UPSTASH_REDIS_REST_*).
// If storage is missing or down, unlock still verifies codes and lets a paying
// buyer in; only the one-browser binding is skipped.

const crypto = require("crypto");

const SECRET_HEX = process.env.CE_SECRET || "";
const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const ORIGINS = [
  "https://yousifyacoub14.github.io",
  "http://localhost:8080",
];

const MOD = String.raw`window.__ceSave=function(){if(!S.db||!S.base)return;if(S.baseErrors&&S.baseErrors.length){showSaveMsg("err",t("saveBlocked"),S.baseErrors);return;}var res=S.ops.length?CORE.replay(S.base.buf,S.ops):{ok:true,bytes:S.base.buf,warnings:[]};if(!res.ok){showSaveMsg("err",t("saveBlocked"),res.errors);return;}var name=cleanName($("outName")?$("outName").value:"");if($("outName"))$("outName").value=name;var blob=new Blob([res.bytes],{type:"application/octet-stream"});var url=URL.createObjectURL(blob);var a=document.createElement("a");a.href=url;a.download=name;a.rel="noopener";document.body.appendChild(a);a.click();a.remove();setTimeout(function(){URL.revokeObjectURL(url)},5000);S.merged=false;renderBar();showSaveMsg("ok",t("saveOk",{n:res.bytes.length}),res.warnings||[]);toast(t("toastSaved",{name:name,size:Math.round(res.bytes.length/1024)}));hideUndo();};`;

function secret() {
  return Buffer.from(SECRET_HEX, "hex");
}
function sha256hex(s) {
  return crypto.createHash("sha256").update(s, "utf8").digest("hex");
}
function hmac(key, msg) {
  return crypto.createHmac("sha256", key).update(msg, "utf8").digest();
}
function base32(data, bytes, chars) {
  let out = "", buf = 0, bits = 0, idx = 0;
  while (out.length < chars) {
    while (bits < 5) {
      const b = idx < bytes ? data[idx] : 0;
      idx++;
      buf = ((buf << 8) | b) >>> 0;
      bits += 8;
    }
    out += B32.charAt((buf >>> (bits - 5)) & 0x1f);
    bits -= 5;
  }
  return out;
}
function normalise(s) {
  s = String(s || "").toUpperCase().replace(/[^0-9A-Z]/g, "");
  return s.replace(/O/g, "0").replace(/[IL]/g, "1");
}
function unlockCode(dev) {
  const mac = hmac(secret(), "unlock-v1|" + normalise(dev));
  return base32(mac, 8, 12);
}
function sellerKey() {
  return hmac(secret(), "seller-v1").toString("hex");
}
function eq(a, b) {
  const A = Buffer.from(String(a)), B = Buffer.from(String(b));
  return A.length === B.length && crypto.timingSafeEqual(A, B);
}
function codeHash(code) {
  return sha256hex("ce-code|" + normalise(code)).slice(0, 32);
}

function store() {
  const url = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
  const tok = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
  return url && tok ? { url, tok } : null;
}
async function kv(cmd) {
  const s = store();
  if (!s) return null;
  try {
    const r = await fetch(s.url, {
      method: "POST",
      headers: { Authorization: "Bearer " + s.tok, "Content-Type": "application/json" },
      body: JSON.stringify(cmd),
    });
    if (!r.ok) return null;
    const j = await r.json();
    return j.result === undefined ? null : j.result;
  } catch (e) {
    return null;
  }
}
async function getJson(key) {
  const v = await kv(["GET", key]);
  if (!v) return null;
  try { return JSON.parse(v); } catch (e) { return null; }
}
async function setJson(key, val, ttl) {
  const cmd = ttl ? ["SET", key, JSON.stringify(val), "EX", ttl] : ["SET", key, JSON.stringify(val)];
  return (await kv(cmd)) !== null;
}

function cors(req, res) {
  const o = req.headers.origin || "";
  res.setHeader("Access-Control-Allow-Origin", ORIGINS.includes(o) ? o : ORIGINS[0]);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "POST, GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Access-Control-Max-Age", "86400");
}

module.exports = async (req, res) => {
  cors(req, res);
  if (req.method === "OPTIONS") return res.status(204).end();
  if (!SECRET_HEX) return res.status(500).json({ status: "error", error: "no_secret" });

  let body = req.body;
  if (typeof body === "string") { try { body = JSON.parse(body); } catch (e) { body = {}; } }
  if (!body || typeof body !== "object") body = {};

  const action = body.action || "unlock";
  const code = normalise(body.code);
  const bid = String(body.bid || "").replace(/[^0-9a-zA-Z_-]/g, "").slice(0, 64);

  try {
    if (action === "register") {
      const dev = normalise(body.dev);
      if (dev.length !== 8) return res.status(200).json({ status: "bad_dev" });
      if (!eq(unlockCode(dev), code)) return res.status(200).json({ status: "bad_code" });
      const h = codeHash(code);
      const ok = await setJson("ce:reg:" + h, { at: Date.now(), dev: sha256hex("ce-dev|" + dev).slice(0, 16) });
      return res.status(200).json({ status: ok ? "registered" : "no_store", hash: h });
    }

    if (action === "unbind") {
      if (!eq(sellerKey(), String(body.key || ""))) return res.status(200).json({ status: "denied" });
      await kv(["DEL", "ce:bind:" + codeHash(code)]);
      return res.status(200).json({ status: "unbound" });
    }

    // unlock / check
    if (code.length !== 12) return res.status(200).json({ status: "invalid" });
    if (!bid) return res.status(200).json({ status: "invalid" });

    const h = codeHash(code);
    const bound = await getJson("ce:bind:" + h);

    if (bound && bound.bid === bid) {
      return res.status(200).json(action === "check" ? { status: "ok" } : { status: "ok", mod: MOD });
    }
    if (bound && bound.bid !== bid) {
      return res.status(200).json({ status: "bound" });
    }

    const reg = await getJson("ce:reg:" + h);
    let verified = !!reg;
    if (!verified) {
      const dev = normalise(body.dev);
      if (dev.length === 8 && eq(unlockCode(dev), code)) verified = true;
    }
    if (!verified) return res.status(200).json({ status: "unknown" });

    await setJson("ce:bind:" + h, { bid: bid, at: Date.now() });
    if (!reg) await setJson("ce:reg:" + h, { at: Date.now(), via: "dev" });
    return res.status(200).json(action === "check" ? { status: "ok" } : { status: "ok", mod: MOD });
  } catch (e) {
    return res.status(200).json({ status: "error" });
  }
};
