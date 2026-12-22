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
  /* the keygen, opened as a file on the phone: a file:// page sends Origin: null.
     Without it the keygen could still mint codes but could not register them,
     and the buyer would have to type his device code as well. */
  "null"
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

/* Storage: Redis (REDIS_URL from the Vercel Redis integration).
   If Redis is missing or slow, unlock still verifies codes; only the
   one-browser binding is skipped, so a paying buyer is never stuck. */
let _client = null;
function redis() {
  if (_client) return _client;
  const url = process.env.REDIS_URL || process.env.KV_URL;
  if (!url) return null;
  try {
    const Redis = require("ioredis");
    _client = new Redis(url, {
      connectTimeout: 1500,
      maxRetriesPerRequest: 1,
      /* Commands queue while the socket is still connecting. With the queue off,
         the first command after a cold start was rejected, so the very first
         write (the binding) was lost and the buyer had to enter his code twice.
         The per-call timeout below still bounds every wait. */
      enableOfflineQueue: true,
      tls: url.indexOf("rediss://") === 0 ? {} : undefined,
    });
    _client.on("error", function () {});
  } catch (e) {
    _client = null;
  }
  return _client;
}
/* One place that waits for the socket to be usable. A brand-new instance
   connects lazily, and the first request on it used to race the connect. */
let _readyWait = null;
async function conn() {
  const c = redis();
  if (!c) return null;
  if (c.status === "ready") return c;
  if (!_readyWait) {
    _readyWait = new Promise(function (resolve) {
      let done = false;
      const fin = function () { if (!done) { done = true; resolve(); } };
      c.once("ready", fin);
      c.once("end", fin);
      c.once("error", fin);
      setTimeout(fin, 1500);
    });
  }
  await _readyWait;
  return c;
}

function withTimeout(p, ms) {
  return Promise.race([
    p,
    new Promise(function (resolve) { setTimeout(function () { resolve(null); }, ms); }),
  ]);
}
async function getJson(key) {
  const c = await conn();
  if (!c) return null;
  try {
    const v = await withTimeout(c.get(key), 2000);
    if (!v) return null;
    return JSON.parse(v);
  } catch (e) {
    return null;
  }
}
async function setJson(key, val) {
  const c = await conn();
  if (!c) return false;
  try {
    const r = await withTimeout(c.set(key, JSON.stringify(val)), 2000);
    return r !== null;
  } catch (e) {
    return false;
  }
}
async function delKey(key) {
  const c = await conn();
  if (!c) return false;
  try {
    const r = await withTimeout(c.del(key), 2000);
    return r !== null;
  } catch (e) {
    return false;
  }
}

/* Rate limit for the verify path only. A buyer retyping a code makes a few
   calls and the keygen makes one per code, so 60 calls per 10 minutes from one
   IP cannot touch a real person; a script guessing codes hits it at once.
   Redis down or slow means the limiter steps aside, never a buyer. */
async function rateHit(bucket, limit, windowSec) {
  const c = await conn();
  if (!c) return true;
  const key = "ce:rl:" + bucket;
  try {
    const n = await withTimeout(c.incr(key), 1500);
    if (n === null) return true;
    if (n === 1) await withTimeout(c.expire(key, windowSec), 1500);
    return n <= limit;
  } catch (e) {
    return true;
  }
}

function clientIp(req) {
  const xf = String((req.headers && req.headers["x-forwarded-for"]) || "");
  const first = xf.split(",")[0].trim();
  if (first) return first;
  return String((req.socket && req.socket.remoteAddress) || "unknown");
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
      await delKey("ce:bind:" + codeHash(code));
      return res.status(200).json({ status: "unbound" });
    }

    // unlock / check
    if (!(await rateHit("u:" + clientIp(req), 60, 600))) {
      return res.status(429).json({ status: "busy", error: "rate_limited" });
    }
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
