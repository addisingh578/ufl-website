const crypto = require("crypto");
const PASS = process.env.ORGANISER_PASSWORD, LIMIT = 54;
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const db = async (...cmd) => {
  const r = await fetch(URL_, { method: "POST", headers: { Authorization: "Bearer " + TOKEN }, body: JSON.stringify(cmd) });
  const j = await r.json(); if (j.error) throw new Error(j.error); return j.result;
};
const put = p => db("HSET", "players", p.id, JSON.stringify(p));
const sign = exp => exp + "." + crypto.createHmac("sha256", PASS).update("organiser:" + exp).digest("hex");
const valid = t => { const exp = Number(String(t).split(".")[0]); return exp > Date.now() && t.length === sign(exp).length && crypto.timingSafeEqual(Buffer.from(t), Buffer.from(sign(exp))); };
const send = (res, code, body, type = "application/json", extra = {}) => {
  res.writeHead(code, { "Content-Type": type, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...extra });
  res.end(type === "application/json" ? JSON.stringify(body) : body);
};
const read = async req => req.body || {};
const jpeg = s => {
  const b = Buffer.from(String(s).replace(/^data:image\/jpeg;base64,/, ""), "base64");
  return b.length < 2e6 && b[0] === 0xff && b[1] === 0xd8 ? b : null;
};
const validDob = s => {
  const m = /^(\d\d)\/(\d\d)\/(\d{4})$/.exec(s); if (!m) return false;
  const d = new Date(+m[3], m[2] - 1, +m[1]);
  return d.getDate() === +m[1] && d.getMonth() === m[2] - 1 && +m[3] >= 2008 && d <= new Date();
};
module.exports = async (req, res) => {
  let locked = false;
  try {
    if (!PASS || PASS.length < 8 || !URL_ || !TOKEN) return send(res, 500, { error: "Server setup is incomplete." });
    const url = "/api/" + new URL(req.url, "http://x").searchParams.get("p"), post = req.method === "POST";
    if (post && !String(req.headers["content-type"]).startsWith("application/json")) return send(res, 415, { error: "JSON required" });
    if (post && (url === "/api/register" || url === "/api/admin/decide")) {
      for (let i = 0; i < 40 && !locked; i++) {
        locked = await db("SET", "lock", "1", "NX", "PX", 10000) === "OK";
        if (!locked) await new Promise(r => setTimeout(r, 200));
      }
      if (!locked) return send(res, 503, { error: "Server is busy. Please try again." });
    }
    const players = Object.values((await db("HVALS", "players")) || []).map(x => JSON.parse(x));
    const approved = () => players.filter(p => p.status === "approved").sort((a, b) => a.approvedAt - b.approvedAt);
    if (url === "/api/slots") return send(res, 200, { confirmed: approved().length });
    if (url === "/api/approved") return send(res, 200, approved().map(p => ({ name: p.name, category: p.category })));
    if (post && !String(req.headers["content-type"]).startsWith("application/json")) return send(res, 415, { error: "JSON required" });
    if (post && url === "/api/register") {
      const b = await read(req), name = String(b.name || "").trim().slice(0, 60);
      const photo = jpeg(b.photo), pay = jpeg(b.payment);
      if (approved().length >= LIMIT) return send(res, 409, { error: "All 54 slots are filled. Registration is closed." });
      if (name.length < 2 || !validDob(b.dob) || !/^[6-9]\d{9}$/.test(b.mobile) || !["Batsman", "Bowler", "Wicketkeeper", "All-Rounder"].includes(b.category) || !photo || !pay)
        return send(res, 400, { error: "Some details are invalid. Please check the form." });
      if (players.some(p => p.mobile === b.mobile && p.status !== "rejected")) return send(res, 409, { error: "A form has already been submitted with this mobile number." });
      const id = crypto.randomUUID();
      await db("SET", "file:" + id + "-photo.jpg", photo.toString("base64"));
      await db("SET", "file:" + id + "-payment.jpg", pay.toString("base64"));
      await put({ id, name, dob: b.dob, mobile: b.mobile, category: b.category, status: "pending", createdAt: Date.now() }); return send(res, 201, { ok: true });
    }
    if (post && url === "/api/status") {
      const b = await read(req);
      const p = players.filter(p => p.mobile === b.mobile && p.dob === b.dob).pop();
      return send(res, 200, { status: p ? p.status : "not found" });
    }
    if (post && url === "/api/logout") return send(res, 200, { ok: true }, "application/json", { "Set-Cookie": "s=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0" });
    if (post && url === "/api/login") {
      const key = "tries:" + String(req.headers["x-forwarded-for"]).split(",")[0];
      if (Number(await db("GET", key)) >= 10) return send(res, 429, { error: "Too many attempts. Try again after 15 minutes." });
      const h = s => crypto.createHash("sha256").update(String(s)).digest();
      if (!crypto.timingSafeEqual(h((await read(req)).password), h(PASS))) { await db("INCR", key); await db("EXPIRE", key, 900); return send(res, 401, { error: "Wrong password" }); }
      const token = sign(Date.now() + 36e5);
      const secure = req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
      return send(res, 200, { ok: true }, "application/json", { "Set-Cookie": `s=${token}; HttpOnly; SameSite=Strict; Path=/${secure}` });
    }
    // Organiser only below
    const token = /(?:^|; )s=(\d+\.[a-f0-9]{64})/.exec(req.headers.cookie || "")?.[1];
    if (!token || !valid(token)) return send(res, 401, { error: "Please log in" });
    if (url === "/api/admin/players") return send(res, 200, players);
    const file = /^\/api\/admin\/file\/([a-f0-9-]{36}-(photo|payment)\.jpg)$/.exec(url);
    if (file) return send(res, 200, Buffer.from(await db("GET", "file:" + file[1]), "base64"), "image/jpeg");
    if (post && url === "/api/admin/decide") {
      const b = await read(req), p = players.find(p => p.id === b.id);
      if (!p || !["approved", "rejected"].includes(b.status)) return send(res, 400, { error: "Invalid request" });
      if (b.status === "approved" && p.status !== "approved") {
        if (approved().length >= LIMIT) return send(res, 409, { error: "All 54 slots are already full." });
        if (players.some(q => q !== p && q.mobile === p.mobile && q.status === "approved")) return send(res, 409, { error: "This number is already approved." });
        p.approvedAt = Date.now();
      }
      p.status = b.status; await put(p); return send(res, 200, { ok: true });
    }
    send(res, 404, { error: "Not found" });
  } catch (e) { console.error(e.message); send(res, 500, { error: "Request failed" }); }
  finally { if (locked) await db("DEL", "lock"); }
};
