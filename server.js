const express = require("express"), http = require("http"), path = require("path"), crypto = require("crypto");
const { Server } = require("socket.io"), Database = require("better-sqlite3");

const app = express(), srv = http.createServer(app);
const io = new Server(srv, { maxHttpBufferSize: 1e5 });
const db = new Database(process.env.DB_PATH || path.join(__dirname, "data.db"));
db.exec(`
create table if not exists reports(id integer primary key autoincrement, reported text, reporter text, at integer, transcript text, reason text);
create table if not exists blocks(did text primary key, until integer, reason text);
create table if not exists feedback(id integer primary key autoincrement, at integer, text text);
create table if not exists admin_log(id integer primary key autoincrement, at integer, admin text, action text);
create table if not exists pblocks(did text, other text, primary key(did, other));`);

const now = () => Date.now();
const str = (v, n = 40) => String(v || "").slice(0, n);

// ---------- অ্যাডমিন লগইন (Basic Auth) ----------
// ADMIN_USERS="নাম1:পাসওয়ার্ড1,নাম2:পাসওয়ার্ড2,..."
const admins = (process.env.ADMIN_USERS || "").split(",").map(s => s.trim()).filter(Boolean)
  .map(s => { const i = s.indexOf(":"); return [s.slice(0, i), s.slice(i + 1)]; });
const same = (a, b) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && crypto.timingSafeEqual(x, y); };
function auth(req, res, next) {
  const raw = Buffer.from((req.headers.authorization || "").split(" ")[1] || "", "base64").toString();
  const i = raw.indexOf(":"), u = raw.slice(0, i), p = raw.slice(i + 1);
  if (i < 0 || !admins.some(([n, w]) => same(n, u) && same(w, p))) {
    res.set("WWW-Authenticate", 'Basic realm="DCU Admin"').status(401).send("লগইন প্রয়োজন");
    return;
  }
  req.admin = u; next();
}
const logA = (a, x) => db.prepare("insert into admin_log(at,admin,action) values(?,?,?)").run(now(), a, x);

// ---------- শিক্ষার্থী যাচাই (এখন বন্ধ) ----------
// ভবিষ্যতে VERIFY_STUDENTS=on দিয়ে এখানে ইমেইল/OTP যাচাই যোগ করুন।
async function verifyStudent(socket, profile) {
  if (process.env.VERIFY_STUDENTS !== "on") return true;
  return false; // TODO: যাচাইয়ের কোড এখানে বসবে
}

// ---------- ম্যাচিং ----------
const queue = []; let pairs = 0, total = 0;
const bad = (process.env.BAD_WORDS || "").split(",").map(x => x.trim()).filter(Boolean);
const clean = t => bad.reduce((a, w) => a.split(w).join("***"), t);
const norm = t => t.replace(/[০-৯]/g, c => "০১২৩৪৫৬৭৮৯".indexOf(c));
// ফোন নম্বর (১০+ অঙ্ক) বা লিংক থাকলে মেসেজ আটকে যায়
const flagged = t => /\d(?:[\s\-.]*\d){9,}/.test(norm(t)) || /https?:\/\/|www\.|\.(?:com|net|org|me|link|bd|io)\b|t\.me|wa\.me/i.test(t);
const TAGS = ["গান", "ক্রিকেট", "বই", "মুভি", "গেমিং", "ভ্রমণ", "পড়াশোনা", "খাবার"];
const REASONS = ["হয়রানি", "অশালীন কথা", "স্প্যাম বা বিজ্ঞাপন", "ভুয়া পরিচয়", "অন্য কারণ"];
const ICE = ["ক্যান্টিনের সেরা খাবার কোনটা?", "ক্যাম্পাসে তোমার প্রিয় জায়গা কোনটা?", "শেষ কোন সিনেমা বা সিরিজ দেখেছ?", "একটা সুপার পাওয়ার পেলে কী চাইবে?", "বৃষ্টির দিনে ক্যাম্পাসে কী করতে ভালো লাগে?"];
const arr = v => Array.isArray(v) ? v.map(x => str(x, 20)).filter(x => TAGS.includes(x)).slice(0, 5) : [];
const ips = new Map(), MAX_IP = Number(process.env.MAX_PER_IP) || 40;
const g = (x, y) => x.want === "any" || x.want === y.gender;
const d = (x, y) => x.wantDist === "any" || x.wantDist === y.dist;
const cc = (x, y) => x.wantCampus === "any" || x.wantCampus === y.campus;
const compat = (a, b) => a !== b && a.prof.did !== b.prof.did && g(a.prof, b.prof) && g(b.prof, a.prof) && d(a.prof, b.prof) && d(b.prof, a.prof)
  && cc(a.prof, b.prof) && cc(b.prof, a.prof) && !a.pb.has(b.prof.did) && !b.pb.has(a.prof.did);
const common = (a, b) => a.prof.tags.filter(t => b.prof.tags.includes(t));
const pub = p => ({ campus: p.campus, dept: p.dept, ses: p.ses, dist: p.dist });
// কলেজ ও জেলা অনুযায়ী সক্রিয় (চ্যাটে/খোঁজায়) ইউজারের সংখ্যা; শুধু গণনা, কোনো পরিচয় নয়
function stats() {
  const campus = {}, dist = {};
  for (const [, k] of io.sockets.sockets) if (k.prof) {
    const c = k.prof.campus || "বলতে চাই না", d = k.prof.dist || "বলতে চাই না";
    campus[c] = (campus[c] || 0) + 1; dist[d] = (dist[d] || 0) + 1;
  }
  return { online: io.engine.clientsCount, campus, dist };
}

function match(s) {
  let i = -1, best = -1; // মিল থাকা আগ্রহ সবচেয়ে বেশি যার, তাকে বাছা হয়
  queue.forEach((o, j) => { if (compat(s, o)) { const sc = common(s, o).length; if (sc > best) { best = sc; i = j; } } });
  if (i < 0) { if (!queue.includes(s)) queue.push(s); s.emit("waiting"); return; }
  const o = queue.splice(i, 1)[0], pair = { log: [], rep: {} };
  s.peer = o; o.peer = s; s.pair = o.pair = pair; s.other = o.prof.did; o.other = s.prof.did;
  pairs++; total++;
  const cm = common(s, o), ice = ICE[Math.floor(Math.random() * ICE.length)];
  s.emit("matched", { ...pub(o.prof), common: cm, ice }); o.emit("matched", { ...pub(s.prof), common: cm, ice });
}
function leave(s) {
  const i = queue.indexOf(s); if (i >= 0) queue.splice(i, 1);
  const o = s.peer;
  if (o) { o.peer = null; s.peer = null; pairs--; o.emit("ended"); }
}
function block(did, hours, reason) {
  db.prepare("insert into blocks(did,until,reason) values(?,?,?) on conflict(did) do update set until=excluded.until, reason=excluded.reason")
    .run(did, now() + hours * 36e5, reason);
  for (const [, k] of io.sockets.sockets) if (k.prof && k.prof.did === did) { k.emit("blocked"); leave(k); k.disconnect(true); }
}
const limited = s => { const t = now(); s.hits = (s.hits || []).filter(x => t - x < 3000); s.hits.push(t); return s.hits.length > 6; };

io.on("connection", s => {
  const ip = String(s.handshake.headers["x-forwarded-for"] || s.handshake.address || "").split(",").pop().trim();
  if ((ips.get(ip) || 0) >= MAX_IP) { s.emit("notice", "এই নেটওয়ার্ক থেকে অনেক বেশি সংযোগ। পরে চেষ্টা করুন।"); s.disconnect(true); return; }
  ips.set(ip, (ips.get(ip) || 0) + 1);
  s.on("disconnect", () => ips.set(ip, Math.max(0, (ips.get(ip) || 1) - 1)));
  s.emit("stats", stats());

  s.on("join", async p => {
    p = p || {}; const did = str(p.did, 64); if (did.length < 8) return;
    const b = db.prepare("select until from blocks where did=?").get(did);
    if (b && b.until > now()) return s.emit("blocked");
    if (!(await verifyStudent(s, p))) return s.emit("notice", "শিক্ষার্থী যাচাই প্রয়োজন।");
    leave(s);
    s.prof = { did, campus: str(p.campus, 60), dept: str(p.dept), ses: str(p.ses), dist: str(p.dist), gender: str(p.gender), want: str(p.want), wantDist: str(p.wantDist), wantCampus: str(p.wantCampus, 60) || "any", tags: arr(p.tags) };
    s.pb = new Set(db.prepare("select other from pblocks where did=?").all(did).map(r => r.other));
    match(s);
  });
  s.on("next", () => { if (!s.prof) return; leave(s); match(s); });
  s.on("end", () => leave(s));
  s.on("msg", t => {
    if (!s.prof || !s.peer || limited(s)) return;
    t = str(t, 500).trim(); if (!t) return;
    if (flagged(t)) return s.emit("notice", "ফোন নম্বর বা লিংক পাঠানো নিষেধ। মেসেজটি পাঠানো হয়নি।");
    t = clean(t);
    s.peer.emit("msg", t);
    s.pair.log.push({ d: s.prof.did, t, at: now() }); if (s.pair.log.length > 30) s.pair.log.shift();
  });
  s.on("report", reason => {
    reason = REASONS.includes(reason) ? reason : "অন্য কারণ";
    if (!s.prof || !s.pair || !s.other || s.pair.rep[s.prof.did]) return;
    s.pair.rep[s.prof.did] = 1;
    const tr = s.pair.log.map(m => ({ who: m.d === s.prof.did ? "রিপোর্টকারী" : "রিপোর্টকৃত", t: m.t, at: m.at }));
    db.prepare("insert into reports(reported,reporter,at,transcript,reason) values(?,?,?,?,?)").run(s.other, s.prof.did, now(), JSON.stringify(tr), reason);
    const c = db.prepare("select count(distinct reporter) n from reports where reported=? and at>?").get(s.other, now() - 864e5).n;
    if (c >= 3) block(s.other, 24, "অটো: ২৪ ঘণ্টায় ৩টি রিপোর্ট");
  });
  s.on("typing", () => { const t = now(); if (s.peer && t - (s.tl || 0) > 1000) { s.tl = t; s.peer.emit("typing"); } });
  s.on("blockpeer", () => { // নিজে ব্লক: এই ব্যক্তির সাথে আর কখনো জোড়া লাগবে না
    if (!s.prof || !s.other) return;
    db.prepare("insert or ignore into pblocks(did,other) values(?,?)").run(s.prof.did, s.other);
    s.pb.add(s.other); leave(s); match(s);
  });
  s.on("feedback", t => { t = str(t, 1000).trim(); if (t && !limited(s)) db.prepare("insert into feedback(at,text) values(?,?)").run(now(), t); });
  s.on("disconnect", () => leave(s));
});
setInterval(() => io.emit("stats", stats()), 5000);

// ---------- অ্যাডমিন API ----------
// সব ফাইল একই স্তরে থাকে; শুধু নিচের তালিকার ফাইলগুলোই বাইরে থেকে খোলা যায় (server.js বা ডাটাবেস নয়)
const send = f => (q, r) => r.sendFile(path.join(__dirname, f));
for (const [u, f] of [["/", "index.html"], ["/index.html", "index.html"], ["/manifest.webmanifest", "manifest.webmanifest"], ["/sw.js", "sw.js"], ["/icon-192.png", "icon-192.png"], ["/icon-512.png", "icon-512.png"]]) app.get(u, send(f));
app.get("/admin", auth, send("admin.html"));
app.use("/api/admin", auth, express.json());
app.get("/api/admin/stats", (q, r) => r.json({ ...stats(), waiting: queue.length, chatting: pairs, total }));
app.get("/api/admin/reports", (q, r) => r.json(db.prepare("select * from reports order by id desc limit 100").all()));
app.get("/api/admin/blocks", (q, r) => r.json(db.prepare("select * from blocks where until>? order by until desc").all(now())));
app.get("/api/admin/feedback", (q, r) => r.json(db.prepare("select * from feedback order by id desc limit 100").all()));
app.post("/api/admin/block", (q, r) => {
  const did = str(q.body.did, 64), h = Math.min(Number(q.body.hours) || 24, 87600);
  if (!did) return r.status(400).end();
  block(did, h, "অ্যাডমিন: " + q.admin); logA(q.admin, `block ${did} ${h}h`); r.json({ ok: 1 });
});
app.post("/api/admin/unblock", (q, r) => {
  const did = str(q.body.did, 64);
  db.prepare("delete from blocks where did=?").run(did); logA(q.admin, `unblock ${did}`); r.json({ ok: 1 });
});

srv.listen(process.env.PORT || 3000, () => console.log("চালু আছে: http://localhost:" + (process.env.PORT || 3000)));
