require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");
const Database = require("better-sqlite3");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const dataDir = path.join(__dirname, "data");
fs.mkdirSync(dataDir, { recursive: true });
const db = new Database(path.join(dataDir, "pak-casino.sqlite"));

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 mobile TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL,
 balance INTEGER NOT NULL DEFAULT 0 CHECK(balance >= 0),
 role TEXT NOT NULL DEFAULT 'user',
 blocked INTEGER NOT NULL DEFAULT 0,
 referral_code TEXT UNIQUE NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS transactions (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL,
 type TEXT NOT NULL,
 amount INTEGER NOT NULL DEFAULT 0,
 note TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS requests (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL,
 type TEXT NOT NULL CHECK(type IN ('demo_deposit','demo_withdrawal')),
 amount INTEGER NOT NULL CHECK(amount > 0),
 status TEXT NOT NULL DEFAULT 'pending',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 reviewed_at TEXT,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
`);

const q = (sql, ...args) => db.prepare(sql).get(...args);
const all = (sql, ...args) => db.prepare(sql).all(...args);
const run = (sql, ...args) => db.prepare(sql).run(...args);
const safeUser = u => ({ id:u.id, mobile:u.mobile, balance:u.balance, role:u.role, blocked:!!u.blocked, referralCode:u.referral_code });
function addTx(userId, type, amount, note) {
  run("INSERT INTO transactions(user_id,type,amount,note) VALUES(?,?,?,?)", userId, type, amount, note);
}
function makeRef() { return "PAK" + require("crypto").randomBytes(4).toString("hex").toUpperCase(); }

if (!process.env.SESSION_SECRET || !process.env.ADMIN_MOBILE || !process.env.ADMIN_PASSWORD) {
  console.error("Missing SESSION_SECRET, ADMIN_MOBILE, or ADMIN_PASSWORD in .env");
  process.exit(1);
}
if (process.env.ADMIN_PASSWORD.length < 12) {
  console.error("ADMIN_PASSWORD must be at least 12 characters.");
  process.exit(1);
}
(async () => {
  const existing = q("SELECT id FROM users WHERE mobile=?", process.env.ADMIN_MOBILE);
  if (!existing) {
    const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
    run("INSERT INTO users(mobile,password_hash,balance,role,referral_code) VALUES(?,?,0,'admin',?)",
      process.env.ADMIN_MOBILE, hash, makeRef());
    console.log("Initial admin account created.");
  }
})();

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: dataDir }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production", maxAge: 1000*60*60*8 }
}));
const authLimiter = rateLimit({ windowMs: 15*60*1000, limit: 30, standardHeaders: true, legacyHeaders: false });
app.use("/api/auth", authLimiter);
app.use(express.static(path.join(__dirname, "public")));

function requireAuth(req,res,next) {
  const u = req.session.user && q("SELECT * FROM users WHERE id=?", req.session.user.id);
  if (!u || u.blocked) return res.status(401).json({error:"Please log in again."});
  req.user = u; next();
}
function requireAdmin(req,res,next) {
  if (req.user.role !== "admin") return res.status(403).json({error:"Admin access required."});
  next();
}
app.get("/api/me", requireAuth, (req,res) => res.json({user:safeUser(req.user)}));

app.post("/api/auth/register", async (req,res) => {
  const mobile = String(req.body.mobile || "").trim();
  const password = String(req.body.password || "");
  if (!/^[0-9+ -]{10,16}$/.test(mobile)) return res.status(400).json({error:"Enter a valid mobile number."});
  if (password.length < 8 || password.length > 72) return res.status(400).json({error:"Password must be 8–72 characters."});
  if (q("SELECT id FROM users WHERE mobile=?", mobile)) return res.status(409).json({error:"Mobile number is already registered."});
  const hash = await bcrypt.hash(password, 12);
  let ref = makeRef();
  while (q("SELECT id FROM users WHERE referral_code=?", ref)) ref = makeRef();
  const result = run("INSERT INTO users(mobile,password_hash,balance,role,referral_code) VALUES(?,?,0,'user',?)", mobile, hash, ref);
  const user = q("SELECT * FROM users WHERE id=?", Number(result.lastInsertRowid));
  addTx(user.id, "registration", 0, "Account created with virtual balance Rs. 0");
  req.session.user = {id:user.id};
  res.json({user:safeUser(user)});
});
app.post("/api/auth/login", async (req,res) => {
  const mobile = String(req.body.mobile || "").trim();
  const password = String(req.body.password || "");
  const user = q("SELECT * FROM users WHERE mobile=?", mobile);
  if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({error:"Incorrect mobile number or password."});
  if (user.blocked) return res.status(403).json({error:"This account is blocked. Contact the demo administrator."});
  req.session.user = {id:user.id};
  res.json({user:safeUser(user)});
});
app.post("/api/auth/logout", (req,res) => req.session.destroy(() => res.json({ok:true})));

app.get("/api/transactions", requireAuth, (req,res) => {
  res.json({transactions:all("SELECT type,amount,note,created_at FROM transactions WHERE user_id=? ORDER BY id DESC LIMIT 100", req.user.id)});
});
app.get("/api/requests", requireAuth, (req,res) => {
  res.json({requests:all("SELECT id,type,amount,status,created_at FROM requests WHERE user_id=? ORDER BY id DESC LIMIT 50", req.user.id)});
});
app.post("/api/requests", requireAuth, (req,res) => {
  const type = String(req.body.type || "");
  const amount = Number(req.body.amount);
  if (!["demo_deposit","demo_withdrawal"].includes(type) || !Number.isSafeInteger(amount) || amount < 1 || amount > 1000000)
    return res.status(400).json({error:"Enter a valid demo request amount."});
  if (type === "demo_withdrawal" && amount > req.user.balance) return res.status(400).json({error:"Insufficient virtual balance."});
  run("INSERT INTO requests(user_id,type,amount) VALUES(?,?,?)", req.user.id, type, amount);
  res.json({ok:true,message:"Demo request submitted for admin review. No money is transferred."});
});

app.get("/api/admin/overview", requireAuth, requireAdmin, (req,res) => {
  res.json({
    users:q("SELECT COUNT(*) AS n FROM users WHERE role='user'").n,
    totalBalance:q("SELECT COALESCE(SUM(balance),0) AS n FROM users").n,
    pendingRequests:q("SELECT COUNT(*) AS n FROM requests WHERE status='pending'").n,
    usersList:all("SELECT id,mobile,balance,blocked,created_at FROM users WHERE role='user' ORDER BY id DESC LIMIT 300"),
    requests:all("SELECT r.id,r.type,r.amount,r.status,r.created_at,u.mobile FROM requests r JOIN users u ON u.id=r.user_id ORDER BY r.id DESC LIMIT 100"),
    transactions:all("SELECT t.type,t.amount,t.note,t.created_at,u.mobile FROM transactions t JOIN users u ON u.id=t.user_id ORDER BY t.id DESC LIMIT 100")
  });
});
app.post("/api/admin/users/:id/balance", requireAuth, requireAdmin, (req,res) => {
  const id = Number(req.params.id), action = String(req.body.action || ""), amount = Number(req.body.amount);
  const user = q("SELECT * FROM users WHERE id=? AND role='user'", id);
  if (!user) return res.status(404).json({error:"User not found."});
  let next = user.balance, txType, note;
  if (action === "zero") { next=0; txType="admin_reset"; note="Admin set virtual balance to zero"; }
  else {
    if (!Number.isSafeInteger(amount) || amount < 1 || amount > 1000000) return res.status(400).json({error:"Enter a valid amount."});
    if (action === "add") { next += amount; txType="admin_credit"; note="Virtual balance added by admin"; }
    else if (action === "subtract") { if (amount > next) return res.status(400).json({error:"Balance cannot go below zero."}); next -= amount; txType="admin_debit"; note="Virtual balance deducted by admin"; }
    else return res.status(400).json({error:"Invalid action."});
  }
  db.exec("BEGIN");
  try { run("UPDATE users SET balance=? WHERE id=?", next, id); addTx(id,txType,action==="zero"?user.balance:amount,note); db.exec("COMMIT"); }
  catch(e) { db.exec("ROLLBACK"); throw e; }
  res.json({ok:true,balance:next});
});
app.post("/api/admin/users/:id/block", requireAuth, requireAdmin, (req,res) => {
  const id=Number(req.params.id), user=q("SELECT * FROM users WHERE id=? AND role='user'",id);
  if(!user) return res.status(404).json({error:"User not found."});
  run("UPDATE users SET blocked=? WHERE id=?", user.blocked?0:1,id);
  addTx(id,user.blocked?"account_unblocked":"account_blocked",0,"Admin changed account status");
  res.json({ok:true,blocked:!user.blocked});
});
app.post("/api/admin/requests/:id/review", requireAuth, requireAdmin, (req,res) => {
  const id=Number(req.params.id), decision=String(req.body.decision||"");
  const request=q("SELECT * FROM requests WHERE id=?",id);
  if(!request || request.status!=="pending") return res.status(404).json({error:"Pending request not found."});
  if(!["approve","reject"].includes(decision)) return res.status(400).json({error:"Invalid decision."});
  const user=q("SELECT * FROM users WHERE id=?",request.user_id);
  if(decision==="approve" && request.type==="demo_withdrawal" && request.amount>user.balance)
    return res.status(400).json({error:"User no longer has enough virtual balance."});
  db.exec("BEGIN");
  try {
    if(decision==="approve") {
      const delta=request.type==="demo_deposit"?request.amount:-request.amount;
      run("UPDATE users SET balance=balance+? WHERE id=?",delta,user.id);
      addTx(user.id,request.type,request.amount,request.type==="demo_deposit"?"Admin approved virtual demo credit":"Admin approved virtual demo withdrawal; no payout");
    }
    run("UPDATE requests SET status=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?",decision==="approve"?"approved":"rejected",id);
    db.exec("COMMIT");
  } catch(e) { db.exec("ROLLBACK"); throw e; }
  res.json({ok:true});
});

app.get("*", (req,res) => res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT, () => console.log(`PAK CASINO demo server listening on ${PORT}`));
