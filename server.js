const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const multer = require('multer');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const E = process.env;
const PORT = +E.PORT || 3000;
if (!E.JWT_SECRET || E.JWT_SECRET.length < 32 || !E.ENC_KEY || E.ENC_KEY.length < 32) {
  console.error('Thiếu JWT_SECRET hoặc ENC_KEY (mỗi cái >= 32 ký tự) trong file .env');
  process.exit(1);
}
const MIN = 10000, MAX = 5000000;
const BANK = { bank: E.BANK_NAME || '', number: E.BANK_NUMBER || '', holder: E.BANK_HOLDER || '' };

// ---------- Mã hóa mật khẩu game (AES-256-GCM) ----------
const KEY = crypto.createHash('sha256').update(E.ENC_KEY).digest();
const enc = (t) => {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const b = Buffer.concat([c.update(t, 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), b]).toString('base64');
};
const dec = (s) => {
  const b = Buffer.from(s, 'base64'), d = crypto.createDecipheriv('aes-256-gcm', KEY, b.subarray(0, 12));
  d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
};

// ---------- Database ----------
fs.mkdirSync('data', { recursive: true });
fs.mkdirSync('uploads', { recursive: true });
const db = new Database('data/shop.db');
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
  balance INTEGER NOT NULL DEFAULT 0 CHECK(balance >= 0), role TEXT NOT NULL DEFAULT 'user',
  locked INTEGER NOT NULL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS tiers(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, price INTEGER NOT NULL, info TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS accounts(
  id INTEGER PRIMARY KEY, type TEXT NOT NULL CHECK(type IN ('pick','rand')), tier_id INTEGER,
  name TEXT NOT NULL, rank TEXT NOT NULL DEFAULT '', heroes INTEGER NOT NULL DEFAULT 0, skins INTEGER NOT NULL DEFAULT 0,
  price INTEGER NOT NULL, info TEXT NOT NULL DEFAULT '', images TEXT NOT NULL DEFAULT '[]',
  game_user TEXT NOT NULL, game_pass TEXT NOT NULL, sold INTEGER NOT NULL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, account_id INTEGER NOT NULL, name TEXT NOT NULL, price INTEGER NOT NULL,
  game_user TEXT NOT NULL, game_pass TEXT NOT NULL, result TEXT NOT NULL DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS topups(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, amount INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
  sepay_id TEXT UNIQUE, created_at TEXT DEFAULT CURRENT_TIMESTAMP, done_at TEXT);
CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id);
`);
if (!db.prepare('SELECT 1 FROM tiers').get()) {
  const ins = db.prepare('INSERT INTO tiers(name,price,info) VALUES(?,?,?)');
  ins.run('Random Phổ thông', 50000, 'Rank Đồng đến Vàng|20 - 50 tướng');
  ins.run('Random Bạc', 150000, 'Rank Vàng đến Bạch Kim|50 - 80 tướng');
  ins.run('Random Vàng', 400000, 'Rank Kim Cương đến Tinh Anh|80 - 110 tướng');
  ins.run('Random Kim Cương', 900000, 'Rank Tinh Anh đến Cao Thủ|100 - 130 tướng');
}
if (!db.prepare("SELECT 1 FROM users WHERE role='admin'").get()) {
  if (!E.ADMIN_USER || !E.ADMIN_PASS || E.ADMIN_PASS.length < 8) {
    console.error('Cần ADMIN_USER và ADMIN_PASS (>= 8 ký tự) trong .env để tạo admin lần đầu.');
    process.exit(1);
  }
  db.prepare("INSERT INTO users(username,pw_hash,role) VALUES(?,?, 'admin')").run(E.ADMIN_USER, bcrypt.hashSync(E.ADMIN_PASS, 12));
  console.log('Đã tạo tài khoản admin:', E.ADMIN_USER);
}

// ---------- Tiện ích ----------
class Err extends Error {}
const wrap = (fn) => (req, res) => {
  try { fn(req, res); }
  catch (e) {
    if (e instanceof Err) return res.status(400).json({ error: e.message });
    console.error(e); res.status(500).json({ error: 'Lỗi máy chủ.' });
  }
};
const int = (v) => (/^-?\d+$/.test(String(v).trim()) ? parseInt(v, 10) : NaN);
const safeEq = (a, b) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const fails = new Map();
const limited = (ip) => { const f = fails.get(ip); return f && f.n >= 10 && Date.now() - f.t < 15 * 60e3; };
const addFail = (ip) => { const f = fails.get(ip) || { n: 0, t: 0 }; f.n = Date.now() - f.t > 15 * 60e3 ? 1 : f.n + 1; f.t = Date.now(); fails.set(ip, f); };

function auth(req, res, next) {
  try {
    const p = jwt.verify(req.cookies.t, E.JWT_SECRET);
    const u = db.prepare('SELECT id,username,balance,role,locked FROM users WHERE id=?').get(p.id);
    if (!u || u.locked) throw 0;
    req.user = u; next();
  } catch { res.status(401).json({ error: 'Vui lòng đăng nhập.' }); }
}
const adminOnly = (req, res, next) => (req.user.role === 'admin' ? next() : res.status(403).json({ error: 'Không có quyền.' }));
const setCookie = (res, id) => res.cookie('t', jwt.sign({ id }, E.JWT_SECRET, { expiresIn: '7d' }),
  { httpOnly: true, sameSite: 'lax', secure: E.NODE_ENV === 'production', maxAge: 7 * 864e5 });
const me = (u) => ({ username: u.username, balance: u.balance, role: u.role });

// ---------- App ----------
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => { res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin' }); next(); });
app.use(express.json({ limit: '100kb' }));
app.use(cookieParser());
app.use('/uploads', express.static('uploads', { maxAge: '7d' }));
app.use(express.static('public'));
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));

// ----- Tài khoản người dùng -----
app.post('/api/register', wrap((req, res) => {
  if (limited(req.ip)) throw new Err('Thử quá nhiều lần, vui lòng đợi 15 phút.');
  const { username, password } = req.body || {};
  if (!/^[a-zA-Z0-9_]{4,20}$/.test(username || '')) throw new Err('Tên đăng nhập 4-20 ký tự: chữ, số hoặc dấu gạch dưới.');
  if (typeof password !== 'string' || password.length < 6 || password.length > 72) throw new Err('Mật khẩu từ 6 đến 72 ký tự.');
  if (db.prepare('SELECT 1 FROM users WHERE username=? COLLATE NOCASE').get(username)) throw new Err('Tên đăng nhập đã tồn tại.');
  const id = db.prepare('INSERT INTO users(username,pw_hash) VALUES(?,?)').run(username, bcrypt.hashSync(password, 10)).lastInsertRowid;
  setCookie(res, id);
  res.json(me({ username, balance: 0, role: 'user' }));
}));
app.post('/api/login', wrap((req, res) => {
  if (limited(req.ip)) throw new Err('Thử quá nhiều lần, vui lòng đợi 15 phút.');
  const { username, password } = req.body || {};
  const u = db.prepare('SELECT * FROM users WHERE username=? COLLATE NOCASE').get(String(username || ''));
  if (!u || !bcrypt.compareSync(String(password || ''), u.pw_hash)) { addFail(req.ip); throw new Err('Sai tên đăng nhập hoặc mật khẩu.'); }
  if (u.locked) throw new Err('Tài khoản đã bị khóa.');
  setCookie(res, u.id);
  res.json(me(u));
}));
app.post('/api/logout', (req, res) => { res.clearCookie('t'); res.json({ ok: true }); });
app.get('/api/me', auth, (req, res) => res.json(me(req.user)));

// ----- Cửa hàng (công khai) -----
const pub = (a) => ({ id: a.id, name: a.name, rank: a.rank, heroes: a.heroes, skins: a.skins, price: a.price, info: a.info, images: JSON.parse(a.images) });
app.get('/api/accounts', (req, res) => {
  res.json(db.prepare("SELECT * FROM accounts WHERE type='pick' AND sold=0 ORDER BY id DESC").all().map(pub));
});
app.get('/api/random', (req, res) => {
  res.json(db.prepare(`SELECT t.id,t.name,t.price,t.info,
    (SELECT COUNT(*) FROM accounts a WHERE a.tier_id=t.id AND a.type='rand' AND a.sold=0) AS stock FROM tiers t ORDER BY t.price`).all());
});
app.get('/api/config', (req, res) => res.json({ bank: BANK, min: MIN, max: MAX }));

// ----- Mua hàng (giao dịch nguyên tử: trừ tiền + đánh dấu đã bán + tạo đơn) -----
const purchase = (uid, getAcc) => db.transaction(() => {
  const u = db.prepare('SELECT balance FROM users WHERE id=?').get(uid);
  const a = getAcc();
  if (!a) throw new Err('Tài khoản không còn hoặc đã được bán.');
  if (u.balance < a.price) throw new Err('Số dư không đủ, vui lòng nạp thêm.');
  if (!db.prepare('UPDATE accounts SET sold=1 WHERE id=? AND sold=0').run(a.id).changes) throw new Err('Tài khoản vừa được bán cho người khác.');
  db.prepare('UPDATE users SET balance=balance-? WHERE id=?').run(a.price, uid);
  const result = a.type === 'rand' ? `Acc ${a.rank}, ${a.heroes} tướng, ${a.skins} trang phục` : '';
  db.prepare('INSERT INTO orders(user_id,account_id,name,price,game_user,game_pass,result) VALUES(?,?,?,?,?,?,?)')
    .run(uid, a.id, a.name, a.price, a.game_user, a.game_pass, result);
  return { result, balance: u.balance - a.price };
})();
app.post('/api/buy', auth, wrap((req, res) => {
  const id = int(req.body.accountId);
  res.json(purchase(req.user.id, () => db.prepare("SELECT * FROM accounts WHERE id=? AND type='pick' AND sold=0").get(id)));
}));
app.post('/api/buy-random', auth, wrap((req, res) => {
  const tid = int(req.body.tierId);
  const t = db.prepare('SELECT * FROM tiers WHERE id=?').get(tid);
  if (!t) throw new Err('Gói random không tồn tại.');
  res.json(purchase(req.user.id, () => db.prepare("SELECT * FROM accounts WHERE type='rand' AND tier_id=? AND sold=0 ORDER BY RANDOM() LIMIT 1").get(tid)));
}));
app.get('/api/orders', auth, (req, res) => {
  res.json(db.prepare('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC').all(req.user.id).map((o) => ({
    id: 'DH' + (1000 + o.id), name: o.name, price: o.price, result: o.result, time: o.created_at,
    gameUser: o.game_user, gamePass: dec(o.game_pass),
  })));
});

// ----- Nạp tiền -----
app.post('/api/topup', auth, wrap((req, res) => {
  const amount = int(req.body.amount);
  if (!(amount >= MIN && amount <= MAX)) throw new Err('Số tiền nạp tối thiểu 10.000đ và tối đa 5.000.000đ.');
  if (db.prepare("SELECT COUNT(*) c FROM topups WHERE user_id=? AND status='pending'").get(req.user.id).c >= 5)
    throw new Err('Bạn có quá nhiều yêu cầu nạp đang chờ, vui lòng chuyển khoản hoặc đợi xử lý.');
  const id = db.prepare('INSERT INTO topups(user_id,amount) VALUES(?,?)').run(req.user.id, amount).lastInsertRowid;
  res.json({ code: 'NAP' + id, amount, bank: BANK });
}));
// Webhook SePay: tự cộng tiền khi nhận được chuyển khoản có nội dung NAP<mã>
app.post('/api/webhook/sepay', (req, res) => {
  const k = E.SEPAY_API_KEY;
  if (!k || !safeEq(String(req.headers.authorization || ''), 'Apikey ' + k)) return res.status(401).json({ success: false });
  const b = req.body || {};
  const m = String((b.content || '') + ' ' + (b.code || '')).match(/NAP(\d+)/i);
  if (b.transferType === 'in' && m) {
    const amount = Math.round(+b.transferAmount), sid = String(b.id);
    try {
      db.transaction(() => {
        const t = db.prepare('SELECT * FROM topups WHERE id=?').get(+m[1]);
        if (!t || t.status !== 'pending' || !(amount > 0)) return;
        if (db.prepare('SELECT 1 FROM topups WHERE sepay_id=?').get(sid)) return;
        db.prepare("UPDATE topups SET status='done',amount=?,sepay_id=?,done_at=CURRENT_TIMESTAMP WHERE id=?").run(amount, sid, t.id);
        db.prepare('UPDATE users SET balance=balance+? WHERE id=?').run(amount, t.user_id);
      })();
    } catch (e) { console.error('Webhook lỗi:', e); }
  }
  res.json({ success: true });
});

// ---------- Admin ----------
const A = express.Router();
app.use('/api/admin', auth, adminOnly, A);

A.get('/stats', (req, res) => {
  const q = (s) => db.prepare(s).get();
  res.json({
    users: q("SELECT COUNT(*) c FROM users WHERE role='user'").c,
    balance: q("SELECT COALESCE(SUM(balance),0) c FROM users WHERE role='user'").c,
    pick: q("SELECT COUNT(*) c FROM accounts WHERE type='pick' AND sold=0").c,
    rand: q("SELECT COUNT(*) c FROM accounts WHERE type='rand' AND sold=0").c,
    revenue: q('SELECT COALESCE(SUM(price),0) c FROM orders').c,
    pendingTopups: q("SELECT COUNT(*) c FROM topups WHERE status='pending'").c,
  });
});
A.get('/users', (req, res) => res.json(db.prepare("SELECT id,username,balance,locked,created_at FROM users WHERE role='user' ORDER BY id DESC").all()));
A.post('/users/:id/balance', wrap((req, res) => {
  const delta = int(req.body.delta);
  if (!delta || Math.abs(delta) > 1e9) throw new Err('Số tiền không hợp lệ.');
  const r = db.prepare("UPDATE users SET balance=balance+? WHERE id=? AND role='user' AND balance+?>=0").run(delta, +req.params.id, delta);
  if (!r.changes) throw new Err('Không thể cập nhật (số dư không được âm).');
  res.json({ ok: true });
}));
A.post('/users/:id/lock', wrap((req, res) => {
  db.prepare("UPDATE users SET locked=? WHERE id=? AND role='user'").run(req.body.locked ? 1 : 0, +req.params.id);
  res.json({ ok: true });
}));
A.get('/tiers', (req, res) => res.json(db.prepare('SELECT * FROM tiers ORDER BY price').all()));
A.get('/accounts', (req, res) => {
  res.json(db.prepare('SELECT * FROM accounts ORDER BY id DESC').all().map((a) => ({ ...pub(a), type: a.type, tierId: a.tier_id, sold: a.sold, gameUser: a.game_user, gamePass: dec(a.game_pass) })));
});

const EXT = { 'image/jpeg': '.jpg', 'image/png': '.png', 'image/webp': '.webp' };
const upload = multer({
  storage: multer.diskStorage({ destination: 'uploads', filename: (r, f, cb) => cb(null, crypto.randomBytes(16).toString('hex') + EXT[f.mimetype]) }),
  fileFilter: (r, f, cb) => cb(null, !!EXT[f.mimetype]),
  limits: { fileSize: 2 * 1024 * 1024, files: 5 },
}).array('images', 5);
const rmFiles = (list) => list.forEach((f) => fs.unlink(path.join('uploads', path.basename(f)), () => {}));

function saveAccount(req, res, id) {
  const b = req.body, files = (req.files || []).map((f) => f.filename);
  const cleanup = () => rmFiles(files);
  try {
    const old = id ? db.prepare('SELECT * FROM accounts WHERE id=?').get(id) : null;
    if (id && !old) throw new Err('Không tìm thấy tài khoản.');
    if (id && old.sold) throw new Err('Tài khoản đã bán, không thể sửa.');
    const type = id ? old.type : b.type;
    if (!['pick', 'rand'].includes(type)) throw new Err('Loại tài khoản không hợp lệ.');
    const gu = String(b.gameUser || '').trim(), gp = String(b.gamePass || '').trim();
    if (!gu || !gp || gu.length > 100 || gp.length > 100) throw new Err('Nhập tài khoản và mật khẩu game.');
    const d = { rank: String(b.rank || '').slice(0, 30), heroes: Math.max(0, int(b.heroes) || 0), skins: Math.max(0, int(b.skins) || 0), info: '', images: '[]', tier: null, name: '', price: 0 };
    if (type === 'rand') {
      const t = db.prepare('SELECT * FROM tiers WHERE id=?').get(int(b.tierId));
      if (!t) throw new Err('Chọn gói random.');
      Object.assign(d, { tier: t.id, name: t.name, price: t.price });
    } else {
      d.name = String(b.name || '').trim().slice(0, 100); d.price = int(b.price); d.info = String(b.info || '').slice(0, 1000);
      if (!d.name || !(d.price > 0)) throw new Err('Nhập tên và giá hợp lệ.');
      const keep = id ? (JSON.parse(b.keep || '[]').filter((f) => JSON.parse(old.images).includes(f))) : [];
      const imgs = keep.concat(files);
      if (!imgs.length) throw new Err('Thêm ít nhất 1 ảnh demo.');
      if (imgs.length > 5) throw new Err('Tối đa 5 ảnh demo.');
      d.images = JSON.stringify(imgs);
      if (id) rmFiles(JSON.parse(old.images).filter((f) => !imgs.includes(f)));
    }
    if (id) {
      db.prepare('UPDATE accounts SET tier_id=?,name=?,rank=?,heroes=?,skins=?,price=?,info=?,images=?,game_user=?,game_pass=? WHERE id=?')
        .run(d.tier, d.name, d.rank, d.heroes, d.skins, d.price, d.info, d.images, gu, enc(gp), id);
    } else {
      db.prepare('INSERT INTO accounts(type,tier_id,name,rank,heroes,skins,price,info,images,game_user,game_pass) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
        .run(type, d.tier, d.name, d.rank, d.heroes, d.skins, d.price, d.info, d.images, gu, enc(gp));
    }
    res.json({ ok: true });
  } catch (e) {
    cleanup();
    if (e instanceof Err) return res.status(400).json({ error: e.message });
    console.error(e); res.status(500).json({ error: 'Lỗi máy chủ.' });
  }
}
const up = (h) => (req, res) => upload(req, res, (err) => (err ? res.status(400).json({ error: 'Ảnh không hợp lệ (JPG/PNG/WEBP, tối đa 5 ảnh, mỗi ảnh dưới 2MB).' }) : h(req, res)));
A.post('/accounts', up((req, res) => saveAccount(req, res, null)));
A.put('/accounts/:id', up((req, res) => saveAccount(req, res, +req.params.id)));
A.delete('/accounts/:id', wrap((req, res) => {
  const a = db.prepare('SELECT * FROM accounts WHERE id=?').get(+req.params.id);
  if (!a) throw new Err('Không tìm thấy tài khoản.');
  if (a.sold) throw new Err('Tài khoản đã bán, không thể xóa (cần giữ lịch sử).');
  rmFiles(JSON.parse(a.images));
  db.prepare('DELETE FROM accounts WHERE id=?').run(a.id);
  res.json({ ok: true });
}));

A.get('/topups', (req, res) => res.json(db.prepare(
  'SELECT t.id,t.amount,t.status,t.created_at,t.done_at,u.username FROM topups t JOIN users u ON u.id=t.user_id ORDER BY t.id DESC LIMIT 200').all()
  .map((t) => ({ ...t, code: 'NAP' + t.id }))));
A.post('/topups/:id/approve', wrap((req, res) => {
  db.transaction(() => {
    const t = db.prepare('SELECT * FROM topups WHERE id=?').get(+req.params.id);
    if (!t || t.status !== 'pending') throw new Err('Yêu cầu không còn ở trạng thái chờ.');
    const amount = req.body.amount ? int(req.body.amount) : t.amount;
    if (!(amount > 0 && amount <= MAX)) throw new Err('Số tiền không hợp lệ.');
    db.prepare("UPDATE topups SET status='done',amount=?,done_at=CURRENT_TIMESTAMP WHERE id=?").run(amount, t.id);
    db.prepare('UPDATE users SET balance=balance+? WHERE id=?').run(amount, t.user_id);
  })();
  res.json({ ok: true });
}));
A.post('/topups/:id/reject', wrap((req, res) => {
  if (!db.prepare("UPDATE topups SET status='rejected',done_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'").run(+req.params.id).changes) throw new Err('Yêu cầu không còn ở trạng thái chờ.');
  res.json({ ok: true });
}));

app.listen(PORT, () => console.log(`ShopLQ chạy tại http://localhost:${PORT}  (admin: /admin)`));
