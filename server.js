require('dotenv').config({ quiet: true });
const express = require('express');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');
const { MongoClient, ObjectId, Binary } = require('mongodb');

const PORT = Number(process.env.PORT || 3000);
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || '');
const CLIENT_TOKEN_TTL = 10 * 60 * 1000;
const ADMIN_TOKEN_TTL = 12 * 60 * 60 * 1000;
const PACKAGE_DAYS = { daily: 1, weekly: 7, monthly: 30, lifetime: 0 };
const PACKAGE_LABEL = { daily: 'Günlük', weekly: 'Haftalık', monthly: 'Aylık', lifetime: 'Ömür boyu' };
const KEY_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const KEY_RE = /^ARAZ(-[A-Z0-9]{5}){4}$/;

const app = express();
app.use(express.json({ limit: '64kb' }));

// Static UI assets live in MongoDB so the panel works on ephemeral hosts
// (Render free instances wipe the filesystem on every deploy).
const ASSET_TYPES = {
  'index.html': 'text/html; charset=utf-8',
  'admin.html': 'text/html; charset=utf-8',
  'css/style.css': 'text/css; charset=utf-8',
  'js/app.js': 'application/javascript; charset=utf-8',
  'js/admin.js': 'application/javascript; charset=utf-8',
  'img/logo.jpeg': 'image/jpeg',
};
const ADMIN_PATH = '/yoksunuz';
app.use((req, res, next) => {
  if (req.method !== 'GET' || !db) return next();
  if (req.path === ADMIN_PATH) {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    db.collection('site_assets').findOne({ _id: 'admin.html' }).then((row) => {
      if (row && row.bin) res.send(Buffer.from(row.bin.buffer));
      else next();
    }).catch(() => next());
    return;
  }
  if (req.path === '/admin.html' || req.path === '/admin' || req.path.startsWith('/admin/')) {
    res.status(404).end();
    return;
  }
  const key = req.path === '/' ? 'index.html' : req.path.replace(/^\/+/, '');
  if (!Object.prototype.hasOwnProperty.call(ASSET_TYPES, key)) return next();
  res.setHeader('Content-Type', ASSET_TYPES[key]);
  res.setHeader('Cache-Control', 'no-cache');
  db.collection('site_assets').findOne({ _id: key }).then((row) => {
    if (row && row.bin) res.send(Buffer.from(row.bin.buffer));
    else next();
  }).catch(() => next());
});
app.use(express.static(path.join(__dirname, 'public')));

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 60 * 1024 * 1024 } });

let db = null;
const keysCol = () => db.collection('store_keys');
const productsCol = () => db.collection('store_products');

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}
const fail = (status, message) => { throw new HttpError(status, message); };
const route = (fn) => (req, res, next) => { Promise.resolve(fn(req, res, next)).catch(next); };

function normKey(value) {
  return String(value ?? '').trim().toUpperCase().replace(/\s+/g, '');
}

function genKey() {
  const bytes = crypto.randomBytes(20);
  let out = 'ARAZ';
  for (let group = 0; group < 4; group++) {
    out += '-';
    for (let i = 0; i < 5; i++) out += KEY_ALPHABET[bytes[group * 5 + i] % 32];
  }
  return out;
}

function sign(payload, ttlMs) {
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + ttlMs })).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET).update(body).digest('base64url').slice(0, 32);
  return `${body}.${sig}`;
}

function verifyToken(token) {
  if (typeof token !== 'string' || token.length < 16 || token.length > 1024) return null;
  const dot = token.lastIndexOf('.');
  if (dot < 1) return null;
  const body = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expected = crypto.createHmac('sha256', SECRET).update(body).digest('base64url').slice(0, 32);
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!data || typeof data.exp !== 'number' || data.exp < Date.now()) return null;
    return data;
  } catch {
    return null;
  }
}

function passwordOk(input) {
  const given = Buffer.from(String(input ?? ''));
  const real = Buffer.from(ADMIN_PASSWORD);
  return given.length === real.length && crypto.timingSafeEqual(given, real);
}

function clientIp(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return forwarded || req.socket.remoteAddress || '';
}

const loginBuckets = new Map();
function loginLimited(ip) {
  const slot = Math.floor(Date.now() / 300000);
  const key = ip + ':' + slot;
  const n = (loginBuckets.get(key) || 0) + 1;
  loginBuckets.set(key, n);
  if (loginBuckets.size > 4096) {
    for (const k of loginBuckets.keys()) if (Number(k.slice(k.lastIndexOf(':') + 1)) < slot - 2) loginBuckets.delete(k);
  }
  return n > 8;
}

async function writeLog(actor, action, keyId, detail) {
  await db.collection('store_key_logs').insertOne({
    actor, action, keyId: String(keyId ?? ''), detail: String(detail ?? ''), at: new Date().toISOString(),
  });
}

function keyState(doc, nowMs) {
  if (doc.cancelledAt) return 'cancelled';
  if (doc.expiresAt && new Date(doc.expiresAt).getTime() <= nowMs) return 'expired';
  if (!doc.activatedAt) return 'unused';
  return 'active';
}

function toObjectId(value) {
  try { return new ObjectId(String(value)); } catch { return fail(400, 'Geçersiz id'); }
}
app.get('/api/settings', route(async (_req, res) => {
  const s = (await db.collection('store_settings').findOne({ _id: 'site' })) || {};
  res.json({
    ok: true,
    settings: {
      storeName: s.storeName || 'Araz Store',
      heroTitle: s.heroTitle || 'Oyununu bir üst seviyeye taşı',
      heroSubtitle: s.heroSubtitle || '',
      announcement: s.announcement || '',
      discordInvite: s.discordInvite || 'https://discord.gg/ZDsdZW7hQz',
      supportHours: s.supportHours || '7/24',
    },
  });
}));

app.get('/api/products', route(async (_req, res) => {
  const products = await productsCol().find({ hidden: { $ne: true } }).sort({ featured: -1, price: 1 }).toArray();
  const rows = await keysCol().aggregate([
    { $match: { activatedAt: null, cancelledAt: null } },
    { $group: { _id: '$productSlug', n: { $sum: 1 } } },
  ]).toArray();
  const stock = new Map(rows.map((r) => [r._id, r.n]));
  res.json({
    ok: true,
    products: products.map((p) => ({
      id: String(p._id),
      name: p.name,
      slug: p.slug,
      category: p.category || '',
      description: p.description || '',
      badge: p.badge || '',
      featured: p.featured === true,
      image: p.image || '',
      packages: Array.isArray(p.packages) ? p.packages : [],
      stock: stock.get(p.slug) || 0,
    })),
  });
}));

app.post('/api/check', route(async (req, res) => {
  const key = normKey(req.body && req.body.key);
  if (!KEY_RE.test(key)) fail(400, 'Key formatı hatalı');
  const doc = await keysCol().findOne({ key });
  if (!doc) fail(404, 'Key bulunamadı');
  const now = Date.now();
  const status = keyState(doc, now);
  res.json({
    ok: true,
    key: {
      product: doc.productName,
      slug: doc.productSlug,
      status,
      durationDays: doc.durationDays ?? 0,
      activatedAt: doc.activatedAt,
      expiresAt: doc.expiresAt,
      remainingMs: status === 'active' ? (doc.expiresAt ? new Date(doc.expiresAt).getTime() - now : -1) : null,
      hwidBound: Boolean(doc.hwid),
      hwidHint: doc.hwid ? `${doc.hwid.slice(0, 6)}••••` : '',
    },
  });
}));

app.post('/api/auth/verify', route(async (req, res) => {
  const body = req.body || {};
  const key = normKey(body.key);
  const hwid = String(body.hwid || '').trim().toLowerCase();
  const product = String(body.product || '').trim();
  if (!KEY_RE.test(key)) fail(400, 'Key formatı hatalı');
  if (!/^[a-f0-9]{32,128}$/.test(hwid)) fail(400, 'HWID geçersiz');

  const doc = await keysCol().findOne({ key });
  if (!doc) fail(401, 'Geçersiz key');
  if (doc.cancelledAt) fail(403, 'Key iptal edilmiş');
  if (product && doc.productSlug !== product) fail(403, 'Key bu ürün için geçerli değil');
  const now = Date.now();
  if (doc.expiresAt && new Date(doc.expiresAt).getTime() <= now) fail(403, 'Key süresi dolmuş');
  if (doc.hwidLocked !== false && doc.hwid && doc.hwid !== hwid) fail(403, 'Key başka bir cihaza kilitli');

  const patch = { lastCheckAt: new Date(now), lastIp: clientIp(req), updatedAt: new Date(now) };
  const firstUse = !doc.activatedAt;
  if (firstUse) {
    patch.activatedAt = new Date(now);
    patch.expiresAt = doc.durationDays > 0 ? new Date(now + doc.durationDays * 86400000) : null;
    if (doc.hwidLocked !== false) patch.hwid = hwid;
    patch.activationCount = (doc.activationCount || 0) + 1;
  }
  await keysCol().updateOne({ _id: doc._id }, { $set: patch });
  if (firstUse) await writeLog('auth', 'activate', String(doc._id), `hwid=${hwid.slice(0, 16)} ip=${clientIp(req)}`);

  res.json({
    ok: true,
    token: sign({ k: doc.key, h: hwid, p: doc.productSlug }, CLIENT_TOKEN_TTL),
    product: doc.productSlug,
    name: doc.productName,
    durationDays: doc.durationDays ?? 0,
    expiresAt: patch.expiresAt ?? doc.expiresAt ?? null,
    firstUse,
  });
}));

app.post('/api/auth/heartbeat', route(async (req, res) => {
  const session = verifyToken(req.body && req.body.token);
  if (!session || !session.k || !session.h) fail(401, 'Oturum geçersiz');
  const doc = await keysCol().findOne({ key: session.k });
  if (!doc) fail(401, 'Key bulunamadı');
  if (doc.cancelledAt) fail(403, 'Key iptal edilmiş');
  const now = Date.now();
  if (doc.expiresAt && new Date(doc.expiresAt).getTime() <= now) fail(403, 'Key süresi dolmuş');
  if (doc.hwidLocked !== false && doc.hwid && doc.hwid !== session.h) fail(403, 'HWID uyuşmuyor');
  await keysCol().updateOne({ _id: doc._id }, { $set: { lastCheckAt: new Date(now), lastIp: clientIp(req) } });
  res.json({
    ok: true,
    token: sign({ k: doc.key, h: session.h, p: doc.productSlug }, CLIENT_TOKEN_TTL),
    name: doc.productName,
    remainingMs: doc.expiresAt ? new Date(doc.expiresAt).getTime() - now : -1,
  });
}));
function requireAdmin(req, res, next) {
  const data = verifyToken(req.headers['x-admin-token']);
  if (!data || data.role !== 'admin') {
    res.status(401).json({ ok: false, error: 'Yönetici oturumu gerekli' });
    return;
  }
  next();
}

app.post('/api/admin/login', route(async (req, res) => {
  if (!ADMIN_PASSWORD) fail(500, 'ADMIN_PASSWORD tanımlı değil');
  if (loginLimited(clientIp(req))) fail(429, 'Çok fazla deneme, 5 dk bekleyin');
  if (!passwordOk(req.body && req.body.password)) fail(401, 'Şifre hatalı');
  res.json({ ok: true, token: sign({ role: 'admin' }, ADMIN_TOKEN_TTL) });
}));

app.get('/api/admin/stats', requireAdmin, route(async (_req, res) => {
  const now = new Date();
  const col = keysCol();
  const [total, unused, active, expired, cancelled, perProduct] = await Promise.all([
    col.countDocuments({}),
    col.countDocuments({ activatedAt: null, cancelledAt: null }),
    col.countDocuments({ activatedAt: { $ne: null }, cancelledAt: null, $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }] }),
    col.countDocuments({ cancelledAt: null, expiresAt: { $ne: null, $lte: now } }),
    col.countDocuments({ cancelledAt: { $ne: null } }),
    col.aggregate([
      { $group: {
        _id: '$productName',
        total: { $sum: 1 },
        unused: { $sum: { $cond: [{ $and: [{ $eq: ['$activatedAt', null] }, { $eq: ['$cancelledAt', null] }] }, 1, 0] } },
      } },
      { $sort: { total: -1 } },
    ]).toArray(),
  ]);
  res.json({ ok: true, stats: { total, unused, active, expired, cancelled, perProduct } });
}));

app.get('/api/admin/keys', requireAdmin, route(async (req, res) => {
  const now = new Date();
  const page = Math.max(1, Number(req.query.page) || 1);
  const pageSize = 40;
  const and = [];
  const status = String(req.query.status || '');
  if (status === 'unused') and.push({ activatedAt: null }, { cancelledAt: null });
  else if (status === 'active') and.push({ activatedAt: { $ne: null } }, { cancelledAt: null }, { $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }] });
  else if (status === 'expired') and.push({ cancelledAt: null }, { expiresAt: { $ne: null, $lte: now } });
  else if (status === 'cancelled') and.push({ cancelledAt: { $ne: null } });
  const q = String(req.query.q || '').slice(0, 64);
  if (q) {
    const keyPart = new RegExp(q.replace(/[^A-Za-z0-9-]/g, '') || 'ARAZ', 'i');
    const plain = new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, ''), 'i');
    and.push({ $or: [{ key: keyPart }, { alias: plain }, { note: plain }] });
  }
  const filter = {};
  if (and.length) filter.$and = and;
  if (req.query.product) filter.productSlug = String(req.query.product);
  const col = keysCol();
  const [total, docs] = await Promise.all([
    col.countDocuments(filter),
    col.find(filter).sort({ createdAt: -1 }).skip((page - 1) * pageSize).limit(pageSize).toArray(),
  ]);
  res.json({
    ok: true,
    total,
    page,
    pageSize,
    keys: docs.map((d) => ({
      id: String(d._id),
      key: d.key,
      productSlug: d.productSlug,
      productName: d.productName,
      durationDays: d.durationDays ?? 0,
      alias: d.alias || '',
      note: d.note || '',
      status: keyState(d, now.getTime()),
      hwid: d.hwid || '',
      activatedAt: d.activatedAt,
      expiresAt: d.expiresAt,
      cancelledAt: d.cancelledAt,
      cancelReason: d.cancelReason || '',
      activationCount: d.activationCount || 0,
      lastCheckAt: d.lastCheckAt,
      lastIp: d.lastIp || '',
      createdAt: d.createdAt,
    })),
  });
}));

require('./panel-extra')({
  app, getDb: () => db, upload, requireAdmin, fail, route, toObjectId, ObjectId, Binary, crypto,
});

app.post('/api/admin/keys', requireAdmin, route(async (req, res) => {
  const body = req.body || {};
  const count = Number(body.count ?? 1);
  const packageKey = String(body.package || 'monthly');
  if (!Number.isInteger(count) || count < 1 || count > 100) fail(400, 'Adet 1-100 arasında olmalı');
  if (!Object.prototype.hasOwnProperty.call(PACKAGE_DAYS, packageKey)) fail(400, 'Geçersiz paket');
  const product = await productsCol().findOne({ _id: toObjectId(body.productId) });
  if (!product) fail(404, 'Ürün bulunamadı');
  const now = new Date();
  const makeDoc = () => ({
    key: genKey(),
    productId: product._id,
    productSlug: product.slug,
    productName: product.name,
    packageKey,
    durationDays: PACKAGE_DAYS[packageKey],
    hwidLocked: true,
    alias: String(body.alias || '').slice(0, 64),
    note: String(body.note || '').slice(0, 200),
    activatedAt: null, expiresAt: null, cancelledAt: null, cancelReason: '',
    hwid: '', hwidResetAt: null, activationCount: 0, lastCheckAt: null, lastIp: '',
    createdAt: now, updatedAt: now,
  });
  let docs = [];
  for (let attempt = 0; attempt < 3; attempt++) {
    docs = Array.from({ length: count }, makeDoc);
    try {
      await keysCol().insertMany(docs, { ordered: true });
      break;
    } catch (error) {
      if (error && error.code !== 11000) throw error;
      docs = [];
    }
  }
  if (!docs.length) fail(500, 'Key üretilemedi, tekrar deneyin');
  await writeLog('admin', 'create', '', `${count}x ${product.name} / ${PACKAGE_LABEL[packageKey]}`);
  res.json({ ok: true, keys: docs.map((d) => d.key) });
}));
app.post('/api/admin/keys/:id/cancel', requireAdmin, route(async (req, res) => {
  const id = toObjectId(req.params.id);
  const reason = String((req.body && req.body.reason) || '').slice(0, 200);
  const result = await keysCol().updateOne({ _id: id }, { $set: { cancelledAt: new Date(), cancelReason: reason, updatedAt: new Date() } });
  if (!result.matchedCount) fail(404, 'Key bulunamadı');
  await writeLog('admin', 'cancel', String(id), reason);
  res.json({ ok: true });
}));

app.post('/api/admin/keys/:id/restore', requireAdmin, route(async (req, res) => {
  const id = toObjectId(req.params.id);
  const result = await keysCol().updateOne({ _id: id }, { $set: { cancelledAt: null, cancelReason: '', updatedAt: new Date() } });
  if (!result.matchedCount) fail(404, 'Key bulunamadı');
  await writeLog('admin', 'restore', String(id), '');
  res.json({ ok: true });
}));

app.post('/api/admin/keys/:id/reset-hwid', requireAdmin, route(async (req, res) => {
  const id = toObjectId(req.params.id);
  const result = await keysCol().updateOne({ _id: id }, { $set: { hwid: '', hwidResetAt: new Date(), updatedAt: new Date() } });
  if (!result.matchedCount) fail(404, 'Key bulunamadı');
  await writeLog('admin', 'reset-hwid', String(id), '');
  res.json({ ok: true });
}));

app.post('/api/admin/settings', requireAdmin, route(async (req, res) => {
  const body = req.body || {};
  const patch = { updatedAt: new Date().toISOString() };
  for (const field of ['storeName', 'heroTitle', 'heroSubtitle', 'announcement', 'discordInvite', 'supportHours']) {
    if (typeof body[field] === 'string') patch[field] = body[field].slice(0, 500);
  }
  await db.collection('store_settings').updateOne({ _id: 'site' }, { $set: patch }, { upsert: true });
  await writeLog('admin', 'settings', '', Object.keys(patch).filter((k) => k !== 'updatedAt').join(','));
  res.json({ ok: true });
}));

app.get('/api/admin/logs', requireAdmin, route(async (_req, res) => {
  const logs = await db.collection('store_key_logs').find({}).sort({ at: -1 }).limit(80).toArray();
  res.json({ ok: true, logs: logs.map((l) => ({ id: String(l._id), actor: l.actor, action: l.action, detail: l.detail, at: l.at })) });
}));

async function readBuildManifest() {
  const row = await db.collection('client_builds').findOne({}, { sort: { uploadedAt: -1 }, projection: { bin: 0 } });
  if (!row) return null;
  return {
    version: row.version,
    sha256: row.sha256,
    size: row.size,
    notes: row.notes || '',
    uploadedAt: row.uploadedAt,
    url: '/download/aras_client.exe',
  };
}

app.get('/api/client/latest', route(async (_req, res) => {
  res.json({ ok: true, latest: await readBuildManifest() });
}));

app.get('/download/aras_client.exe', route(async (_req, res) => {
  const row = await db.collection('client_builds').findOne({}, { sort: { uploadedAt: -1 } });
  if (!row || !row.bin) {
    res.status(404).json({ ok: false, error: 'Build yayında değil' });
    return;
  }
  const buffer = Buffer.from(row.bin.buffer);
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', 'attachment; filename="aras_client.exe"');
  res.setHeader('Content-Length', String(buffer.length));
  res.send(buffer);
}));

app.get('/api/admin/client-build', requireAdmin, route(async (_req, res) => {
  res.json({ ok: true, latest: await readBuildManifest() });
}));

app.post('/api/admin/client-build', requireAdmin, upload.single('build'), route(async (req, res) => {
  const version = String((req.body && req.body.version) || '').trim();
  const notes = String((req.body && req.body.notes) || '').slice(0, 200);
  if (!/^\d+\.\d+\.\d+$/.test(version)) fail(400, 'Versiyon 1.0.0 formatında olmalı');
  if (!req.file || !req.file.buffer || req.file.size < 1024) fail(400, 'EXE dosyası gerekli');
  if (req.file.buffer[0] !== 0x4D || req.file.buffer[1] !== 0x5A) fail(400, 'Dosya geçerli bir EXE değil (MZ başlığı yok)');
  const sha256 = crypto.createHash('sha256').update(req.file.buffer).digest('hex');
  const manifest = { version, sha256, size: req.file.size, notes, uploadedAt: new Date() };
  await db.collection('client_builds').insertOne({ ...manifest, bin: new Binary(req.file.buffer) });
  await db.collection('client_builds').deleteMany({ uploadedAt: { $lt: new Date(Date.now() - 30 * 86400000) } });
  await writeLog('admin', 'client-build', '', `v${version} sha=${sha256.slice(0, 12)}`);
  res.json({ ok: true, latest: { ...manifest, url: '/download/aras_client.exe' } });
}));

function readOffsetSet(row) {
  return {
    id: String(row._id),
    version: row.version,
    note: row.note || '',
    content: row.content,
    approved: row.approved === true,
    createdAt: row.createdAt,
    approvedAt: row.approvedAt || null,
  };
}

app.get('/api/offsets/latest', route(async (_req, res) => {
  const row = await db.collection('offset_sets').findOne({ approved: true }, { sort: { approvedAt: -1 } });
  res.json({
    ok: true,
    latest: row ? { version: row.version, note: row.note || '', content: row.content, approvedAt: row.approvedAt } : null,
  });
}));

app.get('/api/admin/offsets', requireAdmin, route(async (_req, res) => {
  const rows = await db.collection('offset_sets').find({}).sort({ createdAt: -1 }).limit(20).toArray();
  res.json({ ok: true, sets: rows.map(readOffsetSet) });
}));

app.post('/api/admin/offsets', requireAdmin, route(async (req, res) => {
  const body = req.body || {};
  const version = String(body.version || '').trim().slice(0, 32);
  const note = String(body.note || '').slice(0, 200);
  const content = String(body.content || '');
  if (!version) fail(400, 'Versiyon gerekli');
  if (content.length < 20 || content.length > 4096) fail(400, 'Icerik 20-4096 karakter olmali');
  for (const key of ['process=', 'chain=', 'entryStride=', 'entrySkinOffset=']) {
    if (!content.includes(key)) fail(400, 'Icerikte ' + key + ' satiri yok');
  }
  const result = await db.collection('offset_sets').insertOne({
    version, note, content, approved: false, createdAt: new Date(), approvedAt: null,
  });
  await writeLog('admin', 'offsets-create', '', 'v' + version);
  res.json({ ok: true, id: String(result.insertedId) });
}));

app.post('/api/admin/offsets/:id/approve', requireAdmin, route(async (req, res) => {
  const id = toObjectId(req.params.id);
  const result = await db.collection('offset_sets').updateOne({ _id: id }, { $set: { approved: true, approvedAt: new Date() } });
  if (!result.matchedCount) fail(404, 'Set bulunamadi');
  await writeLog('admin', 'offsets-approve', String(id), '');
  res.json({ ok: true });
}));

app.use('/api', (_req, res) => res.status(404).json({ ok: false, error: 'Bulunamadı' }));
app.use((err, _req, res, _next) => {
  if (err instanceof HttpError) return res.status(err.status).json({ ok: false, error: err.message });
  if (err && err.type === 'entity.parse.failed') return res.status(400).json({ ok: false, error: 'Geçersiz JSON' });
  if (err && err.code === 'LIMIT_FILE_SIZE') return res.status(400).json({ ok: false, error: 'Dosya boyutu sınırı aşıldı (60 MB)' });
  console.error('[server]', err);
  return res.status(500).json({ ok: false, error: 'Sunucu hatası' });
});

(async () => {
  if (!process.env.MONGODB_URI) {
    console.error('MONGODB_URI tanımlı değil (.env)');
    process.exit(1);
  }
  const client = new MongoClient(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 15000 });
  await client.connect();
  db = client.db();
  app.listen(PORT, () => console.log(`ARAZ panel hazır: http://localhost:${PORT}`));
})().catch((error) => {
  console.error('Başlatma hatası:', error.message);
  process.exit(1);
});
