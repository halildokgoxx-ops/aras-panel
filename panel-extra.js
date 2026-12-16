// Extra admin surface: products CRUD, product images, storefront reviews.
// Mounted from server.js once the core helpers exist:
//   require('./panel-extra')({ app, getDb, upload, requireAdmin, fail, route, toObjectId, ObjectId, Binary, crypto });
module.exports = function mount({ app, getDb, upload, requireAdmin, fail, route, toObjectId, ObjectId, Binary, crypto }) {
  const db = () => getDb();
  const products = () => db().collection('store_products');
  const images = () => db().collection('product_images');
  const reviews = () => db().collection('store_reviews');

  const SLUG_RE = /^[a-z0-9-]{2,40}$/;
  const MIME_OK = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp' };

  function cleanPackages(list) {
    if (!Array.isArray(list)) return [];
    const out = [];
    for (const p of list.slice(0, 8)) {
      if (!p || typeof p !== 'object') continue;
      const key = String(p.key || '').trim();
      const price = Number(p.price);
      if (!key || !Number.isFinite(price) || price < 0 || price > 1000000) continue;
      out.push({ key: key.slice(0, 16), price: Math.round(price), oldPrice: Number.isFinite(Number(p.oldPrice)) && Number(p.oldPrice) > 0 ? Math.round(Number(p.oldPrice)) : null });
    }
    return out;
  }

  function productPatch(body, { creating } = {}) {
    const out = {};
    if (creating || typeof body.name === 'string') {
      const name = String(body.name || '').trim();
      if (name.length < 2 || name.length > 60) fail(400, 'Urun adi 2-60 karakter olmali');
      out.name = name;
    }
    if (creating || typeof body.slug === 'string') {
      const slug = String(body.slug || '').trim().toLowerCase();
      if (!SLUG_RE.test(slug)) fail(400, 'Slug 2-40 karakter, kucuk harf/rakam/tire');
      out.slug = slug;
    }
    if (typeof body.category === 'string') out.category = body.category.slice(0, 32);
    if (body.price !== undefined) {
      const price = Number(body.price);
      if (!Number.isFinite(price) || price < 0 || price > 1000000) fail(400, 'Fiyat gecersiz');
      out.price = Math.round(price);
    }
    if (body.oldPrice !== undefined) {
      const old = Number(body.oldPrice);
      out.oldPrice = Number.isFinite(old) && old > 0 ? Math.round(old) : null;
    }
    if (typeof body.description === 'string') out.description = body.description.slice(0, 2000);
    if (typeof body.badge === 'string') out.badge = body.badge.slice(0, 24);
    if (typeof body.featured === 'boolean') out.featured = body.featured;
    if (typeof body.hidden === 'boolean') out.hidden = body.hidden;
    if (typeof body.inStock === 'boolean') out.inStock = body.inStock;
    if (body.packages !== undefined) out.packages = cleanPackages(body.packages);
    out.updatedAt = new Date();
    return out;
  }

  // ---------------------------------------------------------------- products
  app.get('/api/admin/products', requireAdmin, route(async (_req, res) => {
    const rows = await products().find({}).sort({ createdAt: 1 }).toArray();
    res.json({
      ok: true,
      products: rows.map((p) => ({
        id: String(p._id),
        name: p.name || '',
        slug: p.slug || '',
        category: p.category || '',
        price: Number(p.price) || 0,
        oldPrice: p.oldPrice ?? null,
        description: p.description || '',
        badge: p.badge || '',
        featured: p.featured === true,
        hidden: p.hidden === true,
        inStock: p.inStock !== false,
        image: p.image || '',
        packages: Array.isArray(p.packages) ? p.packages : [],
      })),
    });
  }));

  app.post('/api/admin/products', requireAdmin, route(async (req, res) => {
    const patch = productPatch(req.body || {}, { creating: true });
    const dup = await products().findOne({ slug: patch.slug });
    if (dup) fail(400, 'Bu slug zaten var');
    patch.image = '';
    patch.inStock = patch.inStock !== false;
    patch.createdAt = new Date();
    const result = await products().insertOne(patch);
    res.json({ ok: true, id: String(result.insertedId) });
  }));

  app.post('/api/admin/products/:id', requireAdmin, route(async (req, res) => {
    const id = toObjectId(req.params.id);
    const patch = productPatch(req.body || {}, { creating: false });
    if (patch.slug) {
      const dup = await products().findOne({ slug: patch.slug, _id: { $ne: id } });
      if (dup) fail(400, 'Bu slug zaten var');
    }
    const result = await products().updateOne({ _id: id }, { $set: patch });
    if (!result.matchedCount) fail(404, 'Urun bulunamadi');
    res.json({ ok: true });
  }));

  app.delete('/api/admin/products/:id', requireAdmin, route(async (req, res) => {
    const id = toObjectId(req.params.id);
    const row = await products().findOne({ _id: id });
    if (!row) fail(404, 'Urun bulunamadi');
    await products().deleteOne({ _id: id });
    await images().deleteOne({ _id: String(id) });
    res.json({ ok: true });
  }));

  // ---------------------------------------------------------------- images
  app.post('/api/admin/products/:id/image', requireAdmin, upload.single('image'), route(async (req, res) => {
    const id = toObjectId(req.params.id);
    const row = await products().findOne({ _id: id });
    if (!row) fail(404, 'Urun bulunamadi');
    if (!req.file || !req.file.buffer) fail(400, 'Gorsel dosyasi gerekli');
    if (req.file.size > 5 * 1024 * 1024) fail(400, 'Gorsel en fazla 5 MB');
    const mime = MIME_OK[req.file.mimetype];
    if (!mime) fail(400, 'Sadece jpg/png/webp');
    await images().updateOne(
      { _id: String(id) },
      { $set: { productId: String(id), mime, bin: new Binary(req.file.buffer), size: req.file.size, updatedAt: new Date() } },
      { upsert: true },
    );
    const url = '/img/product/' + String(id) + '?v=' + Date.now().toString(36);
    await products().updateOne({ _id: id }, { $set: { image: url, updatedAt: new Date() } });
    res.json({ ok: true, url });
  }));

  app.get('/img/product/:id', route(async (req, res) => {
    if (!/^[0-9a-f]{24}$/i.test(String(req.params.id || ''))) fail(404, 'Gorsel yok');
    const row = await images().findOne({ _id: String(req.params.id) });
    if (!row || !row.bin) fail(404, 'Gorsel yok');
    res.setHeader('Content-Type', row.mime === 'png' ? 'image/png' : row.mime === 'webp' ? 'image/webp' : 'image/jpeg');
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.send(Buffer.from(row.bin.buffer));
  }));

  // ---------------------------------------------------------------- reviews
  app.get('/api/reviews', route(async (req, res) => {
    const product = String(req.query.product || '').slice(0, 40);
    if (!product) fail(400, 'product gerekli');
    const rows = await reviews()
      .find({ productSlug: product, hidden: { $ne: true } })
      .sort({ createdAt: -1 })
      .limit(20)
      .toArray();
    const total = await reviews().countDocuments({ productSlug: product, hidden: { $ne: true } });
    const avg = rows.length ? rows.reduce((s, r) => s + (Number(r.rating) || 5), 0) / rows.length : 5;
    res.json({
      ok: true,
      count: total,
      average: Math.round(avg * 10) / 10,
      reviews: rows.map((r) => ({ name: r.name || 'Musteri', rating: Number(r.rating) || 5, text: r.text || '', createdAt: r.createdAt })),
    });
  }));

  app.get('/api/admin/reviews', requireAdmin, route(async (_req, res) => {
    const rows = await reviews().find({}).sort({ createdAt: -1 }).limit(200).toArray();
    res.json({
      ok: true,
      reviews: rows.map((r) => ({
        id: String(r._id), productSlug: r.productSlug || '', name: r.name || '', rating: Number(r.rating) || 5,
        text: r.text || '', hidden: r.hidden === true, createdAt: r.createdAt,
      })),
    });
  }));

  app.post('/api/admin/reviews', requireAdmin, route(async (req, res) => {
    const body = req.body || {};
    const productSlug = String(body.productSlug || '').trim().toLowerCase();
    if (!SLUG_RE.test(productSlug)) fail(400, 'Urun secilmedi');
    const prod = await products().findOne({ slug: productSlug });
    if (!prod) fail(404, 'Urun bulunamadi');
    const name = String(body.name || '').trim().slice(0, 32);
    const text = String(body.text || '').trim().slice(0, 500);
    if (name.length < 2) fail(400, 'Isim 2-32 karakter');
    if (text.length < 5) fail(400, 'Yorum 5-500 karakter');
    const rating = Math.min(5, Math.max(3, Math.floor(Number(body.rating) || 5)));
    const result = await reviews().insertOne({ productSlug, name, rating, text, hidden: false, createdAt: new Date() });
    res.json({ ok: true, id: String(result.insertedId) });
  }));

  app.post('/api/admin/reviews/:id/hide', requireAdmin, route(async (req, res) => {
    const id = toObjectId(req.params.id);
    const row = await reviews().findOne({ _id: id });
    if (!row) fail(404, 'Yorum bulunamadi');
    await reviews().updateOne({ _id: id }, { $set: { hidden: !(row.hidden === true) } });
    res.json({ ok: true, hidden: !(row.hidden === true) });
  }));

  app.delete('/api/admin/reviews/:id', requireAdmin, route(async (req, res) => {
    const id = toObjectId(req.params.id);
    const result = await reviews().deleteOne({ _id: id });
    if (!result.deletedCount) fail(404, 'Yorum bulunamadi');
    res.json({ ok: true });
  }));
};
