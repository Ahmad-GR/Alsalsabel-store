const express = require('express');
const Stripe = require('stripe');
const stripe = process.env.STRIPE_SECRET_KEY ? Stripe(process.env.STRIPE_SECRET_KEY) : null;
const { protect, isAdmin } = require('../middleware/auth');
const { createTapCharge, verifyTapWebhookSignature } = require('../utils/tap');
// Cliq is presented as a manual bank-transfer option; no external Cliq API credentials are required.
const { getDb, runInTransaction, nowIso } = require('../lib/postgres');
const { getUserById } = require('./site');

function getCourseRows({ publishedOnly = false, ids = null } = {}) {
  const db = getDb();
  let whereParts = ['is_store_product = 1'];
  let params = [];

  if (Array.isArray(ids) && ids.length) {
    whereParts.push(`id IN (${ids.map(() => '?').join(', ')})`);
    params.push(...ids);
  }
  if (publishedOnly) {
    whereParts.push('is_published = 1 AND is_archived = 0 AND (course_end_at IS NULL OR course_end_at > CURRENT_TIMESTAMP)');
    whereParts.push("(COALESCE(product_type, 'physical') <> 'ebook' OR EXISTS (SELECT 1 FROM store_product_files f WHERE f.product_id = courses.id))");
  }

  const whereClause = whereParts.length ? `WHERE ${whereParts.join(' AND ')}` : '';
  return db.prepare(`SELECT * FROM courses ${whereClause} ORDER BY id ASC, created_at ASC`).all(...params);
}

function getCheckoutCourses(ids) {
  if (!Array.isArray(ids) || !ids.length || ids.length > 50) return [];
  const normalized = ids.map(Number);
  if (normalized.some(id => !Number.isSafeInteger(id) || id < 1) || new Set(normalized).size !== normalized.length) return [];
  const rows = getCourseRows({ ids: normalized, publishedOnly: true });
  return rows.length === normalized.length ? rows : [];
}

const router = express.Router();

function getPublicUrl(req, kind) {
  const origin = String(req.get('origin') || '').replace(/\/$/, '').trim();
  const configured = kind === 'client' ? process.env.CLIENT_URL : (process.env.SERVER_URL || process.env.PUBLIC_SERVER_URL);
  const originIsHttp = /^https?:\/\//i.test(origin);
  const configuredIsHttp = /^https?:\/\//i.test(String(configured || ''));

  if (kind === 'client' && originIsHttp && !/^https?:\/\/localhost(?::|\/|$)/i.test(origin)) return origin;
  if (configuredIsHttp && !/^https?:\/\/localhost(?::|\/|$)/i.test(String(configured))) return String(configured).replace(/\/$/, '');
  if (kind === 'client') return originIsHttp ? origin : (String(configured || '').replace(/\/$/, '') || origin);

  const forwardedProto = String(req.get('x-forwarded-proto') || '').split(',')[0].trim();
  const forwardedHost = String(req.get('x-forwarded-host') || req.get('host') || '').split(',')[0].trim();
  const protocol = forwardedProto || req.protocol || 'http';
  return forwardedHost ? `${protocol}://${forwardedHost}` : String(configured || 'http://localhost:5001').replace(/\/$/, '');
}

const paymentEnabled = process.env.ENABLE_PAYMENTS === 'true';
const emailNotificationsEnabled = process.env.SEND_PAYMENT_EMAILS === 'true';

if (!process.env.STRIPE_SECRET_KEY || !process.env.STRIPE_WEBHOOK_SECRET) {
  console.warn('Warning: Stripe keys are missing. تأكد من إعداد STRIPE_SECRET_KEY و STRIPE_WEBHOOK_SECRET');
}
if (!process.env.TAP_SECRET_KEY && !process.env.TAP_SECRET) {
  console.warn('Warning: Tap secret key is missing. تأكد من إعداد TAP_SECRET_KEY');
}

/**
 * Enrolls a user in the courses associated with a paid order.
 * @param {number} orderId - The internal SQLite ID of the order.
 */


router.get('/admin/orders', protect, isAdmin, (req, res) => {
  try {
    const rows = getDb().prepare(`
      SELECT
        o.id, o.order_id, o.total_amount, o.payment_amount, o.payment_currency, o.status, o.payment_method,
        o.payment_reference, o.created_at,
        u.first_name, u.last_name, u.email, u.phone,
        oi.course_id, oi.course_title, oi.price_at_time
      FROM (
        SELECT o.id FROM orders o
        WHERE EXISTS (
          SELECT 1 FROM order_items oi JOIN courses c ON c.id = oi.course_id
          WHERE oi.order_id = o.id AND c.is_store_product = 1
        )
        ORDER BY o.created_at DESC, o.id DESC LIMIT 200
      ) recent
      JOIN orders o ON o.id = recent.id
      JOIN users u ON u.id = o.user_id
      LEFT JOIN order_items oi ON oi.order_id = o.id
      ORDER BY o.created_at DESC, o.id DESC, oi.id ASC
    `).all();
    const ordersById = new Map();
    rows.forEach(row => {
      if (!ordersById.has(row.id)) {
        ordersById.set(row.id, {
          id: row.id,
          orderId: row.order_id,
          total: Number(row.total_amount || 0),
          paymentAmount: row.payment_amount == null ? null : Number(row.payment_amount),
          paymentCurrency: row.payment_currency || 'USD',
          status: row.status,
          paymentMethod: row.payment_method || '',
          paymentReference: row.payment_reference || '',
          createdAt: row.created_at,
          customerName: [row.first_name, row.last_name].filter(Boolean).join(' ').trim(),
          email: row.email,
          phone: row.phone || '',
          items: [],
        });
      }
      if (row.course_title) {
        ordersById.get(row.id).items.push({
          courseId: row.course_id,
          title: row.course_title,
          price: Number(row.price_at_time || 0),
        });
      }
    });
    const orders = Array.from(ordersById.values());
    const pendingCount = Number(getDb().prepare(`
      SELECT COUNT(*) AS count FROM orders o
      WHERE o.status = 'pending' AND EXISTS (
        SELECT 1 FROM order_items oi JOIN courses c ON c.id = oi.course_id
        WHERE oi.order_id = o.id AND c.is_store_product = 1
      )
    `).get().count || 0);
    return res.json({
      orders,
      pendingCount,
      limited: orders.length === 200,
    });
  } catch (error) {
    console.error('Could not load admin orders:', error.message);
    return res.status(500).json({ error: 'تعذر تحميل الطلبات' });
  }
});

router.post('/admin/orders/:orderId/confirm', protect, isAdmin, (req, res) => {
  if (!paymentEnabled) return res.status(503).json({ error: 'تأكيد المدفوعات معطل حالياً' });
  const orderId = Number(req.params.orderId);
  if (!Number.isSafeInteger(orderId) || orderId < 1) {
    return res.status(400).json({ error: 'رقم الطلب غير صالح' });
  }

  try {
    const result = runInTransaction(db => {
      const order = db.prepare(`
        SELECT id, payment_method, status FROM orders
        WHERE id = ? AND EXISTS (
          SELECT 1 FROM order_items oi JOIN courses c ON c.id = oi.course_id
          WHERE oi.order_id = orders.id AND c.is_store_product = 1
        )
      `).get(orderId);
      if (!order) return 'not_found';
      if (order.payment_method !== 'cliq' || order.status !== 'pending') return 'not_pending_cliq';

      const updated = db.prepare(`
        UPDATE orders SET status = 'paid', updated_at = ?
        WHERE id = ? AND payment_method = 'cliq' AND status = 'pending'
      `).run(nowIso(), orderId);
      if (!updated.changes) return 'not_pending_cliq';

      return 'confirmed';
    });

    if (result === 'not_found') return res.status(404).json({ error: 'الطلب غير موجود' });
    if (result !== 'confirmed') {
      return res.status(409).json({ error: 'الطلب ليس طلب كليك معلقاً، أو تمت معالجته مسبقاً' });
    }
    return res.json({ success: true, message: 'تم تأكيد استلام التحويل وتحديث حالة الطلب' });
  } catch (error) {
    console.error('Could not confirm Cliq order:', error.message);
    return res.status(500).json({ error: 'تعذر تأكيد الطلب' });
  }
});

/**
 * Sends a confirmation email after a successful purchase.
 * @param {object} order - The order object from the database.
 */
async function sendConfirmationEmail(order) {
  const user = getUserById(order.user_id);

  if (!user) return;

  // فرض تعطيل الإيميل بغض النظر عن حالة الإعدادات حتى تتحقق الطلب.
  if (!emailNotificationsEnabled) {
    console.log(`[EMAIL DISABLED] Email notifications are disabled for order ID ${order.id} to avoid إرسال رسائل.`);
    return;
  }

  // منع إرسال الرسائل حتى لو كان مفعل من البيئة
  console.log(`[EMAIL DISABLED] Forced disable of payment emails for ${user.email}, order ID ${order.id}.`);
  return;
}

// ══════════════════════════════════════════
// STRIPE PAYMENT ROUTES
// ══════════════════════════════════════════

router.post('/create-checkout', protect, async (req, res) => {
  if (!paymentEnabled || !stripe || !process.env.STRIPE_WEBHOOK_SECRET) return res.status(503).json({ error: 'Stripe غير مهيأ بالكامل أو الدفع معطل حالياً' });
  try {
    const courses = getCheckoutCourses(req.body?.courseIds);
    if (!courses.length) return res.status(400).json({ error: 'السلة غير صالحة أو تحتوي منتجات غير منشورة/غير مكتملة' });

    const lineItems = courses.map(c => ({
      price_data: {
        currency: 'usd',
        product_data: {
          name:        c.title,
          description: `${c.category} • ${c.level}`,
        },
        unit_amount: Math.round(parseFloat(c.price || 0) * 100),
      },
      quantity: 1,
    }));

    const totalAmount = courses.reduce((s, c) => s + Number(c.price || 0), 0);

    const orderId = runInTransaction((db) => {
      const timestamp = nowIso();
      const orderResult = db.prepare(`
        INSERT INTO orders (order_id, user_id, total_amount, status, payment_method, created_at, updated_at)
        VALUES (?, ?, ?, 'pending', 'stripe', ?, ?)
      `).run(`STRIPE-${Date.now().toString(36).toUpperCase()}`, req.user.id, totalAmount, timestamp, timestamp);
      const sqliteOrderId = Number(orderResult.lastInsertRowid);

      courses.forEach(course => {
        db.prepare(`INSERT INTO order_items (order_id, course_id, course_title, price_at_time, created_at) VALUES (?, ?, ?, ?, ?)`)
          .run(sqliteOrderId, course.id, course.title, Number(course.price || 0), timestamp);
      });

      return sqliteOrderId;
    });

    const session = await stripe.checkout.sessions.create({
      payment_method_types: ['card'],
      line_items:   lineItems,
      mode:         'payment',
      success_url:  `${getPublicUrl(req, 'client')}?payment=success&session={CHECKOUT_SESSION_ID}`,
      cancel_url:   `${getPublicUrl(req, 'client')}?payment=cancel`,
      customer_email: req.user.email,
      metadata:     { orderId: String(orderId) },
      locale:       'ar',
    });

    getDb().prepare('UPDATE orders SET stripe_session_id = ? WHERE id = ?')
      .run(session.id, orderId);
    res.json({ url: session.url });
  } catch (err) {
    console.error('Stripe create checkout error:', err.message);
    res.status(500).json({ error: 'فشل في إنشاء جلسة الدفع' });
  }
});

router.post('/webhook', express.raw({type: 'application/json'}), async (req, res) => {
  if (!paymentEnabled || !stripe || !process.env.STRIPE_WEBHOOK_SECRET) return res.status(503).json({ error: 'Stripe غير مهيأ بالكامل أو الدفع معطل حالياً' });
  const sig = req.headers['stripe-signature'];
  let event;

  try {
    event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    console.error('Stripe webhook signature error:', err.message);
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  if (event.type === 'checkout.session.completed') {
    const session = event.data.object;
    const orderId = Number(session.metadata?.orderId || 0);
    if (!orderId) {
      console.error('Invalid orderId in webhook metadata');
      return res.status(400).send('Invalid orderId');
    }

    try {
      const order = getDb().prepare('SELECT id, total_amount, status FROM orders WHERE id = ?').get(orderId);
      if (!order) return res.status(200).json({ received: true });
      const expectedAmount = Math.round(Number(order.total_amount || 0) * 100);
      if (session.payment_status !== 'paid'
        || String(session.currency || '').toLowerCase() !== 'usd'
        || Number(session.amount_total) !== expectedAmount) {
        console.error('Stripe checkout amount/currency mismatch for order', orderId);
        return res.status(400).send('Payment amount or currency mismatch');
      }
      let becamePaid = false;
      runInTransaction((db) => {
        const result = db.prepare("UPDATE orders SET status = 'paid', stripe_payment_intent = ? WHERE id = ? AND status = 'pending'")
          .run(session.payment_intent, orderId);
        becamePaid = result.changes > 0;
        if (!becamePaid) return;

      });

      if (becamePaid) {
        const order = getDb().prepare('SELECT * FROM orders WHERE id = ?').get(orderId);
        sendConfirmationEmail(order).catch(console.error);
      }
    } catch (err) {
      console.error('Stripe webhook processing error:', err);
      return res.status(500).send('Webhook processing failed');
    }
  }

  res.json({ received: true });
});

// ══════════════════════════════════════════
// TAP PAYMENT ROUTES
// ══════════════════════════════════════════

router.post('/webhook-tap', express.json(), async (req, res) => {
  if (!paymentEnabled) return res.status(503).json({ error: 'الدفع معطل حالياً' });

  try {
    const isVerified = await verifyTapWebhookSignature({
      body: req.body,
      signature: req.headers.hashstring,
      secret: process.env.TAP_WEBHOOK_SECRET || process.env.TAP_SECRET_KEY || process.env.TAP_SECRET,
    });

    if (!isVerified) {
      return res.status(403).json({ error: 'التوقيع غير صحيح' });
    }

    const charge = req.body?.data?.object || req.body?.charge || {};
    const eventType = req.body?.type || req.body?.event?.type || '';
    const tapOrderId = charge?.metadata?.orderId || charge?.order?.id || '';

    if ((eventType === 'charge.succeeded' || charge.status === 'CAPTURED') && tapOrderId) {
      const dbOrder = getDb().prepare('SELECT * FROM orders WHERE order_id = ?').get(tapOrderId);
      if (!dbOrder) {
        return res.status(200).json({ received: true });
      }

      const expectedAmount = Number(dbOrder.total_amount);
      const receivedAmount = Number(charge.amount);
      if (String(charge.currency || '').toUpperCase() !== 'USD'
        || !Number.isFinite(receivedAmount)
        || Math.abs(receivedAmount - expectedAmount) > 0.001) {
        return res.status(400).json({ error: 'بيانات مبلغ الدفع لا تطابق الطلب' });
      }

      const result = getDb().prepare("UPDATE orders SET status = 'paid', updated_at = ? WHERE id = ? AND status = 'pending'")
        .run(nowIso(), dbOrder.id);

      if (result.changes > 0) {
      }
    }

    res.status(200).json({ received: true });
  } catch (err) {
    console.error('[Tap Webhook] خطأ عام:', err.message);
    res.status(200).json({ received: true });
  }
});

router.post('/create-tap-charge', protect, async (req, res) => {
  if (!paymentEnabled) return res.status(503).json({ error: 'الدفع معطل حالياً' });
  try {
    if (String(process.env.TAP_CURRENCY || '').toUpperCase() !== 'USD') {
      return res.status(503).json({ error: 'حساب Tap مضبوط على عملة غير USD بينما أسعار المتجر بالدولار؛ لم يتم إنشاء عملية دفع' });
    }
    if (!(process.env.TAP_SECRET_KEY || process.env.TAP_SECRET) || !process.env.TAP_WEBHOOK_SECRET) return res.status(503).json({ error: 'Tap غير مهيأ بالكامل' });
    const courses = getCheckoutCourses(req.body?.courseIds);
    if (!courses.length) return res.status(400).json({ error: 'السلة غير صالحة أو تحتوي منتجات غير منشورة/غير مكتملة' });

    const totalAmount = courses.reduce((s, c) => s + Number(c.price || 0), 0);
    const orderReference = `TAP-${Date.now().toString(36).toUpperCase()}`;

    const orderId = runInTransaction((db) => {
      const timestamp = nowIso();
      const orderResult = db.prepare(`
        INSERT INTO orders (order_id, user_id, total_amount, status, payment_method, created_at, updated_at)
        VALUES (?, ?, ?, 'pending', 'tap', ?, ?)
      `).run(orderReference, req.user.id, totalAmount, timestamp, timestamp);
      const sqliteOrderId = Number(orderResult.lastInsertRowid);

      courses.forEach(course => {
        db.prepare(`INSERT INTO order_items (order_id, course_id, course_title, price_at_time, created_at) VALUES (?, ?, ?, ?, ?)`)
          .run(sqliteOrderId, course.id, course.title, Number(course.price || 0), timestamp);
      });

      return sqliteOrderId;
    });

    const charge = await createTapCharge({
      amount: totalAmount,
      currency: 'USD',
      customerEmail: req.user.email,
      description: `Purchase of ${courses.length} course(s)`,
      orderId: orderReference,
      returnUrl: `${getPublicUrl(req, 'client')}?payment=tap-success&order=${encodeURIComponent(orderReference)}`,
      postUrl: process.env.TAP_POST_URL || `${getPublicUrl(req, 'server')}/api/payments/webhook-tap`,
      metadata: {
        orderId: orderReference,
        app: 'alsalsabel-platform',
      },
    });

    getDb().prepare('UPDATE orders SET payment_reference = ? WHERE id = ?').run(charge?.id || orderReference, orderId);

    res.json({ success: true, charge, orderId: orderReference });
  } catch (err) {
    console.error('Tap create charge error:', err.message);
    res.status(500).json({ error: 'فشل في إنشاء طلب الدفع عبر Tap Payments' });
  }
});

router.get('/verify-session/:sessionId', protect, async (req, res) => {
  if (!paymentEnabled || !stripe || !process.env.STRIPE_WEBHOOK_SECRET) return res.status(503).json({ error: 'Stripe غير مهيأ بالكامل أو التحقق معطل حالياً' });
  try {
    const db = getDb();
    const order = db.prepare('SELECT * FROM orders WHERE stripe_session_id = ? AND user_id = ?')
      .get(req.params.sessionId, req.user.id);
    if (!order) return res.status(404).json({ error: 'لم يتم العثور على الطلب' });
    const session = await stripe.checkout.sessions.retrieve(req.params.sessionId);

    const items = db.prepare(`
      SELECT course_title, price_at_time FROM order_items WHERE order_id = ?
    `).all(order.id);

    const expectedAmount = Math.round(Number(order.total_amount || 0) * 100);
    if (session.payment_status === 'paid'
      && String(session.currency || '').toLowerCase() === 'usd'
      && Number(session.amount_total) === expectedAmount
      && order.status !== 'paid') {
      let becamePaid = false;
      runInTransaction((db) => {
        const result = db.prepare("UPDATE orders SET status = 'paid', stripe_payment_intent = ? WHERE id = ? AND status = 'pending'")
          .run(session.payment_intent || null, order.id);
        becamePaid = result.changes > 0;
      });
      if (becamePaid) order.status = 'paid';
    }

    res.json({
      paymentStatus: session.payment_status,
      order: {
        id: order.id,
        total: order.total_amount,
        status: order.status,
        date: order.created_at,
        items: items.map((i) => ({ title: i.course_title, price: i.price_at_time })),
      }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/create-cliq-charge', protect, async (req, res) => {
  if (!paymentEnabled) return res.status(503).json({ error: 'الدفع معطل حالياً' });
  try {
    const cliqRate = Number(process.env.CLIQ_USD_TO_JOD_RATE);
    if (!Number.isFinite(cliqRate) || cliqRate <= 0 || cliqRate > 10) {
      return res.status(503).json({ error: 'CliQ غير مهيأ: اضبط CLIQ_USD_TO_JOD_RATE بسعر الصرف الذي تعتمده قبل قبول التحويلات' });
    }
    if (!String(process.env.CLIQ_ALIAS || '').trim()) {
      return res.status(503).json({ error: 'CliQ غير مهيأ: أضف CLIQ_ALIAS الصحيح قبل قبول التحويلات' });
    }
    const courses = getCheckoutCourses(req.body?.courseIds);
    if (!courses.length) return res.status(400).json({ error: 'السلة غير صالحة أو تحتوي منتجات غير منشورة/غير مكتملة' });

    const totalAmount = courses.reduce((s, c) => s + Number(c.price || 0), 0);
    const orderReference = `CLIQ-${Date.now().toString(36).toUpperCase()}`;

    const orderId = runInTransaction((db) => {
      const timestamp = nowIso();
      const orderResult = db.prepare(`
        INSERT INTO orders (order_id, user_id, total_amount, status, payment_method, created_at, updated_at)
        VALUES (?, ?, ?, 'pending', 'cliq', ?, ?)
      `).run(orderReference, req.user.id, totalAmount, timestamp, timestamp);
      const sqliteOrderId = Number(orderResult.lastInsertRowid);

      courses.forEach(course => {
        db.prepare(`INSERT INTO order_items (order_id, course_id, course_title, price_at_time, created_at) VALUES (?, ?, ?, ?, ?)`)
          .run(sqliteOrderId, course.id, course.title, Number(course.price || 0), timestamp);
      });

      return sqliteOrderId;
    });

    const paymentAmount = Number((totalAmount * cliqRate).toFixed(2));
    getDb().prepare("UPDATE orders SET payment_reference = ?, payment_amount = ?, payment_currency = 'JOD', status = 'pending' WHERE id = ?")
      .run(orderReference, paymentAmount, orderId);

    res.json({
      success: true,
      manualPayment: true,
      orderId: orderReference,
      paymentAmount,
      paymentCurrency: 'JOD',
      bankName: process.env.CLIQ_BANK_NAME || '',
      alias: process.env.CLIQ_ALIAS,
      checkoutUrl: null,
      transactionId: orderReference,
    });
  } catch (err) {
    console.error('Cliq create charge error:', err.message);
    res.status(500).json({ error: 'فشل في إنشاء طلب الدفع عبر كليك' });
  }
});

module.exports = router;
