const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });
const express = require('express');
const cors = require('cors');
const { describeDatabaseError, getDatabaseStatus, getDb, initDatabase } = require('./lib/postgres');

const app = express();
const port = process.env.PORT || 5001;
let serverStarted = false;

app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});
// Stripe signs the exact request bytes; capture the raw body before JSON parsing.
app.use('/api/payments/webhook', express.raw({ type: 'application/json' }));
app.use(express.json({ limit: '10mb' }));
app.use(cors({
  origin(origin, callback) {
    const allowed = [process.env.CLIENT_URL, 'http://localhost:5500', 'http://localhost:5501', 'http://localhost:5502', 'http://127.0.0.1:5500', 'http://127.0.0.1:5501', 'http://127.0.0.1:5502'];
    const localDevelopmentOrigin = /^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?$/i.test(origin || '');
    if (!origin || allowed.includes(origin) || localDevelopmentOrigin) return callback(null, true);
    const publicHttpsOrigin = /^https:\/\/[^/]+\.(devtunnels\.ms|github\.dev|githubpreview\.dev)$/i.test(origin);
    if (publicHttpsOrigin) return callback(null, true);
    return callback(null, false);
  },
  credentials: true,
}));

app.use((req, res, next) => {
  if (/^\/(?:\.env(?:\/|$)|\.git(?:\/|$)|server\/\.env(?:\/|$))/i.test(req.path)) {
    return res.sendStatus(404);
  }
  if (/^\/pages\/(?:community|messages|course-detail)\.html$/i.test(req.path)) {
    return res.status(410).send('هذه الصفحة لم تعد متاحة.');
  }
  return next();
});

app.use(express.static(path.join(__dirname, '..', 'public'), {
  maxAge: process.env.NODE_ENV === 'production' ? '1h' : 0,
  etag: true,
  immutable: false,
  setHeaders(res, filePath) {
    if (/\.(?:js|css|png|jpg|jpeg|gif|webp|svg|woff2?)$/i.test(filePath)) {
      res.setHeader('Cache-Control', process.env.NODE_ENV === 'production'
        ? 'public, max-age=3600, stale-while-revalidate=86400'
        : 'no-cache');
    }
  },
}));

// app.use('/api/auth', require('./routes/auth')); // تم تعطيل هذا المسار لأنه يتعارض مع site.js
app.use('/api/site', require('./routes/site'));
app.use('/api/payments', require('./routes/payments'));
app.use('/api/videos', require('./routes/videos'));

app.get('/api/health', (req, res) => {
  let dbStatus = 'disconnected';
  try {
    const db = getDb();
    if (db?.open) {
      const result = db.prepare('SELECT 1 AS result').get();
      if (result.result === 1) {
        dbStatus = 'connected';
      }
    }
  } catch (e) { /* ignore */ }

  const databaseDetails = getDatabaseStatus();
  res.json({
    status: dbStatus === 'connected' ? 'ok' : 'degraded',
    database: dbStatus,
    databaseError: databaseDetails.error,
    message: dbStatus === 'connected'
      ? 'الخادم وقاعدة البيانات يعملان بنجاح'
      : 'الخادم يعمل لكن قاعدة البيانات غير جاهزة حالياً؛ راجع databaseError وسجل الخادم',
  });
});

app.use('/api', (req, res) => {
  res.status(404).json({ error: 'مسار API غير موجود' });
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

function startServer() {
  if (serverStarted) return;
  serverStarted = true;
  app.listen(port, () => {
    console.log(`Server running: http://localhost:${port}`);
    console.log(`Open in browser: http://localhost:${port}`);
  });
}

async function bootstrap() {
  try {
    initDatabase();
  } catch (err) {
    console.error('❌ فشل الاتصال بقاعدة البيانات:', describeDatabaseError(err));
    console.error('يمكن ضبط DATABASE_CONNECT_TIMEOUT_MS في server/.env (الافتراضي 30000، والحد الأعلى 120000).');
  }

  startServer();
}

bootstrap();
