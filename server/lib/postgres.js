const { AsyncLocalStorage } = require('node:async_hooks');
const deasync = require('deasync');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

let pool = null;
const transactionContext = new AsyncLocalStorage();
let ready = false;
let databaseError = null;

function getConnectionTimeoutMs() {
  const configured = Number.parseInt(process.env.DATABASE_CONNECT_TIMEOUT_MS || '30000', 10);
  if (!Number.isFinite(configured) || configured < 1000) return 30000;
  return Math.min(configured, 120000);
}

function describeDatabaseError(error) {
  const code = String(error?.code || '').toUpperCase();
  const messages = {
    ENOTFOUND: 'تعذر العثور على خادم قاعدة البيانات. تحقق من اسم المضيف في DATABASE_URL.',
    EAI_AGAIN: 'تعذر حل اسم خادم قاعدة البيانات مؤقتاً. تحقق من DNS ثم أعد المحاولة.',
    ECONNREFUSED: 'رفض خادم قاعدة البيانات الاتصال. تحقق من تشغيل PostgreSQL والمنفذ وقواعد الجدار الناري.',
    ETIMEDOUT: 'انتهت مهلة الاتصال بقاعدة البيانات. تحقق من الشبكة والمضيف، أو زد DATABASE_CONNECT_TIMEOUT_MS.',
    CONNECT_TIMEOUT: 'انتهت مهلة الاتصال بقاعدة البيانات. تحقق من الشبكة والمضيف، أو زد DATABASE_CONNECT_TIMEOUT_MS.',
    '28P01': 'رفضت قاعدة البيانات كلمة المرور. تحقق من اسم المستخدم وكلمة المرور في DATABASE_URL.',
    '3D000': 'اسم قاعدة البيانات غير موجود. تحقق من الجزء الأخير في DATABASE_URL.',
    '28000': 'رفضت قاعدة البيانات المصادقة. تحقق من المستخدم وصلاحياته.',
    '53300': 'وصلت قاعدة البيانات إلى حد الاتصالات. خفّض DATABASE_POOL_SIZE أو أغلق الاتصالات غير المستخدمة.',
    '57P03': 'قاعدة البيانات غير جاهزة لقبول الاتصالات حالياً. تحقق من حالة خدمة PostgreSQL.',
    '08001': 'تعذر إنشاء اتصال بقاعدة البيانات. تحقق من عنوان المضيف والمنفذ وSSL.',
    '08006': 'انقطع الاتصال بقاعدة البيانات أثناء التنفيذ. تحقق من استقرار الشبكة وخدمة PostgreSQL.',
  };
  if (messages[code]) return `${messages[code]} (رمز ${code})`;
  const raw = String(error?.message || 'خطأ غير معروف أثناء الاتصال بقاعدة البيانات');
  const safe = raw.replace(/postgres(?:ql)?:\/\/[^\s"'<>]+/gi, '[DATABASE_URL مخفي]');
  if (/connection terminated due to connection timeout|timeout expired/i.test(safe)) {
    return 'انتهت مهلة الاتصال بقاعدة البيانات. تحقق من الشبكة والمضيف، أو زد DATABASE_CONNECT_TIMEOUT_MS.';
  }
  return code ? `${safe} (رمز ${code})` : safe;
}

function waitFor(promise) {
  let complete = false;
  let value;
  let error;
  promise.then((result) => { value = result; complete = true; }, (reason) => { error = reason; complete = true; });
  deasync.loopWhile(() => !complete);
  if (error) throw error;
  return value;
}

function querySync(executor, sql, params = []) {
  let complete = false;
  let value;
  let error;
  executor.query(sqlText(sql), params, (queryError, result) => {
    error = queryError;
    value = result;
    complete = true;
  });
  deasync.loopWhile(() => !complete);
  if (error) throw error;
  return value;
}

function sqlText(sql) {
  let index = 0;
  return sql.replace(/\?/g, () => `$${++index}`);
}

function query(sql, params = []) {
  const executor = transactionContext.getStore() || pool;
  return querySync(executor, sql, params);
}

function statement(sql) {
  return {
    all(...params) {
      return query(sql, params).rows;
    },
    get(...params) {
      return query(sql, params).rows[0];
    },
    run(...params) {
      let command = sql.trim();
      if (/^INSERT\s/i.test(command) && !/\bRETURNING\b/i.test(command)) {
        command += ' RETURNING id';
      }
      const result = query(command, params);
      return {
        changes: result.rowCount,
        lastInsertRowid: result.rows[0]?.id || null,
      };
    },
  };
}

function createSchema() {
  query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      first_name TEXT NOT NULL,
      last_name TEXT NOT NULL,
      username TEXT NOT NULL DEFAULT '',
      email TEXT NOT NULL UNIQUE,
      phone TEXT NOT NULL DEFAULT '',
      avatar_url TEXT NOT NULL DEFAULT '',
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'student',
      is_verified INTEGER NOT NULL DEFAULT 1,
      reset_token TEXT,
      reset_expires TEXT,
      verification_code TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS categories (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      slug TEXT NOT NULL UNIQUE,
      is_store_category INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS courses (
      id INTEGER PRIMARY KEY,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      emoji TEXT NOT NULL DEFAULT '📖',
      bg TEXT NOT NULL DEFAULT 'linear-gradient(135deg,#1a6b4a,#22865e)',
      badge TEXT NOT NULL DEFAULT '',
      level TEXT NOT NULL DEFAULT 'مبتدئ',
      price NUMERIC NOT NULL DEFAULT 0,
      old_price NUMERIC,
      duration_label TEXT NOT NULL DEFAULT '',
      students_count INTEGER NOT NULL DEFAULT 0,
      rating NUMERIC NOT NULL DEFAULT 0,
      description TEXT NOT NULL DEFAULT '',
      includes_json TEXT NOT NULL DEFAULT '[]',
      thumbnail TEXT NOT NULL DEFAULT '',
      lifetime_access INTEGER NOT NULL DEFAULT 1,
      is_published INTEGER NOT NULL DEFAULT 1,
      course_end_at TIMESTAMPTZ,
      expired_action TEXT NOT NULL DEFAULT 'keep',
      is_archived INTEGER NOT NULL DEFAULT 0,
      is_store_product INTEGER NOT NULL DEFAULT 0,
      teacher_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS product_reviews (
      id SERIAL PRIMARY KEY,
      course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
      review_text TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE(course_id, user_id)
    );
    CREATE INDEX IF NOT EXISTS idx_product_reviews_course ON product_reviews(course_id, created_at DESC);
    CREATE TABLE IF NOT EXISTS questions (
      id SERIAL PRIMARY KEY,
      course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
      question_text TEXT NOT NULL,
      option_a TEXT NOT NULL,
      option_b TEXT,
      option_c TEXT,
      option_d TEXT,
      correct_answer TEXT NOT NULL,
      explanation TEXT,
      order_number INTEGER DEFAULT 0,
      is_active INTEGER DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS lessons (
      id SERIAL PRIMARY KEY,
      course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      duration_label TEXT NOT NULL DEFAULT '',
      external_url TEXT NOT NULL DEFAULT '',
      video_url TEXT NOT NULL DEFAULT '',
      video_data TEXT NOT NULL DEFAULT '',
      bunny_video_id TEXT,
      duration NUMERIC,
      file_size NUMERIC,
      is_protected INTEGER NOT NULL DEFAULT 0,
      processing_status TEXT,
      uploaded_at TEXT,
      is_free INTEGER NOT NULL DEFAULT 0,
      lesson_order INTEGER NOT NULL,
      added_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS orders (
      id SERIAL PRIMARY KEY,
      order_id TEXT NOT NULL UNIQUE,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      total_amount NUMERIC NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'paid',
      payment_method TEXT,
      payment_reference TEXT,
      stripe_session_id TEXT,
      stripe_payment_intent TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS order_items (
      id SERIAL PRIMARY KEY,
      order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
      course_id INTEGER REFERENCES courses(id) ON DELETE SET NULL,
      course_title TEXT NOT NULL DEFAULT '',
      price_at_time NUMERIC NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS enrollments (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
      order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
      progress NUMERIC NOT NULL DEFAULT 0,
      completed_lessons_json TEXT NOT NULL DEFAULT '[]',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE(user_id, course_id)
    );
    CREATE TABLE IF NOT EXISTS contacts (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL,
      subject TEXT NOT NULL DEFAULT '',
      message TEXT NOT NULL,
      created_at TEXT NOT NULL,
      consent_privacy_at TEXT
    );
    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      subject TEXT NOT NULL DEFAULT '',
      body TEXT NOT NULL,
      image_url TEXT NOT NULL DEFAULT '',
      is_read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS posts (
      id SERIAL PRIMARY KEY,
      author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      course_id INTEGER REFERENCES courses(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      image_url TEXT NOT NULL DEFAULT '',
      post_type TEXT NOT NULL DEFAULT 'post',
      is_published INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS notifications (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      type TEXT NOT NULL,
      title TEXT NOT NULL,
      body TEXT NOT NULL DEFAULT '',
      link TEXT NOT NULL DEFAULT '',
      entity_id INTEGER,
      is_read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS otp_codes (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      type TEXT NOT NULL,
      code TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS user_settings (
      user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      settings_json TEXT NOT NULL DEFAULT '{}',
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS course_files (
      id SERIAL PRIMARY KEY,
      course_id INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      original_name TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      file_path TEXT NOT NULL,
      file_size INTEGER NOT NULL DEFAULT 0,
      uploaded_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
      created_at TEXT NOT NULL
    );
  `);
  query("ALTER TABLE users ADD COLUMN IF NOT EXISTS first_name TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE users ADD COLUMN IF NOT EXISTS last_name TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE users ADD COLUMN IF NOT EXISTS username TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE users ADD COLUMN IF NOT EXISTS phone TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE users ADD COLUMN IF NOT EXISTS is_verified INTEGER NOT NULL DEFAULT 1");
  query("ALTER TABLE users ADD COLUMN IF NOT EXISTS consent_terms_at TEXT");
  query("ALTER TABLE users ADD COLUMN IF NOT EXISTS consent_privacy_at TEXT");
  query("ALTER TABLE users ADD COLUMN IF NOT EXISTS marketing_consent INTEGER NOT NULL DEFAULT 0");
  query("ALTER TABLE users ADD COLUMN IF NOT EXISTS marketing_consent_at TEXT");
  query("ALTER TABLE users ADD COLUMN IF NOT EXISTS guardian_name TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE users ADD COLUMN IF NOT EXISTS guardian_email TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE users ADD COLUMN IF NOT EXISTS guardian_consent_at TEXT");
  query("ALTER TABLE contacts ADD COLUMN IF NOT EXISTS consent_privacy_at TEXT");
  query("ALTER TABLE courses ADD COLUMN IF NOT EXISTS duration_label TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE courses ADD COLUMN IF NOT EXISTS rating NUMERIC NOT NULL DEFAULT 0");
  query("ALTER TABLE courses ADD COLUMN IF NOT EXISTS is_published INTEGER NOT NULL DEFAULT 1");
  query("ALTER TABLE courses ADD COLUMN IF NOT EXISTS course_end_at TIMESTAMPTZ");
  query("ALTER TABLE courses ADD COLUMN IF NOT EXISTS lifetime_access INTEGER NOT NULL DEFAULT 1");
  query("ALTER TABLE courses ADD COLUMN IF NOT EXISTS expired_action TEXT NOT NULL DEFAULT 'keep'");
  query("ALTER TABLE courses ADD COLUMN IF NOT EXISTS is_archived INTEGER NOT NULL DEFAULT 0");
  query("ALTER TABLE courses ADD COLUMN IF NOT EXISTS is_store_product INTEGER NOT NULL DEFAULT 0");
  query("ALTER TABLE courses ADD COLUMN IF NOT EXISTS product_type TEXT NOT NULL DEFAULT 'physical'");
  query("ALTER TABLE orders ADD COLUMN IF NOT EXISTS payment_amount NUMERIC");
  query("ALTER TABLE orders ADD COLUMN IF NOT EXISTS payment_currency TEXT NOT NULL DEFAULT 'USD'");
  query("UPDATE courses SET product_type = 'physical' WHERE product_type IS NULL OR product_type NOT IN ('physical', 'ebook')");
  query(`
    CREATE TABLE IF NOT EXISTS store_product_files (
      id SERIAL PRIMARY KEY,
      product_id INTEGER NOT NULL UNIQUE REFERENCES courses(id) ON DELETE CASCADE,
      original_filename TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      storage_path TEXT NOT NULL,
      file_size BIGINT NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    )
  `);
  query("ALTER TABLE categories ADD COLUMN IF NOT EXISTS is_store_category INTEGER NOT NULL DEFAULT 0");
  query("ALTER TABLE courses ADD COLUMN IF NOT EXISTS teacher_id INTEGER REFERENCES users(id) ON DELETE SET NULL");
  query("ALTER TABLE messages ADD COLUMN IF NOT EXISTS subject TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE messages ADD COLUMN IF NOT EXISTS body TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE messages ADD COLUMN IF NOT EXISTS image_url TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE messages ADD COLUMN IF NOT EXISTS is_read INTEGER NOT NULL DEFAULT 0");
  query("ALTER TABLE posts ADD COLUMN IF NOT EXISTS course_id INTEGER REFERENCES courses(id) ON DELETE CASCADE");
  query("ALTER TABLE posts ADD COLUMN IF NOT EXISTS title TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE posts ADD COLUMN IF NOT EXISTS body TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE posts ADD COLUMN IF NOT EXISTS is_published INTEGER NOT NULL DEFAULT 1");
  query("ALTER TABLE posts ADD COLUMN IF NOT EXISTS created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP::text");
  query("ALTER TABLE posts ADD COLUMN IF NOT EXISTS updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP::text");
  query("ALTER TABLE notifications ADD COLUMN IF NOT EXISTS entity_id INTEGER");
  query("ALTER TABLE notifications ADD COLUMN IF NOT EXISTS body TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE notifications ADD COLUMN IF NOT EXISTS link TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE notifications ADD COLUMN IF NOT EXISTS is_read INTEGER NOT NULL DEFAULT 0");
  query("ALTER TABLE posts ADD COLUMN IF NOT EXISTS image_url TEXT NOT NULL DEFAULT ''");
  query("ALTER TABLE posts ADD COLUMN IF NOT EXISTS post_type TEXT NOT NULL DEFAULT 'post'");

  query('CREATE INDEX IF NOT EXISTS idx_users_role ON users(role)');
  query('CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)');
  query('CREATE INDEX IF NOT EXISTS idx_lessons_course_id ON lessons(course_id, lesson_order)');
  query('CREATE INDEX IF NOT EXISTS idx_orders_user_id ON orders(user_id, created_at)');
  query('CREATE INDEX IF NOT EXISTS idx_orders_status_created ON orders(status, created_at)');
  query('CREATE INDEX IF NOT EXISTS idx_order_items_order_id ON order_items(order_id)');
  query('CREATE INDEX IF NOT EXISTS idx_enrollments_user_id ON enrollments(user_id)');
  query('CREATE INDEX IF NOT EXISTS idx_contacts_email ON contacts(email, created_at)');
  query('CREATE INDEX IF NOT EXISTS idx_otp_user_type ON otp_codes(user_id, type, created_at)');
  query('CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient_id, is_read, created_at)');
  query('CREATE INDEX IF NOT EXISTS idx_messages_sender ON messages(sender_id, created_at)');
  query('CREATE INDEX IF NOT EXISTS idx_posts_course ON posts(course_id, is_published, created_at)');
  query('CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, is_read, created_at)');
  query('CREATE INDEX IF NOT EXISTS idx_notifications_entity ON notifications(user_id, type, entity_id)');
  query('CREATE INDEX IF NOT EXISTS idx_user_settings_updated ON user_settings(updated_at)');
  query('CREATE INDEX IF NOT EXISTS idx_course_files_course ON course_files(course_id, created_at)');
  query('CREATE INDEX IF NOT EXISTS idx_courses_public_stats ON courses(is_published, is_archived, course_end_at)');
  query('CREATE INDEX IF NOT EXISTS idx_enrollments_course_user ON enrollments(course_id, user_id)');
  query('CREATE INDEX IF NOT EXISTS idx_posts_published_type_created ON posts(is_published, post_type, created_at DESC)');
  query('CREATE INDEX IF NOT EXISTS idx_messages_conversation_created ON messages(sender_id, recipient_id, created_at DESC)');
  query('CREATE INDEX IF NOT EXISTS idx_messages_recipient_conversation_created ON messages(recipient_id, sender_id, created_at DESC)');

  const userColumns = new Set(query(`
    SELECT column_name
    FROM information_schema.columns
    WHERE table_schema = current_schema() AND table_name = 'users'
  `).rows.map((row) => row.column_name));
  if (userColumns.has('name')) {
    query(`
      UPDATE users
      SET first_name = COALESCE(NULLIF(first_name, ''), split_part(btrim(name), ' ', 1)),
          last_name = COALESCE(
            NULLIF(last_name, ''),
            NULLIF(substr(btrim(name), length(split_part(btrim(name), ' ', 1)) + 2), '')
          )
      WHERE name IS NOT NULL AND (COALESCE(first_name, '') = '' OR COALESCE(last_name, '') = '')
    `);
  }
}

function seedStoreCategory() {
  query(`
    INSERT INTO categories (name, slug, is_store_category, created_at)
    SELECT ?, ?, 1, ?
    WHERE NOT EXISTS (SELECT 1 FROM categories WHERE is_store_category = 1)
    ON CONFLICT DO NOTHING
  `, ['منتجات عامة', 'general-products', new Date().toISOString()]);
}

function seedConfiguredAdmin() {
  const adminEmail = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const adminPassword = String(process.env.ADMIN_PASSWORD || '');
  if (!adminEmail || !adminPassword) return;

  const existingUsers = statement('SELECT COUNT(*)::int AS count FROM users').get();
  if (Number(existingUsers?.count || 0) !== 0) return;

  const now = new Date().toISOString();
  statement(`
    INSERT INTO users (
      first_name, last_name, username, email, phone, password_hash,
      role, is_verified, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'admin', 1, ?, ?)
  `).run(
    'مدير',
    'النظام',
    String(process.env.ADMIN_USERNAME || 'admin1').trim().toLowerCase(),
    adminEmail,
    '',
    bcrypt.hashSync(adminPassword, 12),
    now,
    now
  );
}

function initDatabase() {
  if (ready) return pool;
  if (!process.env.DATABASE_URL) {
    const error = new Error('DATABASE_URL غير مضبوط. أضف رابط PostgreSQL إلى server/.env.');
    databaseError = error;
    throw error;
  }
  const poolSize = Number.parseInt(process.env.DATABASE_POOL_SIZE || '10', 10);
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: false },
    max: Number.isFinite(poolSize) ? Math.max(1, Math.min(poolSize, 20)) : 10,
    idleTimeoutMillis: 30000,
    keepAlive: true,
    connectionTimeoutMillis: getConnectionTimeoutMs(),
  });
  try {
    query('SELECT 1 AS result');
    createSchema();
    seedConfiguredAdmin();
    seedStoreCategory();
    ready = true;
    databaseError = null;
    return pool;
  } catch (error) {
    databaseError = error;
    const failedPool = pool;
    pool = null;
    if (failedPool) {
      try { waitFor(failedPool.end()); } catch { /* retain the original connection error */ }
    }
    throw error;
  }
}

function getDb() {
  if (!ready) initDatabase();
  return {
    open: true,
    prepare: statement,
    exec(sql) { sql.split(';').map((part) => part.trim()).filter(Boolean).forEach((part) => query(part)); },
    transaction(work) {
      let client;
      let connectionError;
      let connected = false;
      pool.connect((error, connectedClient) => {
        connectionError = error;
        client = connectedClient;
        connected = true;
      });
      deasync.loopWhile(() => !connected);
      if (connectionError) throw connectionError;
      return transactionContext.run(client, () => {
        try {
          query('BEGIN');
          const result = work(this);
          query('COMMIT');
          return result;
        } catch (error) {
          query('ROLLBACK');
          throw error;
        } finally {
          client.release();
        }
      });
    },
  };
}

function runInTransaction(work) {
  return getDb().transaction(work);
}

function nowIso() { return new Date().toISOString(); }
function boolToInt(value) { return value ? 1 : 0; }
function toJson(value, fallback) { return JSON.stringify(value ?? fallback); }
function fromJson(value, fallback) {
  if (!value) return fallback;
  try { return JSON.parse(value); } catch { return fallback; }
}
function getDatabaseStatus() {
  return { ready, path: 'Supabase PostgreSQL', error: databaseError ? describeDatabaseError(databaseError) : null };
}

module.exports = { boolToInt, describeDatabaseError, fromJson, getConnectionTimeoutMs, getDatabaseStatus, getDb, initDatabase, nowIso, runInTransaction, toJson };
