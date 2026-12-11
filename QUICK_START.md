# البدء السريع لمتجر السلسبيل

## المتطلبات والإعداد

جهّز قاعدة PostgreSQL، ثم أنشئ ملف `server/.env` محلياً. لا يتضمن أرشيف التسليم ملف إعدادات أو قاعدة بيانات.

أضف المتغيرات الأساسية التالية إلى ملف البيئة:

```dotenv
DATABASE_URL=postgresql://USER:PASSWORD@HOST:5432/DATABASE
JWT_SECRET=REPLACE_WITH_A_LONG_RANDOM_SECRET
ADMIN_EMAIL=owner@example.com
ADMIN_PASSWORD=REPLACE_WITH_A_STRONG_PASSWORD
ADMIN_USERNAME=owner
CLIENT_URL=http://localhost:5001
PORT=5001
NODE_ENV=development
ENABLE_PAYMENTS=false
SEND_PAYMENT_EMAILS=false
# مهلة الاتصال بقاعدة البيانات بالملي ثانية (اختياري؛ الافتراضي 30000)
DATABASE_CONNECT_TIMEOUT_MS=30000
```

استبدل القيم النموذجية بقيم محلية أو مخصصة للنشر. لا ترفع ملف البيئة أو الأسرار إلى مستودع Git. عند النشر استخدم `NODE_ENV=production` وHTTPS، واضبط `CLIENT_URL` إلى نطاق الموقع. لا تنشئ حساب مالك افتراضياً إلا على قاعدة فارغة؛ على قاعدة موجودة يجب أن يطابق `ADMIN_EMAIL` حساباً موثوقاً بدور `admin`.

## تشغيل الخادم والموقع

```bash
cd server
npm ci
npm start
```

افتح `http://localhost:5001`. يتطلب الخادم PostgreSQL عبر `DATABASE_URL`. افتراضياً ينتظر الاتصال حتى 30 ثانية؛ يمكن ضبط `DATABASE_CONNECT_TIMEOUT_MS` حتى 120000 عند بطء القاعدة. تحقق من ظهور `PostgreSQL: connected` عبر `npm run check-database` إذا فشل الاتصال.

## إعداد الدفع الإلكتروني والتحويل اليدوي

تبقى أسعار المتجر وعملية Stripe وTap بالدولار الأمريكي (USD). CliQ في هذا المتجر **تحويل بنكي يدوي** وليس تكاملاً مع واجهة CliQ؛ يثبت الخادم قيمة التحويل بالدينار الأردني عند إنشاء الطلب باستخدام السعر الذي يحدده المالك، ثم يؤكد المدير الاستلام يدوياً من لوحة الطلبات.

أضف القيم المناسبة إلى `server/.env` أو إعدادات البيئة لدى مزود الاستضافة، مع الحفاظ على سرية المفاتيح:

```dotenv
# إبقاء الدفع متوقفاً حتى اكتمال إعداد المزود والاختبار في وضع Sandbox
ENABLE_PAYMENTS=false

# Stripe: مفاتيح Sandbox أولاً، ونقطة webhook هي /api/payments/webhook
STRIPE_SECRET_KEY=
STRIPE_WEBHOOK_SECRET=

# Tap: الحساب يجب أن يقبل USD، ونقطة webhook هي /api/payments/webhook-tap
TAP_SECRET_KEY=
TAP_PUBLIC_KEY=
TAP_WEBHOOK_SECRET=
TAP_CURRENCY=USD

# CliQ: تحويل يدوي؛ أدخل alias واسم البنك ومعدل JOD لكل 1 USD الذي تعتمده
CLIQ_ALIAS=
CLIQ_BANK_NAME=
CLIQ_USD_TO_JOD_RATE=
```

تظهر طريقة الدفع للمشتري فقط عند اكتمال إعدادها. يحتاج Stripe مفتاحاً سرياً وسر webhook. يحتاج Tap مفاتيح الواجهة والسر و`TAP_WEBHOOK_SECRET` مع `TAP_CURRENCY=USD`. يحتاج CliQ قيمة موجبة صحيحة لـ`CLIQ_USD_TO_JOD_RATE` و`CLIQ_ALIAS`؛ لا توجد قيمة صرف افتراضية. المبلغ النهائي الذي حُسب لطلب CliQ يبقى محفوظاً في سجل الطلب حتى لو غيّر المالك السعر لاحقاً.

أبقِ `ENABLE_PAYMENTS=false` حتى تضيف مفاتيح Sandbox الصحيحة، وتضبط سعر CliQ وalias، وتختبر مسار الدفع كاملاً دون معاملات حقيقية. لا تستخدم قاعدة الإنتاج أو بيانات العملاء لإجراء الاختبارات. بعد اعتماد الإعدادات والاختبارات فقط غيّر `ENABLE_PAYMENTS=true` في بيئة التشغيل المناسبة.

## بيع الكتب الإلكترونية والتخزين

من لوحة الإدارة اختر نوع المنتج **كتاب إلكتروني**، وأرفق ملف PDF أو EPUB بحد أقصى 100 ميغابايت قبل نشر المنتج. تحفظ الملفات الخاصة خارج `public` ولا يحصل العميل على التنزيل إلا بعد تسجيل الدخول ووجود طلب مدفوع مرتبط بالكتاب؛ عند الشراء اليدوي عبر CliQ، يؤكد المدير استلام التحويل أولاً.

افتراضياً تحفظ الملفات في `server/storage/digital-products`. هذا المسار المحلي قد يُحذف عند إعادة النشر أو لا يكون مشتركاً بين نسخ الخادم؛ في الإنتاج اضبط `DIGITAL_PRODUCTS_DIR` إلى مجلد دائم قابل للكتابة ومشترك بين النسخ عند الحاجة، **وخارج مجلد `public`**. مثال لمسار قرص دائم في الاستضافة: `/var/data/alsalsabel-ebooks` (استخدم مسار القرص الذي يوفره مزودك). لا تضع ملفات الكتب في مجلد ثابت عام أو مستودع Git، وخذ نسخة احتياطية من المجلد الدائم.

راجع [تقرير التدقيق والخصوصية](docs/privacy-and-quality-audit-ar.md) لمعرفة البنود التي ما زالت تحتاج اعتماداً قبل الإطلاق.
