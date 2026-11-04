# BreachSignal 0.1.0 — منصة استخبارات تهديدات قابلة للتدقيق

منصة CTI محلية (FastAPI + SQLite + واجهة عربية) لربط الأصول بطبقات الرصد، وتقييم المخاطر بشكل قابل للتفسير، وتصدير النتائج بصيغة STIX 2.1. النسخة 3.0 أعادت بناء المشروع بعد تقييم سابق منحه **46/100**، وأزالت الادعاءات غير الحقيقية، وأصلحت مشكلات الأمان والاتساق. أضافت المراجعة الحالية RBAC وعزل مستأجرين، وحدود معدل وSSE مشتركة داخل العقدة، ومرساة تدقيق خارجية، وWebhook استجابة عاماً، وTAXII 2.1 للقراءة، واختبار متصفح آلي.

> **تنبيه جوهري:** الطبقات المسماة «محاكاة» لا تزحف إلى Tor أو Telegram أو أسواق بيانات المسروقات. البيانات التي تنتجها **بيانات عرض تجريبي حتمية** وموسومة `SIMULATED` و`[DEMO]`، وليست دليلاً على اختراق. الطبقات الحية الوحيدة هي Surface OSINT وCertificate Transparency وGitHub Code Search (عند وجود توكن). التفاصيل في [مصفوفة القدرات](#مصفوفة-القدرات-الحقيقية).

---

## ما تم إصلاحه في 0.1.0

| المجال | قبل | بعد |
|---|---|---|
| الأسرار | مفتاح API مكتوب في الواجهة و`.env` | لا أسرار في المصدر؛ مفتاح من البيئة فقط، ومقارنة زمنية ثابتة |
| المصادقة | مفتاح في رابط الاستعلام | `X-API-Key` أو `Authorization: Bearer` فقط |
| الصلاحيات | مفتاح واحد بلا فصل أدوار | مفاتيح متعددة، أدوار `admin` / `analyst` / `viewer`، وعزل مستأجرين بقاعدة بيانات لكل مستأجر |
| مفاتيح API | مفتاح ثابت في كل مكان | تجزئة SHA-256 في قاعدة التحكم، وإظهار النص مرة واحدة عند الإنشاء، وإبطال فوري |
| CORS / CSP | مفتوح / غير موجود | قائمة أصول مسموحة، CSP صارم، منع التأطير، HSTS في الإنتاج |
| SSRF | طلبات خارجية غير محمية | تحقق IP عام، تثبيت IP وTLS SNI، إعادة تحقق التحويلات، منع الموارد المحلية |
| SQLite | قفل عند التزامن، أخطاء `database is locked` | WAL + `BEGIN IMMEDIATE` + إعادة محاولة + مهاجرات إضافية |
| حدود المعدل | عدّاد في ذاكرة كل عملية | عدّاد مشترك في SQLite بين عمليات العقدة الواحدة، مع fallback محلي |
| SSE | ناقل داخل العملية فقط | سجل أحداث في SQLite يشترك فيه عمال العقدة الواحدة |
| معرفات الأصول | توليد غير ثابت | UUID، قيود UNIQUE، ورفع تحديثي يحافظ على تعديلات المحلل |
| البيانات | شركات حقيقية وادعاءات زحف | بيانات وهمية بنطاقات `.example` / `.test` فقط |
| المحاكاة | تُعرض كبيانات حية | `data_origin=SIMULATED`، عنوان `[DEMO]`، وتعطيل تلقائي في الإنتاج |
| الدرجات | أرقام ثابتة | محرك مخاطر من Severity + Source + Criticality + Privilege + Session + Age |
| التدقيق | سجل نصي قابل للتعديل | سلسلة تجزئة SHA-256 في JSONL + التحقق عبر API + مرساة خارجية موقعة (اختيارية) |
| الاستجابة | تسجيل الحالة فقط | تسجيل افتراضي، أو Webhook عام إلى SOAR مع `confirm` و`dry_run` وallowlist وHMAC وDLQ |
| TAXII | مسارات جزئية | TAXII 2.1 بشكل معياري للقراءة فقط: discovery، API root، collections، objects، manifest، versions، ترقيم وفلاتر |
| الواجهة | مفاتيح مكتوبة و`innerHTML` غير آمن | `sessionStorage`، هروب النصوص، لا `onclick`، لا مفاتيح ثابتة، وشارة هوية/دور |
| الاختبارات | غير موجودة/غير قابلة للتشغيل | 51 اختبار `unittest` بدون `pytest` أو `httpx` + اختبار متصفح Playwright |
| النشر | مكدس مبالغ فيه | حاوية واحدة non-root، read-only، `cap_drop: ALL` |

---

## مصفوفة القدرات الحقيقية

| الطبقة / القدرة | الحالة | ما يحدث فعلاً |
|---|---|---|
| Surface OSINT (DNS/TLS/HTTP) | **LIVE** | استعلام DNS، فحص TLS، طلب HTTP محمي ضد SSRF، وتحليل الترويسات |
| Certificate Transparency | **LIVE** | استعلام `crt.sh` لاستخراج أسماء النطاقات الفرعية |
| DNS hygiene (MX / SPF / DMARC / CAA) | **LIVE** | استعلام DNS-over-HTTPS لسجلات MX وSPF وDMARC وCAA؛ لا مفتاح API مطلوب |
| urlscan.io (مسح سلبي) | **LIVE شرطي** | يعمل فقط عند ضبط `URLSCAN_API_KEY`، وإلا يظهر `skipped` بوضوح |
| GitHub Code Search | **LIVE شرطي** | يعمل فقط عند ضبط `GITHUB_TOKEN`، وإلا يظهر `skipped` بوضوح |
| Code & Paste Recon | **SIMULATED** | بيانات حتمية؛ لا يتم استدعاء GitHub/GitLab/Pastebin |
| Stealer Log Monitor | **SIMULATED + إدخال يدوي حقيقي** | سجلات تجريبية؛ ويوجد محلل يدوي يخفي كلمات المرور ولا يخزنها |
| TELEINT (Telegram/Discord) | **SIMULATED** | لا يوجد اتصال بأي API تراسل |
| Darknet / Tor | **SIMULATED** | لا يوجد Tor ولا اتصال بـ onion |
| Initial Access Brokers | **SIMULATED** | لا يوجد زحف إلى أسواق |
| محرك المخاطر | **REAL** | حساب قابل للتفسير من الحقول الفعلية، مع تجاوز محلل مسجل |
| STIX 2.1 / TAXII | **REAL (قراءة فقط)** | تصدير حتمي UUIDv5، TLP، وTAXII 2.1 بشكل معياري دون ادعاء مطابقة كاملة |
| المصادقة والصلاحيات | **REAL** | مفاتيح متعددة مجزأة، ثلاثة أدوار، وعزل مستأجرين بقاعدة بيانات مستقلة |
| التدقيق | **REAL + مرساة خارجية اختيارية** | سلسلة تجزئة، تحقق من التلاعب، وإرسال رأس السلسلة إلى مرساة HMAC خارجية |
| الاستجابة (Remediation) | **REAL اختياري** | تسجيل افتراضي؛ أو Webhook عام موقّع إلى SOAR مع dry-run وDLQ، دون أي تنفيذ EDR/IAM مدمج |
| التكاملات | **Webhook + DLQ** | إرسال محمي، توقيع HMAC، وقائمة إعادة محاولة |
| اختبار المتصفح | **REAL** | Playwright/Chromium يختبر الدخول، الهوية، SSE، وكتابة أصل داخل CI |

---

## البدء السريع

### المتطلبات

- Python 3.11 أو أحدث (يُنصح بـ 3.12)
- لا حاجة إلى Redis أو Elasticsearch أو Celery أو Tor
- الحزم الأساسية فقط: `fastapi`, `uvicorn`, `pydantic`

### التثبيت

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

على Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

أنشئ مفتاحاً عشوائياً وضعه في `BREACHSIGNAL_API_KEY` داخل `.env`:

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

> ملف `.env` الحالي في مساحة العمل مخصص للتطوير المحلي ومستبعد من Git. لا تنقل مفتاحه إلى أي بيئة مشتركة. في الإنتاج استخدم مدير أسرار.

### التشغيل

```bash
python run_server.py
```

افتح `http://127.0.0.1:8000`، ثم أدخل مفتاح API في النافذة المنبثقة. يُحفظ المفتاح في `sessionStorage` فقط ويُمسح عند إغلاق الجلسة.

- التوثيق التفاعلي (بيئة التطوير فقط): `http://127.0.0.1:8000/api/docs`
- فحص الصحة: `GET /api/health`
- الجهوزية: `GET /api/health/ready`

مفتاح `BREACHSIGNAL_API_KEY` الأولي هو مفتاح `admin` للمستأجر `default`. أنشئ مفاتيح
أقل صلاحية من واجهة الإدارة، ولا تشارك مفتاح المدير مع المحللين:

```bash
curl -X POST http://127.0.0.1:8000/api/admin/keys \
  -H "X-API-Key: $BREACHSIGNAL_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"label":"soc-analyst","role":"analyst","tenant_id":"default"}'
```

يعيد الخادم المفتاح مرة واحدة فقط. استخدم `GET /api/me` للتحقق من الدور والمستأجر،
و`DELETE /api/admin/keys/{id}` لإبطال المفتاح.

### Docker

```bash
docker compose build
docker compose up -d
```

قبل التشغيل، عدّل `.env` وضع مفتاحاً قوياً و`ALLOWED_HOSTS` المناسب. الحاوية:

- تعمل بمستخدم `10001:10001`
- نظام ملفات للقراءة فقط مع volume للبيانات
- `cap_drop: ALL` و`no-new-privileges`
- منفذ مرتبط بـ `127.0.0.1` فقط افتراضياً

---

## سياسة البيانات التجريبية

افتراضياً `DEMO_MODE=true`، ولا يُسمح بفحص إلا النطاقات المحجوزة للتوثيق والاختبار:

`example.com`, `example.net`, `example.org`, `.example`, `.test`, `.invalid`

أي نطاق آخر يعيد **HTTP 403** قبل أي طلب خارجي. هذا يمنع فحص منظمات حقيقية بالخطأ. لا تُغيَّر هذه السياسة إلا بعد وجود تفويض قانوني:

```env
ALLOW_REAL_TARGETS_IN_DEMO=false
# لا تجعلها true إلا بتفويض موثق
```

بيانات البذرة كلها وهمية:

- `northwind-bank.example`
- `acme-telecom.example`
- `example-energy.test`

كل سجل يحمل `data_origin=SIMULATED` وعنوان `[DEMO]`.

---

## الاختبارات

```bash
python -m compileall -q backend tests
python -m unittest discover -s tests -v
```

الاختبارات (51 اختباراً) لا تتصل بمواقع حقيقية، وتستخدم
`example.com` / `.example` / `.test` فقط، وتعطّل مجمعات الشبكة الحية داخل
الفحص الآلي. تغطي المصادقة والأدوار والعزل بين المستأجرين، CORS، CSP، SSRF،
حدود الطلب والمعدل المشترك، سياسة العرض، الترقيم، التجاوز والتدقيق، مرساة
التدقيق، STIX، TAXII، إخفاء كلمات المرور، HMAC، Webhook الاستجابة وDLQ، البذرة،
والواجهة.

### اختبار المتصفح (اختياري)

يتطلب Node.js وPlaywright، ويشغّل خادماً معزولاً على المنفذ `8765` وقاعدة
مؤقتة:

```bash
cd e2e
npm ci
npm run install-browser
npm test
```

لا يفحص الاختبار أي منظمة حقيقية؛ يستخدم `example.com` فقط.

---

## بنية المشروع

```text
backend/
  config.py            الإعدادات والتحقق وحمايات الإنتاج
  auth.py              المبادئ، الأدوار، توليد المفاتيح، require_role
  tenancy.py           سجل المستأجرين ووكيل قاعدة البيانات لكل طلب
  security.py          SSRF، الترويسات، الحدود، HMAC، محدد المعدل الاحتياطي
  database.py          SQLite/WAL، المهاجرات، سلسلة التدقيق، المفاتيح، الأحداث، DLQ
  models.py            نماذج Pydantic الصارمة
  main.py              مصنع التطبيق، المسارات، الإدارة، SSE، TAXII
  asgi.py              نقطة دخول uvicorn/Docker
  seed.py              بيانات تجريبية وهمية
  collectors/          مجمعات حية + محاكاة + إدخال يدوي
  engine/              المخاطر، NLP، STIX
  services/            خط أنابيب الفحص
frontend/              واجهة عربية بلا أسرار أو معالجات inline
tests/                 51 اختبار stdlib
e2e/                   اختبار Playwright/Chromium اختياري
docs/                  ARCHITECTURE / API / OPERATIONS / SECURITY / خريطة الاعتماد / التحجيم والثقة
legacy/                بيانات النموذج القديم، غير مستخدمة
```

---

## أهم نقاط النهاية

| المسار | المصادقة | الوظيفة |
|---|---|---|
| `GET /api/health`, `/api/config` | عامة | الحالة والإعدادات غير الحساسة |
| `GET /api/me` | مفتاح | هوية المفتاح ودوره ومستأجره وقدراته |
| `GET /api/stats`, `/api/threats`, `/api/stealers`, `/api/iab`, `/api/assets` | مفتاح (قراءة) | قراءة البيانات مع ترقيم |
| `POST /api/scan` | `analyst` أو `admin` | فحص سبع طبقات مع فصل الحي عن المحاكى |
| `POST /api/threats/{id}/override` | `analyst` أو `admin` | تجاوز محلل مع سبب وتدقيق |
| `POST /api/threats/{id}/remediate` | `analyst` أو `admin` | تسجيل الحالة، أو Webhook SOAR عام عند الطلب |
| `POST /api/stealers/ingest` | `analyst` أو `admin` | إدخال يدوي مع إخفاء كلمات المرور |
| `GET /api/export/stix/{domain}` | مفتاح | تصدير STIX 2.1 |
| `GET /taxii2/api1/...` | مفتاح | TAXII 2.1 قراءة فقط |
| `GET /api/stream/alerts` | مفتاح | SSE من سجل أحداث SQLite |
| `GET /metrics` | مفتاح افتراضياً | Prometheus |
| `GET /api/admin/keys`, `POST /api/admin/keys`, `DELETE /api/admin/keys/{id}` | `admin` | إدارة المفاتيح والأدوار |
| `GET /api/admin/tenants` | `admin` | قائمة المستأجرين المعروفين |
| `GET /api/admin/audit/anchors`, `POST /api/admin/audit/anchor` | `admin` | سجل المراسي وربط رأس سلسلة التدقيق خارجياً |
| `POST /api/webhook/receiver` | توقيع HMAC أو مفتاح | استقبال Webhook |

التفاصيل الكاملة في [docs/API.md](docs/API.md).

---

## الانتقال إلى الإنتاج

1. `ENVIRONMENT=production`
2. `DEMO_MODE=false` و`SEED_DEMO_DATA=false`
3. مفتاح API عشوائي بطول 24 حرفاً على الأقل من مدير أسرار
4. `ALLOWED_HOSTS` و`ALLOWED_ORIGINS` صريحان، بلا `*`
5. `WEBHOOK_ALLOWED_HOSTS` محدد ويشمل مضيف SOAR والمرساة، و`WEBHOOK_SIGNING_SECRET` مضبوط
6. `AUDIT_ANCHOR_URL` و`AUDIT_ANCHOR_SECRET` إن كان الربط الخارجي مطلوباً
7. TLS عبر reverse proxy موثوق، و`TRUST_PROXY_HEADERS=true` فقط خلفه
8. نسخ احتياطي دوري لقاعدة التحكم وكل قواعد المستأجرين وسجلات التدقيق
9. إنشاء مفاتيح `analyst`/`viewer` منفصلة، وإبقاء مفتاح `admin` في مدير الأسرار
10. مراجعة قانونية وتفويض مكتوب قبل فحص أي نطاق حقيقي
11. إضافة SSO/OIDC على البوابة إن كانت المؤسسة تتطلبه؛ التطبيق يوفر RBAC بالمفاتيح فقط

قائمة التشغيل والنسخ الاحتياطي والاستجابة في [docs/OPERATIONS.md](docs/OPERATIONS.md).

---

## القيود المتبقية (بصراحة)

- RBAC بالمفاتيح فقط: لا OIDC/SAML ولا MFA داخل التطبيق. يمكن إضافتها على البوابة.
- عزل المستأجرين هو قاعدة SQLite مستقلة لكل مستأجر على عقدة واحدة؛ ليس HA.
- محدد المعدل وSSE مشتركان عبر SQLite بين عمليات العقدة الواحدة فقط؛ تعدد العقد يحتاج Redis/NATS أو بوابة.
- SQLite لعقدة واحدة؛ لا HA تلقائي ولا Postgres/Elasticsearch مدمج.
- سلسلة التدقيق محلية وقابلة للكشف عن التلاعب، والمرساة الخارجية **توثيق خارجي** وليست WORM. WORM يحتاج S3 Object Lock أو SIEM غير قابل للتعديل.
- لا زحف حقيقي إلى Tor أو Telegram أو أسواق الـ stealers أو IAB؛ فقط محاكاة + إدخال يدوي + مجمعات حية مصرح بها.
- لا تنفيذ مدمج لإجراءات EDR/IAM؛ الاستجابة الحقيقية تمر عبر Webhook عام إلى SOAR أو IdP.
- TAXII تطبيق قراءة فقط بشكل 2.1، وليس مطابقة كاملة معتمدة.
- اختبار المتصفح Playwright موجود ويغطي Chromium فقط، وليس كل المتصفحات.
- صورة Docker وCompose لم تُبنَ أو تُشغّل في بيئة التطوير هذه لعدم توفر Docker؛ CI يبني الصورة فقط.

---

## التوثيق

- [SECURITY.md](SECURITY.md) — نموذج التهديد، الثغرات المعروفة، الإبلاغ
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — البنية وتدفق البيانات
- [docs/API.md](docs/API.md) — واجهة البرمجة والأمثلة
- [docs/OPERATIONS.md](docs/OPERATIONS.md) — التشغيل والنسخ الاحتياطي
- [docs/SCALE_AND_TRUST.md](docs/SCALE_AND_TRUST.md) — HA وWORM والتكاملات الخارجية بصراحة
- [docs/REMEDIATION_MAP.md](docs/REMEDIATION_MAP.md) — خريطة الاعتماد ومعالجة كل ملاحظة
- [CHANGELOG.md](CHANGELOG.md) — التغييرات

## الترخيص

MIT — انظر [LICENSE](LICENSE).
