# BreachSignal 1.5.0 — منصة استخبارات تهديدات محلية موثوقة مع الفحص الديناميكي والتحقق من ثغرات الحقن (DAST & Injection Validation v1)

منصة CTI محلية بالكامل (FastAPI + SQLite + واجهة عربية) لربط الأصول بطبقات الرصد، وتقييم المخاطر بشكل قابل للتفسير، وتصدير النتائج بصيغة STIX 2.1. الإصدار 1.4.0 يقدم حزمة استكشاف وفحص التطبيقات المصادق عليها (Authenticated Application Understanding & Workflow Validation v1) عبر الزحف المصادق المقيد (`AuthenticatedApplicationMapper`)، ونمذجة حالات وانتقالات سير العمل (`Workflow` و `WorkflowTransition`)، ومدقق الفروقات بين الأدوار (`AuthenticatedDifferentialValidator`)، ومدقق حدود الجلسات وCSRF والانتقالات (`BoundaryValidator`)، مع حظر قاطع لأي تعديلات تلقائية (Mutation Guard)، المتكاملين تكاملاً كاملاً مع محرك التخطيط التكيفي ورسم الأدلة البياني (Evidence Graph) ضمن بنية **واحدة لكل شركة (Single-Instance)** ومسؤول محلي واحد وقاعدة بيانات SQLite Schema v8.

> **تنبيه جوهري:** الطبقات المسماة «محاكاة» لا تزحف إلى Tor أو Telegram أو أسواق بيانات المسروقات. البيانات التي تنتجها **بيانات عرض تجريبي حتمية** وموسومة `SIMULATED` و`[DEMO]`، وليست دليلاً على اختراق. الطبقات الحية الوحيدة هي Surface OSINT وCertificate Transparency وGitHub Code Search (عند وجود توكن) وurlscan.io (عند التفعيل الصريح) وHave I Been Pwned (عند توفر المفتاح). التفاصيل في [مصفوفة القدرات](#مصفوفة-القدرات-الحقيقية).

---

## نموذج التشغيل (Architecture)

```text
 company A
   └── BreachSignal Instance A
         ├── FastAPI (localhost)
         ├── SQLite DB A (SSOT)
         ├── One Local Admin
         └── Local Backup / Restore
```

كل شركة تشغل **نسخة محلية مستقلة بالكامل** من BreachSignal:
- **Instance واحد** لكل شركة
- **قاعدة بيانات SQLite واحدة** (Source of Truth)
- **مسؤول محلي واحد** دون Registration عام
- **لا Multi-Tenant**، لا Platform Admin، لا Organization Switching، لا Public Registration

---

## ما يقدمه الإصدار 1.0.1

| المجال | قبل | بعد |
|---|---|---|
| النموذج المعماري | Multi-Tenant SaaS (عارض للخطر) | Single-Instance / Single-Company / Single-Admin |
| المصادقة | مفتاح API فقط، Anonymous Admin possible | جلسات آمنة + Argon2id + CSRF + ثبّت الدخول + إعداد أول تشغيل |
| scan_jobs | في RAM (تفقد بعد إعادة التشغيل) | مُستدامة في SQLite مع استعادة الحالة بعد التعطل |
| DNS Hygiene | يخلط بين الغياب وفشل الاستعلام | PRESENT / ABSENT_CONFIRMED / NXDOMAIN / NOANSWER / TIMEOUT / QUERY_FAILED |
| Surface Headers | `"NOT_SET"` appears present | `None` / `True` / `False` موحد |
| Stealer Ingest | يعتمد على `URL:` فقط ويفقد المسار | يدعم الروابط الخام ويحافظ على scheme/port/path |
| Threat Actor | `if key in text` (substring خاطئ) | Word boundaries + سياق + مفهومي MENTION/CANDIDATE |
| urlscan | موصوف "Passive" مع إرسال خارجي | "External Active Scan" مع تفعيل صريح و`unlisted` افتراضي |
| STIX 2.1 | Validator داخلي متسامح | مكتبة `stix2` الرسمية + TLP Canonical + تحقق مستقل |
| Feature Flags | `deep_scan_code/paste` مختلطة | capacite واضحة: surface/dns/ct/github/urlscan/stealer |
| Audit Actor | يسجل `SCAN_ENGINE` فقط | `initiated_by` (المسؤول) + `executed_by` (SCAN_ENGINE) |
| Metrics | IDs ديناميكية تؤدي إلى Cardinality لانهائية | Route-template collapsing للمسارات الديناميكية |
| Backup/Restore | غير موجود | نسخ احتياطي SQLite عبر واجهة نسخ عبر الإنترنت + SHA-256 manifest + تحقق + استعادة |
| SQLite Integrity | غير موجود | `PRAGMA integrity_check` + `PRAGMA foreign_key_check` |
| Supply Chain | Secret grep يدوي | pip-audit + Bandit SAST + SBOM + Actions pinned إلى SHA |
| الوثائق | تناقضات (DEMO_MODE، الإصدارات) | متطابقة مع الكود والتنفيذ |

---

## Adaptive Intelligence v1

يضيف BreachSignal v1 طبقة ذكاء تكيفي **حتمية وقابلة للتدقيق** فوق المجمعات الحالية، دون إضافة ماسحات هجومية جديدة:

```text
Collector evidence
→ Normalize
→ Evidence Graph
→ Hypotheses
→ Deterministic Planner
→ LOCAL_SAFE Policy Gate
→ Bounded existing-collector action
→ Material Delta / Saturation
→ SQLite Commit + Readback
```

- جميع الأدلة والفرضيات والقرارات وtraces محفوظة في SQLite schema v8.
- دورة التنفيذ محدودة بعدد iterations وcollector executions وإعادة المحاولة والوقت، مع إلغاء وduplicate suppression.
- `LOCAL_SAFE` هو الملف الافتراضي؛ إعادة إرسال urlscan الخارجية محجوبة من الدورة التكيفية.
- واجهات `/api/adaptive/*` للقراءة فقط؛ `POST /api/scan` يبقى نقطة بدء العمل الوحيدة.
- الواجهة تعرض ما تغيّر، الأدلة، الفرضيات، قرارات المخطط، وسبب التوقف مع فصل واضح بين `LIVE` و`SIMULATED`.
- لا يستخدم Adaptive Intelligence v1 أي LLM ولا يدعي وجود GraphQL/DAST/Exploit validation.

## مصفوفة القدرات الحقيقية

| الطبقة / القدرة | الحالة | ما يحدث فعلاً |
|---|---|---|
| Surface OSINT (DNS/TLS/HTTP) | **LIVE** | استعلام DNS، فحص TLS، طلب HTTP محمي ضد SSRF، وتحليل الترويسات |
| Certificate Transparency | **LIVE** | استعلام `crt.sh` لاستخراج أسماء النطاقات الفرعية |
| DNS hygiene (MX / SPF / DMARC / CAA) | **LIVE** | استعلام DNS-over-HTTPS مع تمييز الغياب المؤكد عن فشل الاستعلام |
| urlscan.io (External Active Scan) | **LIVE شرطي** | إرسال الهدف خارجياً إلى urlscan.io عند التفعيل الصريح (`urlscan_enabled=true`)، والرؤية `unlisted` افتراضياً |
| GitHub Code Search | **LIVE شرطي** | يعمل فقط عند ضبط `GITHUB_TOKEN`، وإلا يظهر `skipped` بوضوح |
| Have I Been Pwned (HIBP) | **LIVE شرطي** | استعلام HIBP v3 لكشف اختراقات النطاق وعناوين البريد المسربة مع فصل الفشل عن الخلو من التسريبات والتكامل مع Adaptive Planner عند ضبط `HIBP_API_KEY`، وإلا `skipped` |
| Application Mapping (`ApplicationMapper`) | **REAL (محلي وآمن)** | زاحف ومحلل HTML/JS غير تخريبي ومحدود الميزانية لاستكشاف صفحات ونقاط نهاية ونماذج وسكربتات ومواصفات OpenAPI وأسطح مصادقة التطبيق |
| Security Posture Validator | **REAL (محلي وآمن)** | فحوصات سياقية للوضع الأمني بروتوكول HTTP/TLS (HSTS، CSP، CORS، Cookies، Debug methods) عبر طلبات GET/HEAD فقط |
| API Contract Validator | **REAL (محلي وآمن)** | قراءة وتحليل مواصفات OpenAPI 3.x / Swagger 2.0 وكشف واجهات API غير الموثقة (Shadow APIs) والعمليات المهملة ومطابقة المسارات، مع حجب مراجع `$ref` الخارجية |
| Code & Paste Recon | **SIMULATED** | بيانات حتمية؛ لا يتم استدعاء GitHub/GitLab/Pastebin |
| Stealer Log Monitor | **SIMULATED + إدخال يدوي حقيقي** | سجلات تجريبية؛ ويوجد محلل يدوي يخفي كلمات المرور ولا يخزنها |
| TELEINT (Telegram/Discord) | **SIMULATED** | لا يوجد اتصال بأي API تراسل |
| Darknet / Tor | **SIMULATED** | لا يوجد Tor ولا اتصال بـ onion |
| Initial Access Brokers | **SIMULATED** | لا يوجد زحف إلى أسواق |
| محرك المخاطر | **REAL** | حساب قابل للتفسير من الحقول الفعلية، مع تجاوز محلل مسجل |
| STIX 2.1 / TAXII | **REAL (قراءة فقط)** | تصدير حتمي UUIDv5، TLP Canonical، وTAXII 2.1 بشكل معياري |
| المصادقة والصلاحيات | **REAL** | جلسات آمنة، مسؤول واحد، مفاتيح API مجزأة، CSRF، ثبّت الدخول |
| التدقيق | **REAL + مرساة خارجية اختيارية** | سلسلة تجزئة SHA-256، التحقق من التلاعب، مرساة خارجية موقعة (اختيارية) |
| الاستجابة (Remediation) | **REAL اختياري** | تسجيل افتراضي؛ أو Webhook عام موقّع إلى SOAR مع dry-run وDLQ |
| التكاملات | **Webhook + DLQ** | إرسال محمي، توقيع HMAC، وقائمة إعادة محاولة |
| الاختبار | **REAL** | 92 اختبار unittest + اختبارات سلوكية للمجمعات الحية وتكامل Adaptive Planner (Mocked) |
| النشر | **REAL** | حاوية واحدة non-root، read-only، `cap_drop: ALL`، `no-new-privileges`، 127.0.0.1 |

---

## البدء السريع

### المتطلبات

- Python 3.11 أو أحدث (يُنصح بـ 3.12)
- لا حاجة إلى Redis أو Elasticsearch أو Celery أو Tor أو PostgreSQL
- الحزم الأساسية فقط: `fastapi`, `uvicorn`, `pydantic`, `argon2-cffi`, `stix2`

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

### الإعداد الأول تشغيل (First-Run Setup)

عند التشغيل الأول إذا لم يوجد مسؤول:

1. افتح `http://127.0.0.1:8000`
2. سيُطلب إنشاء المسؤول الوحيد:
   - اسم المستخدم (3 حروف على الأقل)
   - كلمة المرور (8 حروف على الأقل، تُهَشَّ بـ Argon2id ولا تُخزّن قابلة للاسترجاع)
3. بعد إنشاء الحساب، لا يمكن إنشاء مسؤول آخر عبر واجهة عامة.

### التشغيل

```bash
python run_server.py
```

افتح `http://127.0.0.1:8000`، ثم أدخل اسم المستخدم وكلمة المرور في النافذة المنبثقة. تُحفظ الجلسة في ملفات تعريف الارتباط (HttpOnly، SameSite، Secure عند HTTPS) وتُ.Delete عند تسجيل الخروج.

- التوثيق التفاعلي (بيئة التطوير فقط): `http://127.0.0.1:8000/api/docs`
- فحص الصحة: `GET /api/health`
- الجهوزية: `GET /api/health/ready`
- حالة الإعداد: `GET /api/setup/status`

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

افتراضياً `DEMO_MODE=false` (مطابق للكود و `.env.example`)، ولا يُسمح بفحص إلا النطاقات المحجوزة للتوثيق والاختبار:

`example.com`, `example.net`, `example.org`, `.example`, `.test`, `.invalid`

أي نطاق آخر يعيد **HTTP 403** قبل أي طلب خارجي. هذا يمنع فحص منظمات حقيقية بالخطأ. لا تُغيَّر هذه السياسة إلا بعد وجود تفويض قانوني:

```env
ALLOW_REAL_TARGETS_IN_DEMO=false
# لا تُفعلها إلا بتفويض موثق
```

بيانات البذرة كلها وهمية:

- `northwind-bank.example`
- `acme-telecom.example`
- `example-energy.test`

كل سجل carries `data_origin=SIMULATED` وعنوان `[DEMO]`.

---

## الإعداد وإدارة المسؤول

```bash
# إنشاء مسؤول أول تشغيل (عبر واجهة الويب أو API)
curl -X POST http://127.0.0.1:8000/api/setup/admin \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"StrongPass123!"}'

# تسجيل الدخول
curl -X POST http://127.0.0.1:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"StrongPass123!"}'

# إنشاء مفتاح API (للبرمجيات)
curl -X POST http://127.0.0.1:8000/api/admin/keys \
  -H "Cookie: breachsignal_session=..." \
  -H "X-CSRF-Token: ..." \
  -H "Content-Type: application/json" \
  -d '{"label":"soc-key","role":"analyst"}'

# تغيير كلمة المرور
curl -X POST http://127.0.0.1:8000/api/auth/password/change \
  -H "Cookie: breachsignal_session=..." \
  -H "X-CSRF-Token: ..." \
  -H "Content-Type: application/json" \
  -d '{"old_password":"StrongPass123!","new_password":"NewStrongPass456!"}'

# تسجيل الخروج
curl -X POST http://127.0.0.1:8000/api/auth/logout \
  -H "Cookie: breachsignal_session=..."
```

---

## النسخ الاحتياطي والاستعادة

```bash
# إنشاء نسخ احتياطي
curl -X POST http://127.0.0.1:8000/api/backup \
  -H "Cookie: breachsignal_session=..." \
  -H "X-CSRF-Token: ..."

# التحقق من النسخ الاحتياطي
curl -X POST http://127.0.0.1:8000/api/backup/verify \
  -H "Cookie: breachsignal_session=..." \
  -H "X-CSRF-Token: ..." \
  -d '{"backup_dir": "./backups"}' \
  -H "Content-Type: application/json"

# استعادة من نسخ احتياطي
curl -X POST http://127.0.0.1:8000/api/backup/restore \
  -H "Cookie: breachsignal_session=..." \
  -H "X-CSRF-Token: ..." \
  -d '{"backup_dir": "./backups/backup-..."}' \
  -H "Content-Type: application/json"

# فحص سلامة قاعدة البيانات
curl -X GET http://127.0.0.1:8000/api/health/ready \
  -H "Cookie: breachsignal_session=..."
```

يغطي النسخ الاحتياطي: قاعدة بيانات SQLite، سجل التدقيق (`audit.jsonl`)، الأدلة، التقارير، والتكوين الآمن. يشمل الملف Manifest يحتوي على الطابع الزمني، إصدار التطبيق، إصدار المخطط، ومجاميع SHA-256 لكل ملف.

---

## الاختبارات

```bash
python -m compileall -q backend tests
python -m unittest discover -s tests -v
```

الاختبارات (92 اختباراً) لا تتصل بمواقع حقيقية، وتستخدم `example.com` / `.example` / `.test` فقط، وتعطّل مجمعات الشبكة الحية داخل الفحص الآلي. تغطي المصادقة والجلسات والأدوار، CORS، CSP، SSRF، حدود الطلب والمعدل المشترك، سياسة العرض، DNS Hygiene، Surface Headers، Stealer URL، Threat Actor، STIX، TAXII، إخفاء كلمات المرور، HMAC، Webhook الاستجابة وDLQ، البذرة، والواجهة، والنسخ الاحتياطي، وحالات HIBP المحددة بسلامة الأدلة، وتكامل HIBP التكيفي مع المخطط وبوابة السياسات.

### اختبار المتصفح (اختياري)

يتطلب Node.js وPlaywright، ويشغّل خادماً معزولاً على المنفذ `8765` وقاعدة مؤقتة:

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
  auth.py              الجلسات، Argon2id، CSRF، ثبّت الدخول، المسؤول الوحيد
  security.py          SSRF، الترويسات، الحدود، HMAC، محدد المعدل
  database.py          SQLite/WAL، المهاجرات، scan_jobs، الجلسات، النسخ الاحتياطي، التدقيق
  models.py            نماذج Pydantic الصارمة
  main.py              مصنع التطبيق، المسارات، الإدارة، SSE، TAXII، النسخ الاحتياطي
  asgi.py              نقطة دخول uvicorn/Docker
  seed.py              بيانات تجريبية وهمية
  collectors/          مجمعات حية + محاكاة + إدخال يدوي
  adaptive/            التطبيع، Evidence Graph، الفرضيات، المخطط، ودورة التنفيذ المحدودة
  engine/              المخاطر، NLP، STIX (مكتبة stix2)
  services/            خط أنابيب الفحص
frontend/              واجهة عربية بلا أسرار أو معالجات inline
tests/                 92 اختبار stdlib + اختبارات سلوكية للمجمعات وتكامل المخطط
e2e/                   اختبار Playwright/Chromium اختياري
docs/                  ARCHITECTURE / API / OPERATIONS / SECURITY / خريطة الاعتماد / التحجيم والثقة
legacy/                بيانات النموذج القديم، غير مستخدمة
```

---

## أهم نقاط النهاية

| المسار | المصادقة | الوظيفة |
|---|---|---|
| `GET /api/health`, `/api/config` | عامة | الحالة والإعدادات غير الحساسة |
| `POST /api/setup/admin` | عامة (أول تشغيل فقط) | إنشاء المسؤول الوحيد |
| `POST /api/auth/login` | عامة | إنشاء جلسة آمنة (HttpOnly/SameSite/Secure) |
| `POST /api/auth/logout` | عامة | إنهاء الجلسة وحذف الكوكيز |
| `POST /api/auth/password/change` | جلسة + CSRF | تغيير كلمة المرور وإبطال الجلسات |
| `GET /api/me` | مفتاح أو جلسة | هوية المستخدم ودوره وقدراته |
| `GET /api/stats`, `/api/threats`, `/api/stealers`, `/api/iab`, `/api/assets` | مفتاح/جلسة (قراءة) | قراءة البيانات مع ترقيم |
| `POST /api/scan` | `analyst` أو `admin` | فحص سبع طبقات مع فصل الحي عن المحاكى |
| `GET /api/adaptive/runs*` | مفتاح/جلسة (قراءة) | الدورات، الدليل المطبّع، الفرضيات، القرارات وmaterial delta |
| `GET /api/adaptive/entities/{entity_id}` | مفتاح/جلسة (قراءة) | الكيان وعلاقاته المستندة إلى الدليل |
| `POST /api/scans` | `analyst` أو `admin` | إدخال فحص في صف انتظار مُستدام |
| `GET /api/scans/{job_id}`, `GET /api/scans` | `analyst` أو `admin` | متابعة حالات الفحوصات المستدامة |
| `POST /api/threats/{id}/override` | `analyst` أو `admin` | تجاوز محلل مع سبب وتدقيق |
| `POST /api/threats/{id}/remediate` | `analyst` أو `admin` | تسجيل الحالة، أو Webhook SOAR عام عند الطلب |
| `POST /api/stealers/ingest` | `analyst` أو `admin` | إدخال يدوي مع إخفاء كلمات المرور |
| `GET /api/export/stix/{domain}` | مفتاح/جلسة | تصدير STIX 2.1 |
| `GET /taxii2/api1/...` | مفتاح/جلسة | TAXII 2.1 قراءة فقط |
| `GET /api/stream/alerts` | مفتاح/جلسة | SSE من سجل أحداث SQLite |
| `GET /metrics` | مفتاح افتراضياً | Prometheus |
| `GET /api/admin/keys`, `POST /api/admin/keys`, `DELETE /api/admin/keys/{id}` | `admin` | إدارة المفاتيح والأدوار |
| `POST /api/backup`, `POST /api/backup/verify`, `POST /api/backup/restore` | `admin` | النسخ الاحتياطي والتحقق والاستعادة |
| `POST /api/webhook/receiver` | توقيع HMAC أو مفتاح | استقبال Webhook |

التفاصيل الكاملة في [docs/API.md](docs/API.md).

---

## الانتقال إلى الإنتاج

1. `ENVIRONMENT=production`
2. `DEMO_MODE=false` و`SEED_DEMO_DATA=false`
3. مسؤول واحد يتم إنشاؤه عند أول تشغيل (كلمة مروره تُهَش بـ Argon2id)
4. `ALLOWED_HOSTS` و`ALLOWED_ORIGINS` صريحان، بلا `*`
5. `WEBHOOK_ALLOWED_HOSTS` محدد ويشمل مضيف SOAR والمرساة، و`WEBHOOK_SIGNING_SECRET` مضبوط
6. `AUDIT_ANCHOR_URL` و`AUDIT_ANCHOR_SECRET` إن كان الربط الخارجي مطلوباً
7. TLS عبر reverse proxy موثوق، و`TRUST_PROXY_HEADERS=true` فقط خلفه
8. نسخ احتياطي دوري لقاعدة البيانات وسجلات التدقيق والأدلة
9. مراجعة قانونية وتفويض مكتوب قبل فحص أي نطاق حقيقي
10. إضافة SSO/OIDC على البوابة إن كانت المؤسسة تتطلبه؛ التطبيق يوفر RBAC بالمفاتيح والجلسات فقط

قائمة التشغيل والنسخ الاحتياطي والاستجابة في [docs/OPERATIONS.md](docs/OPERATIONS.md).

---

## القيود المتبقية (بصراحة)

- مسؤول واحد فقط لكل Instance؛ لا OIDC/SAML ولا MFA داخل التطبيق. يمكن إضافتها على البوابة.
- قاعدة بيانات SQLite واحدة لكل Instance؛ لا HA تلقائي ولا Postgres/Elasticsearch مدمج.
- محدد المعدل وSSE مشتركان عبر SQLite بين عمليات العقدة الواحدة فقط؛ تعدد العقد يحتاج Redis/NATS أو بوابة.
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

---

## الإصدار

**v1.4.0** — حزمة استكشاف وفحص التطبيقات المصادق عليها (Authenticated Application Understanding & Workflow Validation v1): عقود التنقل المصادق والحدود (`AuthenticatedNavigationContext`)، استكشاف السطح المصادق عليه مع حظر التعديل التلقائي (`AuthenticatedApplicationMapper`)، نمذجة حالات وانتقالات سير العمل (`Workflow` و `WorkflowTransition`)، مدقق الفروقات بين الأدوار (`AuthenticatedDifferentialValidator`)، مدقق حدود الجلسات وCSRF والانتقالات (`BoundaryValidator`)، ملف السياسات `AUTHENTICATED_APP_VALIDATION`، تكامل كامل مع الرسم البياني ومحرك الفرضيات، وتجربة مستخدم مخصصة للذكاء المصادق مع اختبارات قبول Chromium متكاملة.

**v1.3.0** — حزمة التحقق المصرح به من واجهات البرمجة والصلاحيات (API & Authorization Validation v1): سياقات المصادقة الآمنة (`AuthContext`)، مصفوفة الصلاحيات (`AuthorizationMatrix`)، عمال التحقق المقيدين (`BolaValidator` و `BflaValidator`)، مراقب التوكنات والجلسات واختبارات GraphQL (`TokenObserver`)، بوابة السياسات `AUTHORIZED_VALIDATION` مع حظر التعديلات التخريبية، ودورة تكيفية متعددة الأشواط مشبعة بالكامل.

**v1.2.0** — برنامج عمال التحقق المصرح لهم (Authorized Validation Workers v1) واستكشاف طوبولوجيا التطبيق (Application Mapping)، عمال الفحص الآمن (`SecurityPostureValidator` و `ApiContractValidator`)، ربط الأدلة مع رسم بياني SQLite Schema v8، وإدارة الحالة التكيفية بواجهة مستخدم متقدمة وآمنة.

**v1.1.1** — سلامة أدلة Have I Been Pwned (HIBP Evidence Integrity)، فصل حالات الفشل عن الخلو من التسريبات (QUERY_FAILED != NO_BREACHES)، فصل قدرة الفحص (hibp_enabled)، تكامل Safe Collector مع Adaptive Intelligence، وتصحيح دلالات MITRE ATT&CK وSTIX 2.1.
