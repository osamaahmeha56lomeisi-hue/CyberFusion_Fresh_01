# CyberFusion — Fresh Isolated Development Environment

هذه حزمة تشغيل معزولة لمشروع CyberFusion، وتحتوي على أساس Gate 5.1 حتى Gate 5.3. لا تعيد كتابة المشروع من الصفر؛ بل تطور مصدره تدريجياً وتحتفظ بقاعدة البيانات والبيانات عند تطبيق التحديثات.

## هوية البيئة الجديدة

| العنصر | القيمة |
|---|---|
| مجلد المشروع | `CyberFusion_Fresh_01` |
| Compose project | `cyberfusion_fresh01` |
| PostgreSQL database | `cyberfusion_fresh01` |
| PostgreSQL host port | `55432` → container port `5432` |
| API host port | `18080` → container port `8000` |
| Docker volume | `cyberfusion_pgdata_fresh01` |
| PostgreSQL image | `postgres:17-alpine` |

منافذ الحاويات الداخلية لا تتغير: تتصل خدمات Compose بقاعدة البيانات عبر `db:5432`. المنفذ `55432` هو منفذ الجهاز المضيف فقط. واجهة API محلية على `http://127.0.0.1:18080`.

## قواعد المحافظة على البيانات

- هذه البيئة تستخدم Compose project وVolume جديدين؛ لا تتصل بقاعدة البيانات القديمة.
- لا تحذف المجلد القديم ولا الحاويات أو الـVolumes القديمة أثناء هذه التجربة.
- لا تشغّل `docker compose down -v` في مجلد المشروع القديم.
- لا تضع ملف `.env` أو كلمات المرور في المحادثة أو Git.
- أُزيلت ملفات الأسرار والملفات المؤقتة من هذه الحزمة. أنشئ الأسرار محلياً.

## بدء التشغيل على Windows 10 + Docker Desktop

1. فك ضغط الحزمة إلى مجلد مستقل باسم `CyberFusion_Fresh_01`.
2. افتح PowerShell داخل المجلد.
3. تحقق من أن Docker Desktop يعمل.
4. شغّل:

```powershell
.\Initialize-CyberFusion.ps1
```

يقوم السكربت بإنشاء `.env` بثلاثة أسرار عشوائية مستقلة، والتحقق من توفر المنافذ `55432` و`18080`، ثم فحص Compose وبناء وتشغيل `db` ثم `migrate` ثم `api`، وانتظار Health endpoint، وأخيراً تشغيل فحص Alembic schema drift. لا يطبع الأسرار.

إذا لم تتوفر المنافذ المختارة، يتوقف السكربت دون تغييرها تلقائياً؛ عدّل `POSTGRES_HOST_PORT` أو `API_HOST_PORT` في `.env` بعد التأكد من خلو المنفذ الجديد.

## بعد نجاح التشغيل

```powershell
docker compose ps -a
docker compose logs --no-color --tail=100 db migrate api
```

أنشئ حساب المسؤول تفاعلياً:

```powershell
docker compose exec api python -m app.cli create-admin
```

افتح:

- API docs: `http://127.0.0.1:18080/docs`
- Health: `http://127.0.0.1:18080/health/ready`

## التحقق والحدود

هذه المرحلة لا تنفذ Nmap أو Nuclei أو ZAP. لا توجد أداة فحص موصولة ولا Worker/Tool Sandbox مكتمل. يظل تشغيل الأدوات معطلاً إلى أن تُنفذ وتُختبر ضوابط العزل ومنع الخروج الشبكي وتثبيت DNS والتحقق من Execution Manifest.

نجاح إعداد قاعدة البيانات لا يعني أن المنصة مكتملة أو آمنة إنتاجياً؛ إنه يغلق فقط تحقق هذه المرحلة المحددة.

## إذا فشل التشغيل

أرسل نص نتائج الأوامر التالية فقط، بعد التأكد من عدم وجود أسرار أو connection strings في المخرجات:

```powershell
docker compose ps -a
docker compose logs --no-color --tail=200 db migrate api
docker compose config --quiet
```

لا ترسل `.env` أو كلمات المرور أو مفاتيح الجلسات.


## Gate 5.2.2

This source now includes the assessment lifecycle API and a PostgreSQL-backed persistent queue for allowlisted `INTERNAL_NOOP` jobs only. Worker execution and all security-tool/network scanning remain disabled pending Gate 5.3 and Gate 5.4. See `docs/GATE-5.2.2-ASSESSMENT-LIFECYCLE.md`.


### Gate 5.2.2 deployment

The update reuses the existing database schema and named volume. No destructive database reset is required. See `docs/GATE-5.2.2-ASSESSMENT-LIFECYCLE.md` and `scripts/verify-gate522.ps1`.

## Gate 5.3

Gate 5.3 introduces a dedicated authenticated worker identity and PostgreSQL login, fenced queue leases, expired-lease recovery, and append-only execution manifests. The worker is intentionally preparation-only: it accepts only the allowlisted `INTERNAL_NOOP` job, verifies the approved scope snapshot, prepares a canonical manifest, and holds the job at `NEEDS_REVIEW`. It does not execute tools or contact external targets. See `docs/GATE-5.3-WORKER-SUPERVISOR.md`.

### Gate 5.3 deployment on the existing Fresh_01 workspace

Merge this source release into the existing project folder, keeping `.env` and the named PostgreSQL volume. Then run `.\scripts\Install-Gate53.ps1` from Windows PowerShell. It generates only the new worker secrets if missing, preserves the database volume, creates the `cf_worker` login, migrates the schema, recreates the API, and runs one preparation-only worker pass. Verify with `.\scripts\verify-gate53.ps1`. Never run `docker compose down -v` as part of this update.


### Gate 5.3.1 permission hotfix

The 5.3.1 hotfix adds the missing read-only `cf_worker` grant for `scope_snapshot_targets`, required by SQLAlchemy select-in loading of `ScopeSnapshot.targets`. Apply it using `scripts/Install-Gate53.ps1`; preserve the existing `.env` and PostgreSQL volume.


## Gate 5.4 — Worker network isolation

Gate 5.4 adds a dedicated internal Docker network for the preparation-only worker. The worker can reach PostgreSQL through the private `worker_isolated` network, but it is not attached to the default Compose network. Public DNS forwarding is disabled for the worker, and the container runs with a read-only root filesystem, dropped Linux capabilities, no-new-privileges, and CPU/memory/PID limits.

On the existing Windows workspace, update to the Gate 5.4 branch and run:

```powershell
.\scripts\Install-Gate54.ps1
```

This restarts the PostgreSQL container briefly so it can join the new network, but preserves the existing named database volume and `.env`. It does not recreate the API or migration service and does not run any security tools. Never use `docker compose down -v`.

See [docs/GATE-5.4-WORKER-ISOLATION.md](docs/GATE-5.4-WORKER-ISOLATION.md) for the network topology, runtime restrictions, verification criteria, and residual limitations. Passing these Compose checks alone does not authorize scanner execution; host-level egress policy and further adversarial tests are still required.
