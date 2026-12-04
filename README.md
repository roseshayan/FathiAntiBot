# FathiBotAnti

ربات تلگرام ضد-جعل هویت برای محافظت از گروه‌ها در برابر اکانت‌های کلاهبردار که با **نام و عکس پروفایل ادمین** وارد گروه می‌شوند.

## امکانات

- **تشخیص هوشمند اسم:** نرمال‌سازی یونیکد (NFKC)، حذف کاراکترهای مخفی (نیم‌فاصله/Zero-Width)، یکسان‌سازی حروف فارسی و عربی (`ي/ی`، `ك/ک`)، تبدیل حروف هم‌شکل سیریلیک/فانتزی، و محاسبه شباهت فازی (`rapidfuzz`).
- **تشخیص هوشمند عکس پروفایل:** مقایسه با Perceptual Hash (`pHash` و `dHash`)؛ حتی در صورت اسکرین‌شات، تغییر کیفیت یا کراپ جزئی هم تشخیص داده می‌شود.
- **همگام‌سازی خودکار پروفایل ادمین:** با تنظیم `TARGET_USER_IDS`، ربات اسم و عکس‌های پروفایل شما را خودکار از تلگرام می‌گیرد و دوره‌ای به‌روز می‌کند (امکان افزودن عکس دستی با `/addphoto` هم وجود دارد).
- **حذف فوری و اطلاع‌رسانی:** به محض ورود اکانت جعلی، کاربر را بن/ریمو می‌کند، پیام هشدار در گروه می‌فرستد، و گزارش کامل + عکس کلاهبردار را به `LOG_CHAT_ID` می‌فرستد.
- **ثبت لاگ کامل (Forensic Logs):**
  - دیتابیس SQLite در `data/incidents.db` (تمامی ورودی‌ها + اطلاعات کلاهبردارها)
  - فایل JSONL در `logs/incidents.jsonl`
  - فایل لاگ متنی چرخشی در `logs/bot.log`
  - ذخیره عکس پروفایل کلاهبردار در `logs/scammer_photos/`
- **آماده برای Ubuntu 24.04 و CI/CD:** پشتیبانی از Docker Compose، سرویس systemd، و GitHub Actions.

---

## ۱. تنظیمات اولیه در تلگرام

1. از `@BotFather` یک ربات بسازید و توکن آن را بگیرید.
2. ربات را به گروه اضافه کنید و **ادمین (Admin)** کنید با حداقل دسترسی‌های:
   - `Ban Users` (حذف/بن کاربران)
   - `Delete Messages` (اختیاری، در صورت فعال کردن `DELETE_JOIN_MESSAGE=true`)
3. آیدی عددی خودتان را بردارید (مثلاً با ربات `@userinfobot` یا بعد از اجرای ربات با دستور `/id`).
4. فایل `.env` را از روی `.env.example` بسازید و مقادیر را پر کنید:
   - `BOT_TOKEN`: توکن ربات
   - `TARGET_USER_IDS`: آیدی عددی خودتان (یا چند ادمین با کاما)
   - `ADMIN_USER_IDS`: آیدی عددی ادمین‌های مجاز برای اجرای دستورات ربات
   - `LOG_CHAT_ID` (اختیاری): آیدی عددی یک کانال/گروه خصوصی یا خودتان برای دریافت گزارش و عکس کلاهبردار

> **نکته:** برای اینکه ربات بتواند اسم و عکس پروفایل شما را خودکار بخواند، یک بار در پیوی ربات `/start` بزنید. همچنین در تنظیمات حریم خصوصی تلگرام، عکس پروفایل شما نباید روی `Nobody` باشد (یا با دستور `/addphoto` عکس را در پیوی به ربات بدهید).

---

## ۲. نصب سریع روی سرور Ubuntu 24.04

### روش پیشنهادی: Docker Compose

```bash
git clone <YOUR_REPO_URL> /opt/fathibot-anti
cd /opt/fathibot-anti
cp .env.example .env
nano .env   # تنظیم BOT_TOKEN و TARGET_USER_IDS

sudo bash deploy/install-ubuntu24.sh --docker
```

دستورات کاربردی Docker:
```bash
docker compose logs -f
docker compose restart
```

### روش دوم: نصب مستقیم با systemd (بدون Docker)

```bash
git clone <YOUR_REPO_URL> /opt/fathibot-anti
cd /opt/fathibot-anti
cp .env.example .env
nano .env

sudo bash deploy/install-ubuntu24.sh --systemd
sudo journalctl -u fathibot -f
```

---

## ۳. راه‌اندازی CI/CD خودکار (GitHub Actions)

فایل `.github/workflows/ci-cd.yml` شامل دو مرحله است:
1. **CI** (روی هر push و PR): اجرای `ruff`، `pytest` و تست ساخت ایمیج Docker روی `ubuntu-24.04`.
2. **CD** (روی شاخه `main`): اتصال SSH به سرور و اجرای `git pull && docker compose up -d --build`.

برای فعال‌سازی دیپلوی خودکار در مخزن GitHub:
- در **Settings -> Secrets and variables -> Actions -> Variables**:
  - `DEPLOY_ENABLED` = `true`
  - `DEPLOY_PATH` = `/opt/fathibot-anti` (اختیاری)
- در **Settings -> Secrets and variables -> Actions -> Secrets**:
  - `SERVER_HOST`: آی‌پی یا دامنه سرور اوبونتو ۲۴
  - `SERVER_USER`: نام کاربری SSH (مثلاً `ubuntu` یا `root`)
  - `SERVER_SSH_KEY`: کلید خصوصی SSH مجاز روی سرور
  - `SERVER_PORT`: پورت SSH (پیش‌فرض `22`)

---

## دستورات ادمین ربات

- `/start` یا `/help` — راهنما
- `/id` — نمایش آیدی عددی کاربر و چت فعلی
- `/status` — وضعیت، تنظیمات و آمار کل بررسی‌ها و کلاهبردارها
- `/sync` — همگام‌سازی فوری اسم و عکس پروفایل ادمین‌ها
- `/logs [N]` — نمایش N مورد آخر از کلاهبردارهای شکارشده
- `/whitelist <user_id>` — افزودن کاربر به لیست سفید
- `/unwhitelist <user_id>` — حذف از لیست سفید
- `/unban <user_id>` — رفع بن کاربر در گروه فعلی
- ارسال عکس با کپشن `/addphoto` در پیوی ربات — افزودن دستی عکس مرجع
