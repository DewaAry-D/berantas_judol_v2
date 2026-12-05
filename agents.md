# `agent.md` — Panduan Eksekusi Bertahap `hackathon303_factory`

Dokumen ini adalah *playbook* teknis dan operasional resmi untuk membangun, menguji, dan menjalankan **Hackathon 303 Automated Dossier Factory (`hackathon303_factory`)** dari nol hingga siap submit. Seluruh arsitektur mengacu pada **PRD v1.2** sekaligus menutup seluruh **25 celah** dari **Analisis Celah PRD** agar pipeline menghasilkan klaster berpoin maksimal dengan risiko **Zero Diskualifikasi (`[DQ]`)**.

---

## 1. Ringkasan Proyek & Prinsip Anti-DQ

### 1.1 Tujuan Proyek
- **4 Klaster Flagship (Poin Penuh):** Menghasilkan 4 klaster operator terkuat dengan skor mentok cap **20 poin/klaster** ($4 \times 20 = 80$ poin), screenshot jendela browser terisolasi yang bersih, bukti `DEEP_*` ter-redaksi, serta tiket *abuse* resmi (`ACT_TICKET` / `ACT_ADUAN`).
- **20–40+ Klaster Tambahan (Mode Pabrik):** Menghasilkan klaster unik tambahan (poin $\times 0,5$, maks 10 poin/klaster) secara semi-otomatis dengan *human spot-check* cepat di Web Localhost QA.
- **Zero `[DQ]`:** 100% klaim lolos uji reproduksi, tanpa PII/kredensial bocor, tanpa domain mati/parkir/captcha, dan tanpa desinkronisasi halaman PDF.

### 1.2 Aturan Keras Handbook v1.0 (Wajib Dipatuhi Kode & Operator)
1. **Format Submission:** `seed_domain` (huruf kecil, tanpa `www`/path/port, tervalidasi `eTLD+1`) + `claims.json` + 1 `dossier.pdf` (wajib memiliki *text layer*, ukuran $\le 25$ MB, seluruh screenshot tertanam di dalam PDF).
2. **Jeda & Kuota:** Cooldown keras **5 menit (300 detik)** antar-submission baru. Update bukti pada submission yang sama bersifat idempoten (tidak memotong jeda, maksimal **5 kali update**).
3. **Syarat Penilaian:** Minimal **1 item `AUTO` valid** agar item `JURI` dapat dinilai; cap **20 poin/klaster**.
4. **Aturan Klaster:** Wajib terbentuk dari $\ge 2$ **kelas sinyal independen** dan **minimal 1 sinyal unik per operator** (bukan hanya NS pair, IP Cloudflare, atau template *white-label* bersama). Subdomain dikelompokkan ke `eTLD+1` (anti-*farming*) dan **1 domain hanya boleh dimiliki oleh 1 klaster**.
5. **Kewajiban AI:** Menggunakan **DeepSeek Uncensored via Netra** (`https://api.netra.sh/v1`, model `deepseek/deepseek-v4.1-flash:uncensored`, batas keras 30 RPM) dan mencatatnya di field `ai_used` serta Halaman 10 dossier.
6. **Kebijakan *Read-Only* & Privasi:** Hanya `GET`/`HEAD` pasif (tanpa `POST` mutasi, tanpa DDoS, tanpa edit DOM DevTools, tanpa pemalsuan tiket). Bucket Cloudflare R2 wajib **Private** dan seluruh rahasia/PII pada temuan `DEEP_*` wajib di-redaksi sebelum disimpan ke artefak atau PDF.

---

## 2. Matriks Penanganan Celah PRD (Lengkap 25 Celah)

Tabel ini memetakan seluruh temuan dari *Analisis Celah PRD* ke solusi teknis konkret dan tahap implementasinya:

| # | Kategori | Celah pada PRD | Solusi Teknis di Proyek Ini | Modul / Tahap |
| :-: | :--- | :--- | :--- | :--- |
| 1 | 🔴 Kritis | Kebocoran secret/PII lewat bukti `DEEP_*` (`/.env`, `laravel.log`, `backup.sql`) | Modul `redactor.py`: masking semua secret (`APP_KEY`, password, token -> `REDACTED_SHA256:<8hex>`), hapus NIK 16-digit, email personal, & nomor HP korban sebelum disimpan ke dump, SS preview, atau PDF. | `src/utils/redactor.py` (Tahap 2, 3, 4, 5, 6) |
| 2 | 🔴 Kritis | `GET /backup.sql` dapat mengunduh file ber-GB | `http_client.py`: wajib `HEAD` dulu cek `Content-Length`/`Content-Type`, lalu streaming `GET` dengan `Range: bytes=0-4095` + hard cap client-side `MAX_PROBE_BYTES=4096` + `aclose()`. | `src/utils/http_client.py` (Tahap 2 & 3) |
| 3 | 🔴 Kritis | Exact-Match Gate rapuh (JS/XHR tidak terbaca, tanpa normalisasi, tanpa cek semantik pasangan bank+rekening, narasi AI bebas) | Gate mengecek corpus gabungan (`raw_http` + `rendered_dom` + `xhr_json`), menerapkan normalisasi terkontrol (casefold, `html.unescape`, collapse whitespace, digit-only rekening/NMID), *proximity semantic check* bank+rekening ($\le 300$ char atau 1 JSON object), serta *fact-set grounding* narasi AI. | `src/utils/verifier.py`, `02_evidence_collector.py`, `03_deepseek_analyzer.py` (Tahap 2, 4, 5) |
| 4 | 🔴 Kritis | Desinkronisasi `evidence_page` saat tabel/JSON/WHOIS meluber | Pembatasan panjang blok (`truncate` terukur + overflow notice), CSS fixed page breaks, dan **PDF Validator** (`pypdf`) yang menolak build jika jumlah halaman $\ne 10$, ada halaman tanpa *text layer*, atau teks bukti item tidak ditemukan di `evidence_page` terkait. | `src/utils/pdf_validator.py`, `04_build_dossier.py` (Tahap 2 & 6) |
| 5 | 🔴 Kritis | Rate limiter `Semaphore(2)` + 2,5s menghasilkan ~48 RPM (> 30 RPM) & retry ikut membakar kuota | Ganti dengan **Global Async Token Bucket** lintas seluruh coroutine (`NETRA_MAX_RPM=24`). Setiap retry `429`/`5xx` wajib re-acquire token, mematuhi `Retry-After`, dan memakai exponential backoff + jitter. | `src/utils/rate_limiter.py` (Tahap 2 & 5) |
| 6 | 🔴 Kritis | Jam tidak konsisten antara taskbar Windows (`WITA +08:00`) dan banner/DB (`WIB +07:00`) | `time_utils.py`: seluruh timestamp pakai **ISO-8601 eksplisit dengan offset** (UTC + `APP_TIMEZONE` `WIB +07:00`) serta mencatat `HOST_TIMEZONE` (`Asia/Makassar`) pada metadata dossier. | `src/utils/time_utils.py` (Tahap 2, 4, 6) |
| 7 | 🔴 Kritis | Banner Pillow di luar SS berisiko ditolak handbook; `ImageGrab` full-screen bisa membocorkan tab/notifikasi pribadi | Default `SCREENSHOT_STRIP_BANNER=false` (simpan JPEG asli bersih; metadata URL + ISO timestamp + SHA-256 ditaruh di caption HTML dossier). Flagship memakai profil Chromium terisolasi (`FLAGSHIP_CHROME_PROFILE_DIR`) + capture **bounding box jendela browser saja** + pre-flight DND. | `02_evidence_collector.py` (Tahap 4) |
| 8 | 🟠 Tinggi | Sinyal klaster rawan false positive (*white-label* favicon/GA/GTM) & tidak memakai sinyal pembayaran | Tambahkan **Kelas Sinyal Pembayaran** (rekening bank, e-wallet, **NMID QRIS**) sebagai sinyal operator terkuat + `config/stoplist.json` statis + dynamic frequency cap (`MAX_SIGNAL_FREQ_RATIO=0.15`). | `config/stoplist.json`, `01_cluster_miner.py` (Tahap 1 & 3) |
| 9 | 🟠 Tinggi | Tidak ada deduplikasi antar klaster & aturan pemilihan `seed_domain` | Constraint DB `UNIQUE (domain)` pada `h303_cluster_domains` + Union-Find komponen terhubung sehingga klaster saling lepas (*disjoint*). `seed_domain` dipilih deterministik berdasarkan status aktif HTTP 200 + skor bukti terbanyak + ketersediaan `/deposit`. | `sql/001_init_h303.sql`, `01_cluster_miner.py` (Tahap 1 & 3) |
| 10 | 🟠 Tinggi | Tidak ada modul submit, antrean jeda 5 menit, dan pelacakan batas 5x update | Tambah `05_submit_manager.py`, guard cooldown `300s`, counter `update_count` (maks `5`), `portal_submission_id`, dan endpoint `/mark-submitted` & `/mark-updated` di FastAPI QA. | `05_submit_manager.py`, `src/web/app.py` (Tahap 1 & 7) |
| 11 | 🟠 Tinggi | Bukti basi sebelum submit (`found_at` > 24 jam atau domain keburu mati/berubah) | Cek umur bukti `MAX_EVIDENCE_AGE_HOURS=24` dan endpoint/aksi **live re-verify** (`POST /clusters/{seed}/reverify`) tepat sebelum submit. | `05_submit_manager.py`, `src/web/app.py` (Tahap 7) |
| 12 | 🟠 Tinggi | Dampak geografi/ISP Indonesia (Internet Positif) & *cloaking* IP/UA | Deteksi eksplisit sinkhole/blokir Komdigi di `http_client.py`, dukungan `HTTP_PROXY`/`HTTPS_PROXY`, pencatatan `vantage_point` & `User-Agent` di `claims.json` dan Halaman 10 dossier. | `src/utils/http_client.py`, `02_evidence_collector.py` (Tahap 2, 4, 6) |
| 13 | 🟠 Tinggi | Validasi `DEEP_*` mengandalkan LLM (rawan soft-404 lolos) | `deep_validator.py`: signature deterministik non-LLM (cek `APP_KEY=`, `[core]`, pola stacktrace Laravel, header SQL dump, `Index of /`, `//# sourceMappingURL=`, phpMyAdmin) + filter anti soft-404. | `src/utils/deep_validator.py` (Tahap 2 & 3) |
| 14 | 🟠 Tinggi | Ketergantungan manual tiket *abuse* pada jalur kritis 4 Flagship | Strategi **Flagship-First**: bangun & submit 4 flagship dengan paket `AUTO` + `SEMI` (tembus $\ge 20$ poin bahkan sebelum tiket dibalas jika perlu), kirim laporan *abuse* paralel sejak jam ke-2, lalu pakai fitur **update bukti** idempoten untuk melampirkan `ACT_TICKET` / `ACT_ACK` / `ACT_NXDOMAIN`. | Tahap 7 & Tahap 8 |
| 15 | 🟡 Inkonsistensi | `ADS_REDIRECT` ada di template hal. 7 tapi tidak di tabel Bagian 5 | Disatukan dalam `config/item_catalog.json` sebagai single source of truth seluruh `item_code`. | `config/item_catalog.json` (Tahap 1 & 6) |
| 16 | 🟡 Inkonsistensi | `DEEP_PMA`, `DEEP_SOURCEMAP`, `DEEP_DIRLIST` tidak punya path probe di Modul 1 & belum ada di hal. 8 | Ditambahkan path probe (`/phpmyadmin/`, `/pma/`, `/adminer.php`, ekstraksi `*.js.map` / `sourceMappingURL`, indeks direktori `/uploads/`, `/assets/`, `/backup/`) dan slot khusus di Halaman 8 `dossier.html`. | `01_cluster_miner.py`, `templates/dossier.html` (Tahap 3 & 6) |
| 17 | 🟡 Inkonsistensi | `PAY_QRIS` (NMID) butuh decoder QR tapi tidak ada di Tech Stack | Tambah `opencv-python-headless` (`cv2.QRCodeDetector` — aman di Windows tanpa `libzbar` DLL eksternal) + parser EMVCo TLV di `qris_decoder.py`. | `requirements.txt`, `src/utils/qris_decoder.py` (Tahap 0 & 2) |
| 18 | 🟡 Inkonsistensi | `dig` dan `whois` CLI tidak tersedia secara native di Windows | `osint_tools.py` memakai `curl.exe -sSI` bawaan Windows, menjalankan `dig`/`whois` jika terpasang di PATH, atau fallback transparan ke `dnspython` (`1.1.1.1`/`8.8.8.8`) + RDAP HTTP/`python-whois`, mencatat exact method/command yang benar-benar dijalankan. | `src/utils/osint_tools.py` (Tahap 2 & 4) |
| 19 | 🟡 Inkonsistensi | Normalisasi `eTLD+1` butuh `tldextract`/PSL tapi tidak ada di stack | Tambah `tldextract` ke `requirements.txt` dengan cache lokal `.cache/tldextract/` agar bebas panggilan jaringan berulang. | `requirements.txt`, `src/utils/http_client.py` (Tahap 0 & 2) |
| 20 | 🟡 Inkonsistensi | Aturan kuota di PRD ambigu (4 penuh vs 60 penuh, 20–40+ klaster) | Checklist verifikasi handbook wajib di Tahap 0 sebelum eksekusi massal + konfigurasi fleksibel di `config/scoring_rules.json` (default: 4 flagship cap 20, selebihnya $\times 0,5$). | `config/scoring_rules.json` (Tahap 0 & 1) |
| 21 | 🟡 Inkonsistensi | Skema `claims.json` & proses asinkron `urlscan.io` tidak dispesifikasikan | Kontrak `claims.json` didefinisikan ketat di `src/models/claims.py` (Pydantic v2). `urlscan_client.py` mengimplementasikan search-before-submit, `visibility="unlisted"`, polling asinkron berbatas waktu, dan kuota harian. | `src/models/claims.py`, `src/utils/urlscan_client.py` (Tahap 1 & 2) |
| 22 | 🟢 Operasional | Tidak ada checkpoint/resume & cache AI jika Netra down atau skrip crash | Tabel `h303_pipeline_runs` menyimpan status per klaster & stage + cache AI berbasis SHA-256 + mode fallback deterministik (`AI_FALLBACK_DETERMINISTIC=true`). | `sql/001_init_h303.sql`, `03_deepseek_analyzer.py` (Tahap 1 & 5) |
| 23 | 🟢 Operasional | Tidak ada *human spot-check* wajib untuk mode pabrik | Web Localhost QA mewajibkan centang *Human Spot-Check* (bebas captcha/blokir/PII) sebelum tombol **Download ZIP** atau **Mark Ready** aktif. | `src/web/app.py` (Tahap 7) |
| 24 | 🟢 Operasional | Tidak ada verifikasi ulang independen yang meniru agen juri | Tambah modul `06_independent_verifier.py` menggunakan klien bersih, DNS publik, dan `VERIFIER_USER_AGENT` berbeda untuk menguji ulang klaim `AUTO`. | `src/pipeline/06_independent_verifier.py` (Tahap 7) |
| 25 | 🟢 Operasional | Jadwal tanpa buffer & prioritas salah jika waktu mepet | Strategi **Flagship-First** di Tahap 8: kunci 4 klaster flagship lebih dulu sebelum menyalakan produksi massal mode pabrik. | Tahap 8 |

---

## 3. Tahap 0 — Persiapan Lingkungan, Validasi Aturan & Struktur Folder/File

### 3.1 Pre-Flight Checklist (10 Menit Pertama)
1. **Validasi Handbook v1.0:** Pastikan kembali aturan terbaru portal mengenai: (a) definisi screenshot yang sah (apakah browser headless tanpa banner diterima untuk mode non-flagship), (b) kuota klaster penuh (4 klaster pertama vs 60 submission), dan (c) skema field JSON portal. Simpan penyesuaian angka jika ada di `config/scoring_rules.json`.
2. **Cek Tooling OS Windows:**
   - Python `>= 3.11` (`python --version`).
   - `curl.exe --version` (bawaan Windows 10/11).
   - Cek apakah `dig` / `whois` tersedia; jika tidak, `osint_tools.py` otomatis memakai `dnspython` dan RDAP/WHOIS Python.
3. **Siapkan Lingkungan Screenshot Flagship:**
   - Aktifkan **Windows Focus Assist / Do Not Disturb** agar toast notifikasi tidak muncul saat mode Flagship.
   - Jangan gunakan browser utama Anda; pipeline akan memakai profil Chromium kosong di `.cache/flagship_profile`.

### 3.2 Struktur Folder dan File Target

```text
d:\PROJECT\brantas_judol_v2\
├── .env.example
├── .gitignore
├── README.md
├── agent.md
├── requirements.txt
├── config/
│   ├── item_catalog.json
│   ├── scoring_rules.json
│   └── stoplist.json
├── sql/
│   └── 001_init_h303.sql
├── src/
│   ├── __init__.py
│   ├── config.py
│   ├── db.py
│   ├── models/
│   │   ├── __init__.py
│   │   ├── claims.py
│   │   └── cluster.py
│   ├── utils/
│   │   ├── __init__.py
│   │   ├── deep_validator.py
│   │   ├── http_client.py
│   │   ├── osint_tools.py
│   │   ├── pdf_validator.py
│   │   ├── qris_decoder.py
│   │   ├── r2_storage.py
│   │   ├── rate_limiter.py
│   │   ├── redactor.py
│   │   ├── time_utils.py
│   │   ├── urlscan_client.py
│   │   └── verifier.py
│   ├── pipeline/
│   │   ├── __init__.py
│   │   ├── 01_cluster_miner.py
│   │   ├── 02_evidence_collector.py
│   │   ├── 03_deepseek_analyzer.py
│   │   ├── 04_build_dossier.py
│   │   ├── 05_submit_manager.py
│   │   └── 06_independent_verifier.py
│   └── web/
│       ├── __init__.py
│       ├── app.py
│       └── templates/
│           ├── detail.html
│           └── index.html
├── templates/
│   ├── dossier.css
│   └── dossier.html
├── tests/
│   ├── __init__.py
│   ├── conftest.py
│   ├── test_cluster_miner.py
│   ├── test_deep_and_qris.py
│   ├── test_models_and_db.py
│   ├── test_pdf_validator.py
│   ├── test_pipeline_e2e.py
│   ├── test_rate_limiter_and_verifier.py
│   ├── test_redactor_and_http.py
│   └── test_web_qa.py
├── evidence/                  # gitignored — artefak bukti lokal per seed_domain
└── .cache/                    # gitignored — cache tldextract & profil browser flagship
```

### 3.3 Langkah Eksekusi (PowerShell Windows)

Jalankan perintah berikut di `d:\PROJECT\brantas_judol_v2` untuk membuat seluruh struktur folder, file awal, virtual environment, dan dependensi:

```powershell
# 1. Buat seluruh direktori
$dirs = @(
    "config", "sql",
    "src/models", "src/utils", "src/pipeline", "src/web/templates",
    "templates", "tests", "evidence", ".cache/tldextract", ".cache/flagship_profile"
)
foreach ($d in $dirs) { New-Item -ItemType Directory -Force -Path $d | Out-Null }

# 2. Buat file kosong awal (paket & modul)
$files = @(
    ".gitignore", "requirements.txt", "README.md",
    "config/item_catalog.json", "config/scoring_rules.json", "config/stoplist.json",
    "sql/001_init_h303.sql",
    "src/__init__.py", "src/config.py", "src/db.py",
    "src/models/__init__.py", "src/models/claims.py", "src/models/cluster.py",
    "src/utils/__init__.py", "src/utils/deep_validator.py", "src/utils/http_client.py",
    "src/utils/osint_tools.py", "src/utils/pdf_validator.py", "src/utils/qris_decoder.py",
    "src/utils/r2_storage.py", "src/utils/rate_limiter.py", "src/utils/redactor.py",
    "src/utils/time_utils.py", "src/utils/urlscan_client.py", "src/utils/verifier.py",
    "src/pipeline/__init__.py", "src/pipeline/01_cluster_miner.py",
    "src/pipeline/02_evidence_collector.py", "src/pipeline/03_deepseek_analyzer.py",
    "src/pipeline/04_build_dossier.py", "src/pipeline/05_submit_manager.py",
    "src/pipeline/06_independent_verifier.py",
    "src/web/__init__.py", "src/web/app.py",
    "src/web/templates/index.html", "src/web/templates/detail.html",
    "templates/dossier.html", "templates/dossier.css",
    "tests/__init__.py", "tests/conftest.py", "tests/test_cluster_miner.py",
    "tests/test_deep_and_qris.py", "tests/test_models_and_db.py",
    "tests/test_pdf_validator.py", "tests/test_pipeline_e2e.py",
    "tests/test_rate_limiter_and_verifier.py", "tests/test_redactor_and_http.py",
    "tests/test_web_qa.py"
)
foreach ($f in $files) {
    if (-not (Test-Path $f)) { New-Item -ItemType File -Force -Path $f | Out-Null }
}

# 3. Buat virtual environment & aktifkan
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Isi `requirements.txt`:

```text
pydantic>=2.9,<3.0
pydantic-settings>=2.5,<3.0
psycopg[binary,pool]>=3.2,<4.0
httpx[http2,socks]>=0.27,<1.0
beautifulsoup4>=4.12,<5.0
lxml>=5.3,<6.0
mmh3>=5.0,<6.0
tldextract>=5.1,<6.0
dnspython>=2.6,<3.0
python-whois>=0.9,<1.0
playwright>=1.48,<2.0
Pillow>=10.4,<12.0
opencv-python-headless>=4.10,<5.0
numpy>=1.26,<3.0
pypdf>=5.0,<6.0
Jinja2>=3.1,<4.0
boto3>=1.35,<2.0
openai>=1.52,<2.0
fastapi>=0.115,<1.0
uvicorn[standard]>=0.32,<1.0
python-multipart>=0.0.12,<1.0
pytest>=8.3,<9.0
pytest-asyncio>=0.24,<1.0
respx>=0.21,<1.0
```

Isi `.gitignore` minimal:

```gitignore
.env
.venv/
__pycache__/
*.pyc
evidence/
.cache/
*.pdf
*.zip
.pytest_cache/
```

Instalasi dependensi dan browser Playwright:

```powershell
pip install -r requirements.txt
playwright install chromium
```

### 3.4 Testing Tahap 0
```powershell
python -c "import playwright, cv2, tldextract, mmh3, pypdf, psycopg_pool, fastapi; print('ENV OK')"
curl.exe --version
```

---

## 4. Tahap 1 — Konfigurasi, Skema Database Neon & Kontrak Data

### 4.1 Konfigurasi `.env`, `src/config.py`, dan `src/db.py`
1. Salin `.env.example` menjadi `.env`:
   ```powershell
   Copy-Item .env.example .env
   ```
2. **`src/config.py`**: Gunakan `pydantic_settings.BaseSettings` untuk memuat seluruh variabel `.env` secara *strongly-typed* (validasi `NETRA_MAX_RPM <= 25`, `MAX_PROBE_BYTES <= 16384`, `EXPECTED_PDF_PAGES == 10`).
3. **`src/db.py`**: Gunakan `psycopg_pool.AsyncConnectionPool` ke `DATABASE_URL` (pooled endpoint) untuk worker/FastAPI dan sediakan helper eksekusi migrasi pada `DATABASE_DIRECT_URL`. Pastikan ada fungsi `fetch_ready_domains()` yang hanya menjalankan `SELECT` pada tabel `urls` (**100% Read-Only** terhadap tabel lama).

### 4.2 File Konfigurasi JSON (`config/`)
1. **`config/item_catalog.json`** (Single Source of Truth seluruh `item_code` Lampiran A):
   - A.1: `EVID_BASIC` (1, `AUTO`), `EVID_ACTIVE` (1, `AUTO`), `EVID_KEYWORD` (1, `AUTO`), `EVID_FINGERPRINT` (1, `AUTO`), `LINK_ALT` (2, `AUTO`).
   - A.2: `KLASTER_SIG2` (2, `AUTO`), `KLASTER_3` (3, `AUTO`), `KLASTER_10` (3, `AUTO`), `KLASTER_DOSSIER` (3, `SEMI`).
   - A.3: `DEEP_DIRLIST` (2, `AUTO`), `DEEP_SOURCEMAP` (2, `AUTO`), `DEEP_GIT` (3, `AUTO`), `DEEP_LOG` (3, `AUTO`), `DEEP_ENV` (3, `AUTO`), `DEEP_SQL` (3, `SEMI`), `DEEP_PMA` (3, `SEMI`).
   - A.4: `LEGAL_CLAIM` (2, `AUTO`), `LEGAL_INCONSISTENT` (3, `SEMI`), `ADS_NETWORK` (3, `AUTO`), `ADS_AUDIT` (3, `SEMI`), `ADS_STORE` (3, `SEMI`), `ADS_REDIRECT` (3, `SEMI`), `PAY_BANK` (4, `AUTO`), `PAY_EWALLET` (4, `AUTO`), `PAY_QRIS` (4, `AUTO`), `PAY_VA` (4, `AUTO`), `PAY_MAP` (4, `SEMI`).
   - A.5: `ACT_TICKET` (3, `SEMI`), `ACT_ADUAN` (3, `SEMI`), `ACT_ACK` (4, `SEMI`), `ACT_NXDOMAIN` (5, `AUTO`), `ACT_BLOCK` (5, `AUTO`), `ACT_MULTIRAIL` (5, `SEMI`).
2. **`config/stoplist.json`**:
   - `shared_ns_suffixes`: `cloudflare.com`, `ns.cloudflare.com`, `domaincontrol.com`, `registrar-servers.com`, dll.
   - `shared_asn_names`: Cloudflare, Fastly, Akamai, AWS CloudFront.
   - `shared_favicon_mmh3`: daftar hash favicon bawaan template *white-label* (Nexus, MPO, Pay4D, IDNPlay, WordPress default, Cloudflare icon).
   - `shared_tracker_ids`: ID pelacak dummy/placeholder (mis. `G-XXXXXXXXXX`, `GTM-XXXXXXX`) atau ID vendor template bersama.
   - `shared_san_patterns`: sertifikat wildcard multi-tenant (`*.pages.dev`, `*.netlify.app`, `sni.cloudflaressl.com`).
3. **`config/scoring_rules.json`**:
   - `cluster_cap_points`: `20`
   - `full_point_cluster_limit`: `4`
   - `overflow_multiplier`: `0.5`
   - `require_min_auto_items`: `1`
   - `submit_cooldown_seconds`: `300`
   - `max_updates_per_submission`: `5`

### 4.3 Migrasi Database Neon (`sql/001_init_h303.sql`)

Jalankan SQL ini terhadap `DATABASE_DIRECT_URL` (hanya menambah tabel `h303_*`, **tidak menyentuh** skema tabel `urls`):

```sql
-- 1. Tabel klaster operator
CREATE TABLE IF NOT EXISTS h303_clusters (
    id SERIAL PRIMARY KEY,
    seed_domain TEXT UNIQUE NOT NULL,
    tier TEXT NOT NULL DEFAULT 'FACTORY', -- FLAGSHIP | FACTORY
    domain_count INT NOT NULL DEFAULT 1,
    signal_classes TEXT[] NOT NULL DEFAULT '{}',
    unique_signals JSONB NOT NULL DEFAULT '[]'::jsonb,
    passive_exposures JSONB NOT NULL DEFAULT '{}'::jsonb,
    estimated_score REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'DISCOVERED', -- DISCOVERED, COLLECTED, ANALYZED, BUILT, READY_QA, SUBMITTED
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Anggota domain klaster (UNIQUE(domain) mencegah 1 domain masuk 2 klaster / anti-farming)
CREATE TABLE IF NOT EXISTS h303_cluster_domains (
    id SERIAL PRIMARY KEY,
    cluster_id INT NOT NULL REFERENCES h303_clusters(id) ON DELETE CASCADE,
    domain TEXT UNIQUE NOT NULL,
    source_url_id BIGINT,
    http_status INT,
    favicon_mmh3 TEXT,
    tracker_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    san_domains JSONB NOT NULL DEFAULT '[]'::jsonb,
    payment_fingerprints JSONB NOT NULL DEFAULT '[]'::jsonb, -- rekening, ewallet, NMID QRIS
    ns_records JSONB NOT NULL DEFAULT '[]'::jsonb,
    ip_address TEXT,
    asn TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Status submission, R2 artifact keys & guard antrean/update
CREATE TABLE IF NOT EXISTS h303_submissions (
    id SERIAL PRIMARY KEY,
    cluster_id INT UNIQUE NOT NULL REFERENCES h303_clusters(id) ON DELETE CASCADE,
    submission_code TEXT UNIQUE NOT NULL,
    seed_domain TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'FACTORY',
    category_claim TEXT NOT NULL DEFAULT 'judol',
    claims_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    ticket_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    human_qa_passed BOOLEAN NOT NULL DEFAULT FALSE,
    human_qa_notes TEXT,
    r2_pdf_key TEXT,
    r2_raw_prefix TEXT,
    local_dir TEXT,
    status TEXT NOT NULL DEFAULT 'DRAFT', -- DRAFT, READY_QA, QUEUED, SUBMITTED, FAILED
    portal_submission_id TEXT,
    update_count INT NOT NULL DEFAULT 0,
    max_updates INT NOT NULL DEFAULT 5,
    found_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_verified_at TIMESTAMPTZ,
    submitted_at TIMESTAMPTZ,
    next_eligible_submit_at TIMESTAMPTZ,
    last_error TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Checkpoint & resume state per klaster dan stage pipeline
CREATE TABLE IF NOT EXISTS h303_pipeline_runs (
    id SERIAL PRIMARY KEY,
    cluster_id INT REFERENCES h303_clusters(id) ON DELETE CASCADE,
    seed_domain TEXT NOT NULL,
    stage TEXT NOT NULL, -- MINE, COLLECT, ANALYZE, BUILD, VERIFY, SUBMIT
    status TEXT NOT NULL DEFAULT 'PENDING', -- PENDING, RUNNING, DONE, FAILED
    attempt_count INT NOT NULL DEFAULT 0,
    input_hash TEXT,
    error_message TEXT,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    UNIQUE (seed_domain, stage)
);

CREATE INDEX IF NOT EXISTS idx_h303_clusters_status_score
    ON h303_clusters (status, tier, estimated_score DESC);
CREATE INDEX IF NOT EXISTS idx_h303_submissions_status
    ON h303_submissions (status, tier);
```

### 4.4 Kontrak Data `claims.json` (`src/models/claims.py`)
Definisikan model Pydantic v2 ketat:
- `ClaimItem`: `item_code` (validasi terhadap `config/item_catalog.json`), `claim_class` (`AUTO` | `SEMI` | `JURI`), `points` (`int`), `enabled` (`bool`), `evidence_page` (`int`, `1..10`), `evidence_excerpt` (`str`, sudah ter-redaksi, maks 300 karakter), `source_url` (`str`), `repro_command` (`str`), `response_sha256` (`str`), `verified_by_gate` (`bool`), `ref_id` (`Optional[str]` untuk `ACT_TICKET`/`ACT_ADUAN`/`ACT_ACK`).
- `ClaimsDocument`: `schema_version` (`"1.0"`), `submission_code`, `seed_domain` (validasi lowercase, tanpa `www`/path/port), `category_claim`, `found_at` (ISO-8601 dengan offset), `vantage_point`, `user_agent`, `ai_used` (`dict`: `provider`, `base_url`, `model`, `prompt_count`, `zero_data_retention`), `cluster_domains` (`list[str]`), `signal_classes` (`list[str]`), `estimated_points_raw`, `estimated_points_capped`, `items` (`list[ClaimItem]`).

### 4.5 Testing Tahap 1
1. Jalankan migrasi SQL di Neon (menggunakan `psql` atau skrip Python runner `DATABASE_DIRECT_URL`) dan pastikan dijalankan ulang (*idempotent*) tidak error.
2. Buat dan jalankan `tests/test_models_and_db.py`:
   - Validasi `ClaimsDocument` menolak `seed_domain` berhuruf kapital, ber-`www.`, ber-port, atau `item_code` yang tidak ada di `item_catalog.json`.
   - Validasi `estimated_points_capped` tidak pernah melebihi `20` dan minimal ada 1 item `AUTO` aktif sebelum ekspor final.
   - Uji koneksi read-only `SELECT` ke tabel `urls` (batasi `LIMIT 5`) dan insert/rollback ke `h303_clusters`.
   ```powershell
   pytest tests/test_models_and_db.py -v
   ```

---

## 5. Tahap 2 — Coding Utilitas Inti & Lapisan Pengaman (Menutup Semua Celah Kritis)

Bangun seluruh file di `src/utils/` sebelum menyentuh pipeline utama:

1. **`src/utils/time_utils.py`**:
   - `now_wib_iso()` $\rightarrow$ ISO-8601 `YYYY-MM-DDTHH:MM:SS+07:00`.
   - `now_utc_iso()` $\rightarrow$ ISO-8601 `YYYY-MM-DDTHH:MM:SS+00:00`.
   - `get_clock_context()` $\rightarrow$ mengembalikan dictionary `{ "wib": ..., "utc": ..., "host_tz": settings.HOST_TIMEZONE, "host_local": ... }` agar tidak pernah terjadi selisih tersembunyi antara WITA (`+08:00`) dan WIB (`+07:00`).
2. **`src/utils/redactor.py`** *(Menutup Celah #1)*:
   - `redact_text(text: str) -> tuple[str, list[str]]`:
     - Masking key-value `.env` & config (`APP_KEY`, `DB_PASSWORD`, `DB_USERNAME`, `AWS_SECRET`, `SECRET_KEY`, `TOKEN`, `API_KEY`, `PASSWORD`, `PASS`, `PRIVATE_KEY`) menjadi `<KEY>=REDACTED_SHA256:<8_hex>` (nilai asli tidak pernah disimpan ke JSON/PDF, tapi hash pendek tetap membuktikan keberadaan secret).
     - Masking PII korban pada log/SQL dump: NIK 16-digit (`\b\d{16}\b`), nomor HP Indonesia (`(\+62|62|0)8\d{8,12}`), dan email personal (`[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+`) kecuali jika email tersebut adalah email kontak/abuse operator publik pada domain target.
   - `redact_image_regions(img_path, sensitive_boxes)` atau render preview HTML ter-redaksi untuk `ss_05_deep.jpg` (sehingga screenshot `/.env` atau `laravel.log` tidak menampilkan nilai password mentah).
3. **`src/utils/http_client.py`** *(Menutup Celah #2, #12, #19)*:
   - `extract_etld_plus_one(url_or_host: str) -> str`: gunakan `tldextract.TLDExtract(cache_dir=settings.TLDEXTRACT_CACHE_DIR)` untuk menormalisasi domain ke `eTLD+1` huruf kecil tanpa `www.`.
   - `detect_block_or_captcha(status: int, title: str, body: str, final_url: str) -> Optional[str]`: mendeteksi blokir ISP Indonesia (`internetpositif`, `trustpositif`, `mercusuar`, `komdigi`, `kominfo`, IP sinkhole) dan tantangan bot (`Just a moment`, `Attention Required`, `Cloudflare Ray ID`, `Access denied`, `hCaptcha`, `reCAPTCHA`).
   - `safe_probe_range(client, url, max_bytes=4096)`:
     1. Kirim `HEAD` dengan timeout; jika `Content-Length > 10_000_000` dan `Content-Type` biner (`application/zip`, `octet-stream`), catat metadata ukuran dari `HEAD` tanpa mengunduh isi penuh.
     2. Kirim streaming `GET` dengan header `Range: bytes=0-{max_bytes-1}`.
     3. Baca chunk sampai total byte mencapai `max_bytes`, lalu langsung panggil `await response.aclose()` (mencegah server yang mengabaikan header `Range` membanjiri disk/RAM pada `/backup.sql`).
   - Selalu kembalikan `vantage_point`, `user_agent`, `final_url`, `redirect_chain`, `status_code`, `response_sha256`, dan `block_reason`.
4. **`src/utils/deep_validator.py`** *(Menutup Celah #13 & #16)*:
   - Validasi **deterministik non-LLM** untuk semua kategori `DEEP_*` sekaligus menolak *soft-404* HTML:
     - `DEEP_ENV`: wajib ada minimal 2 pasangan `^[A-Z0-9_]{3,}=` (seperti `APP_KEY=`, `DB_HOST=`, `DB_DATABASE=`) dan bukan HTML `<!DOCTYPE`.
     - `DEEP_GIT`: `/config` wajib memuat `[core]` & `repositoryformatversion`; `/HEAD` wajib diawali `ref: refs/heads/`.
     - `DEEP_LOG`: pola timestamp log Laravel/framework `\[\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}\].*(ERROR|CRITICAL|Exception|Stack trace)`.
     - `DEEP_SQL`: header `-- MySQL dump` / `CREATE TABLE` / `INSERT INTO` (validasi langsung pada 4 KB pertama hasil `safe_probe_range`).
     - `DEEP_DIRLIST`: status 200 dengan `<title>Index of /` atau heading `Directory listing for /`.
     - `DEEP_SOURCEMAP`: `Content-Type` JSON atau teks diawali `{"version":3` dengan kunci `"sources"` & `"mappings"`.
     - `DEEP_PMA`: halaman `/phpmyadmin/` atau `/pma/` dengan elemen form `pma_username` / string `phpMyAdmin` pada `<title>`.
5. **`src/utils/qris_decoder.py`** *(Menutup Celah #17)*:
   - `decode_qris_image(image_bytes: bytes) -> Optional[dict]`: decode gambar QR menggunakan `cv2.QRCodeDetector().detectAndDecode()`.
   - `parse_emvco_tlv(payload: str) -> dict`: parsing standar QRIS Indonesia (Tag `00` payload format, Tag `26`-`45` berisi sub-tag `01` Global Merchant ID / NMID `ID...`, Tag `52` MCC, Tag `58` Country `ID`, Tag `59` Merchant Name, Tag `60` Merchant City, Tag `63` CRC16). Kembalikan `nmid`, `merchant_name`, `merchant_city`, dan `raw_crc_valid`.
6. **`src/utils/osint_tools.py`** *(Menutup Celah #18)*:
   - `run_curl_head(url: str)`: jalankan `curl.exe -sSIL --max-time 10 <url>` dan simpan exact command + output mentah.
   - `run_dns_lookup(domain: str)`: jika `dig` tersedia di PATH, jalankan `dig +short A` & `NS`; jika tidak tersedia di Windows, gunakan `dnspython` ke resolver `DNS_RESOLVERS` (`1.1.1.1`, `8.8.8.8`) dan catat `method="dnspython@1.1.1.1"`.
   - `run_whois_lookup(domain: str)`: jika `whois` tersedia, jalankan CLI; jika tidak, lakukan query RDAP HTTPS (`https://rdap.org/domain/<domain>`) dengan fallback `python-whois`, mencatat exact URL/method & output mentah.
7. **`src/utils/rate_limiter.py`** *(Menutup Celah #5)*:
   - `GlobalTokenBucket(rpm: int = 24)`: satu instance global untuk seluruh aplikasi.
   - Menggunakan `asyncio.Lock` dan perhitungan interval $\frac{60}{\text{rpm}}$ detik (`2.5s` per token global, menghasilkan **maksimal 24 RPM total**, bukan per worker).
   - Wrapper `call_with_rate_limit()`: setiap percobaan ulang akibat HTTP `429` atau `5xx` wajib `await bucket.acquire()` ulang, menghormati header `Retry-After`, dan menambahkan exponential backoff + jitter.
8. **`src/utils/urlscan_client.py`** *(Menutup Celah #21)*:
   - `search_existing(domain)` terlebih dahulu agar menghemat kuota.
   - Jika belum ada atau sudah terlalu lama, kirim `POST /api/v1/scan/` dengan `visibility="unlisted"` (sesuai `URLSCAN_VISIBILITY`), patuhi batas `URLSCAN_MAX_DAILY`, lalu polling `GET /api/v1/result/<uuid>/` hingga 45 detik. Jika timeout/kuota habis, kembalikan status `PENDING_ASYNC` tanpa menggagalkan pipeline.
9. **`src/utils/verifier.py`** *(Menutup Celah #3)*:
   - `build_verification_corpus(raw_http, rendered_dom, xhr_json_list)` $\rightarrow$ menggabungkan teks mentah, DOM ter-render Playwright, dan respons XHR/Fetch yang sudah di-redaksi.
   - `normalize_for_match(s: str)` $\rightarrow$ `html.unescape`, lowercase, collapse whitespace.
   - `digits_only(s: str)` $\rightarrow$ hanya angka untuk verifikasi rekening bank / e-wallet / NMID.
   - `verify_payment_pair(corpus, bank_or_provider, account_number)`: wajib menemukan **pasangan** nama penyedia/bank dan nomor rekening dalam satu objek JSON XHR yang sama atau dalam radius jarak teks $\le 300$ karakter (mencegah salah tempel rekening ke bank lain).
   - `verify_claim_items(items, corpus, ai_narrative)`: membuang klaim/entitas yang gagal exact-match atau proximity check, serta memverifikasi bahwa setiap angka/domain/rekening yang disebut dalam narasi AI terdapat pada *fact-set* terverifikasi.
10. **`src/utils/pdf_validator.py`** *(Menutup Celah #4)*:
    - `validate_dossier_pdf(pdf_path, claims: ClaimsDocument) -> ValidationResult`:
      1. Cek ukuran file $\le \text{MAX\_PDF\_MB}$ (25 MB).
      2. Baca dengan `pypdf.PdfReader`: cek `len(reader.pages) == EXPECTED_PDF_PAGES` (10 halaman tepat).
      3. Pastikan setiap halaman `1..10` memiliki *text layer* non-kosong (`len(text.strip()) > 30`).
      4. Untuk setiap item aktif di `claims.items`, pastikan `evidence_excerpt` (minimal token kunci/anchor setelah normalisasi whitespace) **benar-benar muncul** di teks halaman `item.evidence_page`.
      5. Pastikan tidak ada pola secret mentah (`APP_KEY=base64:...` tanpa `REDACTED_SHA256`) di seluruh teks PDF.
11. **`src/utils/r2_storage.py`**:
    - Klien `boto3.client("s3", endpoint_url=f"https://{R2_ACCOUNT_ID}.r2.cloudflarestorage.com")` untuk bucket **Private**.
    - Fungsi `upload_cluster_artifacts(seed_domain, local_dir)` dan `generate_presigned_zip_url(key, expires_in=900)`.

### 5.1 Testing Tahap 2
Buat dan jalankan unit test per komponen tanpa menyentuh target eksternal:
```powershell
pytest tests/test_redactor_and_http.py tests/test_deep_and_qris.py tests/test_rate_limiter_and_verifier.py tests/test_pdf_validator.py -v
```
Skenario wajib yang harus diuji:
- `test_redactor_and_http.py`: simulasi server `respx` mengirim body 10 MB untuk `/backup.sql` harus berhenti di `4096` bytes; `APP_KEY=base64:secret123` dan NIK 16-digit harus ter-redaksi.
- `test_deep_and_qris.py`: halaman HTML 200 bertuliskan *"Halaman tidak ditemukan"* pada `/.env` harus ditolak `deep_validator`; payload QRIS EMVCo valid mengekstrak NMID `ID...` dan Merchant Name.
- `test_rate_limiter_and_verifier.py`: 5 coroutine paralel melalui `GlobalTokenBucket(24)` tidak boleh melampaui laju 24 RPM; pasangan bank `"BCA"` dan `"1234567890"` yang terpaut > 1000 karakter harus gagal semantic proximity check.
- `test_pdf_validator.py`: PDF dummy 11 halaman atau PDF dengan teks bukti di halaman 8 padahal `evidence_page=7` harus gagal validasi.

---

## 6. Tahap 3 — Coding Modul 1: `01_cluster_miner.py` (Penambang Klaster & Passive Scanner)

### 6.1 Alur Kerja
1. **Ambil Bahan Baku (Read-Only):** Query tabel `urls` dengan `status = 'READY_TO_SUBMIT' AND targets_indonesia IS TRUE AND root_domain IS NOT NULL`, normalisasi via `extract_etld_plus_one`, deduplikasi ke daftar domain unik.
2. **Ekstraksi 4 Kelas Sinyal Independen (Async Batched):**
   - **Cek Hidup & Anti-Blokir:** Hanya proses domain dengan HTTP 200 yang lolos `detect_block_or_captcha`.
   - **Kelas 1 — Konten & Pelacak:** `favicon_mmh3`, `G-*`, `GTM-*`, `ca-pub-*`, `fbq('init', ...)`, tautan internal `/link-alternatif` (ekstrak daftar domain mirror yang dirujuk silang), serta tautan `<script src="...js">` untuk deteksi potensi `DEEP_SOURCEMAP`.
   - **Kelas 2 — Sertifikat TLS / SAN:** Ambil daftar SAN koneksi TLS port 443; buang entri wildcard CDN/multi-tenant menggunakan `stoplist.json`.
   - **Kelas 3 — Sinyal Pembayaran Publik (Baru — Menutup Celah #8):** Scan ringan halaman utama dan `/deposit` (jika terbuka tanpa login) untuk mengekstrak nomor rekening/e-wallet publik atau QRIS NMID sebagai sinyal operator terkuat.
   - **Kelas 4 — Infrastruktur (Pendukung):** `A` record, `NS` pair, ASN.
3. **Penyaringan Stoplist & Dynamic Frequency Cap:**
   - Buang seluruh sinyal yang ada di `config/stoplist.json`.
   - Hitung frekuensi kemunculan tiap sinyal di seluruh dataset; sinyal yang muncul di `> MAX_SIGNAL_FREQ_RATIO` (15%) domain otomatis dianggap template/CDN bersama dan diabaikan dari pembentukan edge klaster.
4. **Pembentukan Klaster Disjoint (Union-Find):**
   - Hubungkan dua domain hanya jika berbagi **minimal 1 sinyal unik operator non-stoplist** (Tracker ID, SAN unik, NMID/rekening, atau mirror link timbal-balik) DAN gabungan sinyal klaster mencakup $\ge 2$ **kelas sinyal independen**.
   - Saring klaster dengan `domain_count >= MIN_CLUSTER_DOMAINS` (3).
   - Karena memakai Union-Find dan `UNIQUE (domain)` di database, tidak mungkin satu domain masuk ke dua klaster berbeda.
5. **Pemilihan `seed_domain` Deterministik:**
   - Pilih domain dalam klaster dengan skor tertinggi berdasarkan bobot: aktif HTTP 200 tanpa captcha (+10), memiliki halaman `/deposit` terbuka (+5), memiliki temuan `DEEP_*` tervalidasi (+5), memiliki halaman `/link-alternatif` (+3), serta `ai_confidence` tertinggi dari tabel `urls`.
6. **Passive Exposure Probing (`DEEP_*`) pada `seed_domain`:**
   - Jalankan `safe_probe_range` (`HEAD` + `Range 0-4095`) untuk path: `/.env`, `/.git/config`, `/.git/HEAD`, `/storage/logs/laravel.log`, `/backup.sql`, `/phpmyadmin/`, `/pma/`, `/uploads/`, `/assets/`, `/sitemap.xml`, `/robots.txt`, `/link-alternatif`, `/deposit`, `/rtp`, serta URL `*.js.map` / `sourceMappingURL` yang ditemukan di HTML.
   - Validasi setiap temuan dengan `deep_validator.py` dan langsung jalankan `redactor.py` sebelum menyimpan ringkasan temuan ke `h303_clusters.passive_exposures`.
7. **Ranking & Simpan Checkpoint:** Urutkan klaster terbaik (4 teratas ditandai `tier='FLAGSHIP'`, sisanya `'FACTORY'`), simpan ke `h303_clusters`, `h303_cluster_domains`, dan `h303_pipeline_runs` (`stage='MINE', status='DONE'`).

### 6.2 Testing Tahap 3
```powershell
pytest tests/test_cluster_miner.py -v
python -m src.pipeline.01_cluster_miner --limit 100 --dry-run
```
Verifikasi bahwa:
- Dua domain Nexus dengan `favicon_mmh3` yang ada di `stoplist.json` dan `NS` Cloudflare **tidak** digabung jika tidak punya sinyal operator unik.
- Dua domain dengan **NMID QRIS sama** dan **SAN sama** tergabung menjadi 1 klaster dengan 2 kelas sinyal.
- Database hasil `--limit 100` tidak memiliki domain duplikat antar klaster.

---

## 7. Tahap 4 — Coding Modul 2: `02_evidence_collector.py` (Pengumpul Bukti, XHR & Screenshot)

### 7.1 Spesifikasi Teknis
- **Input:** `--seed <domain>` atau `--tier FLAGSHIP` / `--tier FACTORY` (skip klaster yang `stage='COLLECT'` sudah `DONE` kecuali `--force`).
- **Direktori Output:** `evidence/<seed_domain>/raw/` berisi:
  - `ss_01_home.jpg`, `ss_02_linkalt.jpg`, `ss_03_deposit.jpg`, `ss_05_deep.jpg` (jika ada temuan `DEEP_*`).
  - `http_osint_dump.json` (berisi metadata timestamp `time_utils.get_clock_context()`, `vantage_point`, `user_agent`, `raw_http` tiap endpoint, `rendered_dom` ter-bersihkan, array `xhr_json`, hasil decode `qris_results`, output `osint_tools`, dan hasil `urlscan_client`).
  - `meta.json` (hash SHA-256 setiap file SS & raw dump + URL aktual yang ditangkap).
- **Aturan Mode Flagship vs Mode Pabrik (Menutup Celah #7):**
  - **Mode Flagship (`tier=FLAGSHIP`):** Luncurkan Playwright `headless=False` menggunakan `launch_persistent_context(user_data_dir=settings.FLAGSHIP_CHROME_PROFILE_DIR)` yang bersih. Ambil screenshot **bounding box jendela browser saja** (mengambil koordinat jendela Chrome via Playwright/win32 atau `page.screenshot` + window frame browser terisolasi), bukan seluruh monitor, sehingga tab pribadi/taskbar sensitif tidak pernah ikut tertangkap.
  - **Mode Pabrik (`tier=FACTORY`):** Playwright `headless=True` viewport `1440x900`, simpan JPEG `quality=82` murni tanpa menempel banner piksel tambahan (`SCREENSHOT_STRIP_BANNER=false`). Seluruh metadata URL + timestamp ISO-8601 + SHA-256 dicantumkan di caption HTML dossier.
- **Intercept XHR & Decode QRIS (Menutup Celah #3 & #17):**
  - Daftarkan listener `page.on("response", ...)` untuk menangkap semua respons JSON/XHR saat membuka halaman utama dan `/deposit`.
  - Ambil gambar/elemen QR dari `/deposit` (jika ada) dan jalankan `qris_decoder.py` untuk mendapatkan NMID.
- **Validasi Anti-Gagal Sebelum Simpan SS:**
  - Setiap halaman dicek oleh `detect_block_or_captcha()`. Jika terblokir ISP Indonesia atau kena Cloudflare Turnstile/captcha, log status `BLOCKED_OR_CAPTCHA` dan jangan simpan SS captcha sebagai bukti utama.
- **Redaksi `ss_05_deep.jpg` & Raw Dump (Menutup Celah #1):**
  - Untuk temuan `DEEP_*` sensitif (`/.env`, `laravel.log`, `backup.sql`), render preview HTML lokal dari teks yang **sudah melalui `redactor.py`** lalu ambil screenshot `ss_05_deep.jpg` (atau simpan preview ter-redaksi), dan pastikan `http_osint_dump.json` tidak pernah menyimpan nilai secret/PII mentah.

### 7.2 Testing Tahap 4
Jalankan pada 1 klaster kandidat teratas dan periksa hasilnya:
```powershell
python -m src.pipeline.02_evidence_collector --seed <contoh_seed_domain> --tier FLAGSHIP
```
Verifikasi manual cepat:
- Semua `ss_*.jpg` valid JPEG, tidak menampilkan *"Just a moment"* atau *"Internet Positif"*.
- `http_osint_dump.json` berisi blok `xhr_json`, `osint.curl`, `osint.dns`, `osint.whois`, `urlscan`, dan **nol** secret mentah (`APP_KEY=...` sudah menjadi `REDACTED_SHA256:...`).

---

## 8. Tahap 5 — Coding Modul 3: `03_deepseek_analyzer.py` (Ekstraktor AI, Cache & Verification Gate)

### 8.1 Alur Kerja
1. **Cek Cache Input (`AI_CACHE_ENABLED=true`):** Hitung SHA-256 dari payload bukti (`http_osint_dump.json` ter-redaksi). Jika `evidence/<seed>/cache/ai_result_<sha>.json` sudah ada, langsung muat tanpa membakar kuota API Netra.
2. **Pemanggilan Netra API via Global Token Bucket:**
   - Gunakan SDK `openai.AsyncOpenAI(api_key=settings.NETRA_API_KEY, base_url=settings.NETRA_BASE_URL)` model `deepseek/deepseek-v4.1-flash:uncensored`.
   - Seluruh panggilan wajib melewati `GlobalTokenBucket(settings.NETRA_MAX_RPM)` (`<= 24 RPM`).
   - **Prompt 1 (Ekstraksi & Narasi Terpadu):** Minta output JSON ketat berisi daftar item temuan (`PAY_BANK`, `PAY_EWALLET`, `PAY_QRIS`, `PAY_VA`, `LEGAL_CLAIM`, `LEGAL_INCONSISTENT`, `ADS_NETWORK`, `ADS_AUDIT`, `ADS_STORE`, `ADS_REDIRECT`), kata kunci judol, dan ringkasan eksekutif klaster berbasis fakta input.
   - **Prompt 2 (Auto-Drafter Abuse):** Hasilkan 2 bagian di `abuse_draft.txt`: draf email Bahasa Inggris (Registrar / Hosting / Cloudflare Abuse) + draf Bahasa Indonesia (Aduan Konten Komdigi), lengkap dengan bukti OSINT & timestamp ISO-8601.
3. **Fallback Deterministik (`AI_FALLBACK_DETERMINISTIC=true`):**
   - Jika Netra API mengalami gangguan berkepanjangan (`5xx`/timeout berulang), ekstrak klaim dasar (`EVID_*`, `LINK_ALT`, `KLASTER_*`, `DEEP_*` tervalidasi, `PAY_QRIS` dari `qris_decoder`, `ADS_NETWORK` dari tracker ID) secara deterministik menggunakan parser Python agar produksi tetap berjalan.
4. **Exact-Match Verification Gate & Redaksi Final (`verifier.py`):**
   - Bangun corpus verifikasi dari `raw_http` + `rendered_dom` + `xhr_json`.
   - Saring setiap item hasil AI: jika nomor rekening/e-wallet/NMID/tracker/keyword tidak lolos exact-match atau semantic proximity check ($\le 300$ char dengan nama bank/provider), **buang otomatis** dan catat ke log `dropped_unverified_claims`.
   - Jalankan `redactor.py` sekali lagi pada seluruh teks `evidence_excerpt` & narasi ringkasan.
5. **Output:** Simpan `evidence/<seed>/analysis.json`, `evidence/<seed>/claims.json` (lolos validasi `ClaimsDocument` Pydantic), dan `evidence/<seed>/abuse_draft.txt`. Update `h303_submissions` (`status='DRAFT'`) dan `h303_pipeline_runs` (`stage='ANALYZE', status='DONE'`).

### 8.2 Testing Tahap 5
```powershell
pytest tests/test_rate_limiter_and_verifier.py -v
python -m src.pipeline.03_deepseek_analyzer --seed <contoh_seed_domain>
```
Uji wajib:
- Mock respons AI dengan nomor rekening fiktif (`9999999999`) $\rightarrow$ wajib ditolak oleh Gate dan tidak masuk ke `claims.json`.
- Jalankan ulang `--seed <contoh_seed_domain>` $\rightarrow$ harus cache hit (0 API call ke Netra).
- Matikan sementara `NETRA_API_KEY` dalam mode test $\rightarrow$ fallback deterministik tetap menghasilkan `claims.json` valid minimal item `AUTO`.

---

## 9. Tahap 6 — Coding Modul 4: `04_build_dossier.py` (Generator PDF 10 Halaman, Validator & R2 Sync)

### 9.1 Template 10 Halaman Tetap (`templates/dossier.html` & `dossier.css`)
Gunakan CSS `@page { size: A4; margin: 14mm; }` dan `.page-section { break-before: page; page-break-inside: avoid; }` dengan pemetaan halaman **tetap 1 s.d. 10** yang identik dengan `evidence_page` pada `claims.json`:
- **Hal. 1:** Sampul Ringkasan Eksekutif, `submission_code`, `seed_domain`, `tier`, `found_at` (ISO-8601 WIB & UTC), rekap poin ter-cap 20.
- **Hal. 2:** Isi terstruktur `claims.json` (dengan batas karakter aman agar tidak pernah meluber ke halaman 3).
- **Hal. 3:** Bukti Dasar & Halaman Utama (`ss_01_home.jpg`, `ss_02_linkalt.jpg`, metadata URL + ISO timestamp + SHA-256).
- **Hal. 4:** Bukti Deposit & Sinyal Konten (`ss_03_deposit.jpg`, daftar kata kunci terverifikasi, tracker ID).
- **Hal. 5:** Analisis Klaster & Sinyal Independen (tabel domain anggota `eTLD+1`, matriks kelas sinyal, alasan bebas *white-label*).
- **Hal. 6:** Bukti OSINT Teknis (`curl`, DNS `A`/`NS`, WHOIS/RDAP, *permalink* `urlscan.io` `unlisted`, exact commands).
- **Hal. 7:** Analisis Uang, Legal & Periklanan (`PAY_BANK`, `PAY_EWALLET`, `PAY_QRIS` NMID, `PAY_VA`, `PAY_MAP`, `LEGAL_CLAIM`, `LEGAL_INCONSISTENT`, `ADS_NETWORK`, `ADS_AUDIT`, `ADS_STORE`, `ADS_REDIRECT`).
- **Hal. 8:** Bukti Akses Lebih Dalam Pasif (`DEEP_ENV`, `DEEP_GIT`, `DEEP_LOG`, `DEEP_SQL`, `DEEP_DIRLIST`, `DEEP_SOURCEMAP`, `DEEP_PMA` — seluruh nilai secret/PII wajib tampil dalam format `REDACTED_SHA256:...` + `ss_05_deep.jpg`).
- **Hal. 9:** Tindakan & Milestone Abuse (`ACT_TICKET`, `ACT_ADUAN`, `ACT_ACK`, `ACT_NXDOMAIN`, `ref_id`, dan `ss_06_ticket.jpg`).
- **Hal. 10:** Metodologi, Deklarasi `ai_used` (DeepSeek Uncensored via Netra), `vantage_point`, `HOST_TIMEZONE`, dan Kepatuhan Etika *Read-Only*.

### 9.2 Alur `04_build_dossier.py`
1. Render HTML via `Jinja2` (tambahkan *truncate helper* aman untuk blok log/WHOIS/`claims.json`).
2. Cetak ke `evidence/<seed>/dossier.pdf` menggunakan Playwright `page.pdf(format="A4", print_background=True, display_header_footer=True)`.
3. **Wajib jalankan `pdf_validator.validate_dossier_pdf()`:**
   - Jika halaman $\ne 10$, ukuran $> 25$ MB, *text layer* kosong, secret mentah terdeteksi, atau ada item aktif yang bukti teksnya tidak ditemukan di `evidence_page`-nya $\rightarrow$ **batalkan upload R2**, tandai `FAILED`, dan laporkan halaman bermasalah.
4. Jika valid, unggah seluruh artefak ke Cloudflare R2 **Private** (`hackathon-303/<seed>/...`), simpan `r2_pdf_key` & `r2_raw_prefix` ke `h303_submissions`, dan set `h303_pipeline_runs` `stage='BUILD', status='DONE'`.

### 9.3 Testing Tahap 6
```powershell
python -m src.pipeline.04_build_dossier --seed <contoh_seed_domain>
pytest tests/test_pdf_validator.py -v
```
Verifikasi:
- PDF terbuka normal, tepat **10 halaman**, teks dapat disalin (*text layer* aktif), ukuran $\le 25$ MB (target 1–3 MB).
- Semua object berhasil masuk bucket R2 **Private** dan tidak dapat diakses via URL publik anonim (hanya via presigned URL).

---

## 10. Tahap 7 — Coding Web Localhost QA, Submit Manager & Independent Verifier

### 10.1 Web Localhost QA (`src/web/app.py`)
Jalankan di `http://127.0.0.1:8000` dengan template `index.html` dan `detail.html`:
- **`GET /`:** Antrean klaster terurut (`FLAGSHIP` di atas, lalu `FACTORY` berdasarkan poin & kesiapan), menampilkan status `human_qa_passed`, jumlah `update_count/5`, cooldown submit tersisa, dan tombol cepat.
- **`GET /clusters/{seed}`:**
  - Pratinjau seluruh gambar `ss_01`–`ss_06` + `abuse_draft.txt` (tombol *Copy Draft*).
  - Form input `ref_id` tiket abuse (`ACT_TICKET` / `ACT_ADUAN` / `ACT_ACK`), upload `ss_06_ticket.jpg`, toggle aktif/nonaktif tiap `item_code`, dan **checkbox wajib `Human Spot-Check`**.
- **`POST /clusters/{seed}/reverify`:** Menjalankan live check ringan + mengecek umur `found_at <= MAX_EVIDENCE_AGE_HOURS` (24 jam) sebelum submit.
- **`POST /clusters/{seed}/rebuild`:** Dilindungi per-seed `asyncio.Lock` (mencegah korupsi file bila tombol diklik ganda); menjalankan ulang `04_build_dossier.py` saja dalam **2–3 detik**, memvalidasi PDF 10 halaman, lalu menyinkronkan ke R2 dan `h303_submissions`.
- **`GET /clusters/{seed}/download`:** Mengembalikan file `submission_<seed>.zip` berisi `dossier.pdf` + `claims.json` (hanya diizinkan jika `pdf_validator` lolos dan `human_qa_passed=True`, atau tombol override khusus debug lokal).
- **`POST /clusters/{seed}/mark-submitted` & `POST /clusters/{seed}/mark-updated`:**
  - Cek cooldown global **300 detik** sebelum menandai submission baru.
  - Cek `update_count < 5` sebelum menandai update bukti idempoten.

### 10.2 Submit Queue Manager (`src/pipeline/05_submit_manager.py`)
- Mengelola antrean submission serial sesuai cooldown `SUBMIT_COOLDOWN_SECONDS=300`.
- Sebelum memproses tiap antrean:
  1. Cek umur `found_at` (< 24 jam).
  2. Panggil `06_independent_verifier.py` untuk verifikasi ulang otomatis.
  3. Jika lolos, siapkan paket ZIP / panggil mekanisme submit (atau instruksi terpandu portal + catat `portal_submission_id` & `next_eligible_submit_at = NOW() + 300s`).
  4. Untuk update tiket belakangan (`ACT_TICKET`, `ACT_ACK`, `ACT_NXDOMAIN`), verifikasi `update_count < MAX_UPDATES_PER_SUBMISSION` (5) lalu inkremen counter.

### 10.3 Independent Verifier (`src/pipeline/06_independent_verifier.py`)
- Mensimulasikan agen penilai juri dengan `VERIFIER_USER_AGENT` berbeda, tanpa cookie/session sebelumnya, dan memakai DNS resolver publik (`1.1.1.1`/`8.8.8.8`).
- Mengambil ulang halaman utama, `/link-alternatif`, dan path `DEEP_*` pada `seed_domain`, membandingkan status HTTP & anchor bukti dengan `claims.json`.
- Jika situs mendadak mati (`NXDOMAIN`/5xx) atau mengalami *cloaking* ekstrem sehingga item `AUTO` gagal direproduksi $\rightarrow$ tandai `REVERIFY_FAILED` agar tidak dikirim dan tidak memicu `[DQ]`.

### 10.4 Testing Tahap 7
```powershell
pytest tests/test_web_qa.py -v
uvicorn src.web.app:app --host 127.0.0.1 --port 8000
```
Skenario test wajib:
- 2 request `POST /clusters/{seed}/rebuild` bersamaan pada seed yang sama ter-serialisasi rapi oleh `asyncio.Lock` tanpa file PDF korup.
- `GET /download` ditolak jika `human_qa_passed=False`.
- `mark-submitted` ditolak jika submission sebelumnya baru terjadi `< 300` detik lalu; `mark-updated` ditolak pada percobaan ke-6.

---

## 11. Tahap 8 — Integrasi End-to-End, Strategi Flagship-First & Checklist Anti-DQ

### 11.1 End-to-End Integration Test
```powershell
pytest tests/ -v
```
Pastikan `tests/test_pipeline_e2e.py` mengeksekusi alur lengkap dengan server mock lokal + mock R2 + mock Netra:
`urls (mock) -> 01_cluster_miner -> 02_evidence_collector -> 03_deepseek_analyzer -> 04_build_dossier -> pdf_validator -> 06_independent_verifier -> Web QA rebuild & download ZIP`.

### 11.2 Strategi Eksekusi *Flagship-First* (Mengamankan 80 Poin + Mengatasi Jalur Kritis)
Jangan menunggu seluruh mode pabrik selesai untuk mulai submit, dan jangan biarkan balasan email *abuse* memblokir submission pertama:
1. **Fase 1 — Tambang & Pilih 4 Flagship:** Jalankan `01_cluster_miner.py` untuk memanen kandidat klaster, pilih 4 klaster terkuat dengan skor `AUTO` + `SEMI` tinggi.
2. **Fase 2 — Kunci 4 Flagship (Jalur Kritis):**
   - Jalankan `02` $\rightarrow$ `03` $\rightarrow$ `04` $\rightarrow$ `06_independent_verifier` untuk 4 klaster flagship.
   - Kirim laporan *abuse* (Cloudflare / Registrar / Hosting / Komdigi) menggunakan `abuse_draft.txt` dan simpan bukti pengiriman awal sebagai `ss_06_ticket.jpg` + `ref_id`.
   - Jika balasan tiket butuh waktu, **tetap submit segera** klaster flagship yang sudah mencapai $\ge 20$ poin (atau kombinasi `AUTO`+`SEMI` kuat) dengan jeda 5 menit untuk mengunci status pelapor pertama (`found_at`).
   - Saat balasan resmi (`ACT_ACK`) atau takedown (`ACT_NXDOMAIN`) masuk nanti, masukkan `ref_id` di Web QA $\rightarrow$ **Rebuild (2 detik)** $\rightarrow$ gunakan fitur **Update Bukti Idempoten** (maks 5x).
3. **Fase 3 — Mode Pabrik Otomatis (Klaster ke-5 s.d. ke-40+):**
   - Jalankan `02` $\rightarrow$ `03` $\rightarrow$ `04` secara batch untuk klaster ke-5 dst.
   - Lakukan *Human Spot-Check* 10 detik per klaster di Web QA (`127.0.0.1:8000`), klik Download ZIP, dan submit mengikuti antrean jeda 5 menit di `05_submit_manager.py`.

### 11.3 Checklist Final Anti-DQ (Wajib Lolos Sebelum Unggah ke Portal)
- [ ] `seed_domain` huruf kecil, `eTLD+1`, tanpa `www`, path, atau port.
- [ ] Minimal 1 item `AUTO` aktif dan lolos `06_independent_verifier.py`.
- [ ] Tidak ada screenshot captcha (*"Just a moment"*), halaman blokir ISP (*"Internet Positif"*), atau notifikasi/tab pribadi Windows.
- [ ] Seluruh temuan `DEEP_*` sudah melalui `redactor.py` (`REDACTED_SHA256:...`), nol kredensial mentah & nol PII korban di `claims.json`, dump, maupun PDF.
- [ ] `dossier.pdf` tepat **10 halaman**, ukuran $\le 25$ MB, *text layer* aktif, dan `pdf_validator.py` lulus 100% (tiap `evidence_page` cocok dengan isi halaman).
- [ ] Timestamp seragam format ISO-8601 dengan offset (`+07:00` WIB / `+00:00` UTC), serta `vantage_point` dan `ai_used` (DeepSeek Uncensored via Netra) tercatat jelas di Halaman 10 & `claims.json`.
- [ ] Seluruh artefak mentah tersimpan aman di bucket Cloudflare R2 **Private** (siap untuk fase audit).

---

## 12. Tahap Perbaikan Dossier & `claims.json` (Pasca-Audit Output)

Bagian ini menjabarkan **6 tahap eksekusi perbaikan** berdasarkan hasil audit terhadap `hackathon-303_8g8gf.com_dossier.pdf` agar seluruh output sinkron penuh dengan **Handbook v1.0**, **`contoh-claims.json`**, dan **`contoh-submission.pdf`**.

### 12.1 Ringkasan 5 Temuan Audit Output

| # | Temuan Kritis pada Output Saat Ini | Target Perbaikan | File Terdampak |
| :-: | :--- | :--- | :--- |
| 1 | Hal. 1, 2, & 10 mencatat `api.tokenrouter.com` / model non-resmi | Wajib pakai `https://api.netra.sh/v1` + `deepseek/deepseek-v4.1-flash:uncensored` dan format `ai_used` array string | `.env`, `.env.example`, `src/config.py`, `src/models/claims.py`, `templates/dossier.html` |
| 2 | `claims.json` terpotong di Hal. 2 (array `claims` hilang) & field belum cocok `contoh-claims.json` | Pakai schema persis `contoh-claims.json` (`submission_id`, `team`, `claims`, `cluster_claim` 5–10 domain perwakilan, `tools_used`, `ai_used`, `contact`) & cetak utuh di Hal. 2 | `src/models/claims.py`, `src/pipeline/03_deepseek_analyzer.py`, `src/pipeline/04_build_dossier.py`, `src/utils/pdf_validator.py`, `templates/dossier.html` |
| 3 | Tabel Hal. 5 kolom `Tracker / Payment` kosong (hanya IP & NS Cloudflare) | Ubah kolom tabel Hal. 5 menjadi `# \| Domain \| Favicon mmh3 \| Tracker ID / SAN \| Kelas Sinyal`, isi nilai nyata non-infra, & tambah **Peringatan Metodologis** | `src/pipeline/04_build_dossier.py`, `templates/dossier.html` |
| 4 | `EVID_ACTIVE` menunjuk Hal. 3 padahal bukti `curl`/DNS/RDAP di Hal. 6; `LEGAL_CLAIM` terlalu generik (`'resmi'`) | Pindahkan `EVID_ACTIVE` ke **Hal. 6**; perketat `LEGAL_CLAIM` wajib kutipan spesifik HTML mentah atau hapus otomatis jika tidak ada | `config/item_catalog.json`, `src/pipeline/03_deepseek_analyzer.py`, `templates/dossier.html` |
| 5 | Belum ada Nama Tim/Email/Pernyataan Integritas (Hal. 1 & 10), banner URL+WIB pada SS (Hal. 3), & nomor halaman ganda | Tambah identitas tim & Pernyataan Integritas di Hal. 1 & 10, aktifkan strip banner Pillow URL+WIB pada SS, dan hapus `Hal. X/10` ganda di body HTML | `src/pipeline/02_evidence_collector.py`, `templates/dossier.html`, `.env`, `.env.example` |

---

### 12.2 Tahap Perbaikan A — Endpoint & Model Netra Resmi + Identitas Tim

1. **Perbarui `.env` dan `.env.example`:**
   - Pastikan nilai Netra resmi terpasang:
     - `NETRA_BASE_URL=https://api.netra.sh/v1`
     - `NETRA_MODEL=deepseek/deepseek-v4.1-flash:uncensored`
   - Tambahkan variabel identitas tim:
     - `TEAM_NAME=NAMA_TIM_KAMU`
     - `TEAM_CONTACT_EMAIL=email_ketua@example.com`
   - Ubah `SCREENSHOT_STRIP_BANNER=true` agar URL dan timestamp WIB tercetak di strip atas luar screenshot.
2. **Perbarui `src/config.py`:**
   - Tambahkan field `TEAM_NAME: str = Field(default="TIM_HACKATHON_303")` dan `TEAM_CONTACT_EMAIL: str = Field(default="ketua@example.com")`.
   - Tambahkan `@field_validator("NETRA_BASE_URL")` yang menolak URL non-Netra (seperti `tokenrouter.com`) agar endpoint tidak resmi tidak pernah lolos ke runtime maupun PDF.
   - Tambahkan `@field_validator("NETRA_MODEL")` yang mewajibkan `deepseek/deepseek-v4.1-flash:uncensored`.
3. **Verifikasi Tahap A:**
   ```powershell
   python -c "from src.config import Settings; s=Settings(); print(s.NETRA_BASE_URL, s.NETRA_MODEL, s.TEAM_NAME)"
   ```

---

### 12.3 Tahap Perbaikan B — Penyelarasan Schema `claims.json` & Cetak Utuh di Hal. 2

1. **Perbarui `src/models/claims.py`:**
   - Definisikan model portal persis mengikuti `contoh-claims.json`:
     - `submission_id: str` (menggantikan `submission_code`, mis. `H303-8G8GF-COM`)
     - `team: str`
     - `seed_domain: str`
     - `category_claim: str = "judol"`
     - `found_at: datetime` (tetap wajib ISO-8601 dengan offset)
     - `claims: list[PortalClaimRef]` (`[{"item_code": "EVID_BASIC", "evidence_page": 3}, ...]`)
     - `cluster_claim: list[str]` (dibatasi **5–10 domain perwakilan** agar JSON Hal. 2 tidak terpotong)
     - `tools_used: list[str]` (mis. `["curl", "dnspython", "playwright", "rdap", "mmh3"]`)
     - `ai_used: list[str]` (`["deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh"]`)
     - `contact: str`
   - Pertahankan model detail internal (`ClaimsDetailDocument` / `claims_detail.json`) untuk kebutuhan `Exact-Match Verification Gate`, `06_independent_verifier.py`, dan Web QA tanpa mengotori `claims.json` portal.
2. **Perbarui `src/pipeline/03_deepseek_analyzer.py`:**
   - Tulis `evidence/<seed>/claims.json` menggunakan schema ringkas `contoh-claims.json` (`cluster_claim` maksimal 10 domain perwakilan, `ai_used` array string resmi Netra).
   - Simpan detail lengkap seluruh domain klaster, `evidence_excerpt`, `repro_command`, dan `response_sha256` ke `evidence/<seed>/claims_detail.json` (dan `analysis.json`).
3. **Perbarui `src/pipeline/04_build_dossier.py`, `templates/dossier.html`, & `src/utils/pdf_validator.py`:**
   - Di `04_build_dossier.py`: baca `claims.json` (portal) dan `claims_detail.json` (internal). Render isi `claims.json` **100% utuh** di Hal. 2 tanpa `[TRUNCATED]` (karena `cluster_claim` sudah dibatasi 5–10 domain).
   - Di `src/utils/pdf_validator.py`: tambahkan pengecekan khusus Hal. 2 bahwa string `"claims"`, `"cluster_claim"`, `"ai_used"`, `"contact"`, dan seluruh `item_code` aktif benar-benar muncul utuh di teks halaman 2.

---

### 12.4 Tahap Perbaikan C — Nilai Nyata Sinyal Klaster & Peringatan Metodologis di Hal. 5

1. **Perbarui `_load_build_targets_sync()` di `src/pipeline/04_build_dossier.py`:**
   - Pastikan query SQL mengambil seluruh kolom sinyal dari `h303_cluster_domains`: `domain`, `favicon_mmh3`, `tracker_ids`, `san_domains`, `payment_fingerprints`, `ns_records`, `ip_address`.
   - Ambil juga `signal_classes` dan `unique_signals` dari `h303_clusters`, lalu kirim ke `dossier.html`.
2. **Perbarui `templates/dossier.html` (Halaman 5):**
   - Ganti header tabel anggota klaster menjadi:
     `| # | Domain | Favicon mmh3 | Tracker ID / SAN | Kelas Sinyal |`
   - Isi setiap baris dengan nilai nyata non-infrastruktur (`favicon_mmh3`, `tracker_ids`, `san_domains` / `mirror`, serta daftar `signal_classes`).
   - Tambahkan kotak **Peringatan Metodologis** di bawah tabel Hal. 5:
     > *Peringatan metodologis: IP Cloudflare dan NS pair hanya dicatat sebagai sinyal kelas infrastruktur pendukung, bukan bukti tunggal. Klaster ini dibentuk berdasarkan kecocokan lintas kelas sinyal independen (konten/pelacak/favicon dan infrastruktur).*

---

### 12.5 Tahap Perbaikan D — Sinkronisasi `evidence_page` & Penguatan `LEGAL_CLAIM`

1. **Sinkronkan `EVID_ACTIVE` ke Halaman 6:**
   - Di `config/item_catalog.json`: ubah `EVID_ACTIVE.default_evidence_page` dari `3` menjadi `6`.
   - Di `templates/dossier.html` (Halaman 6): tambahkan tabel `Klaim Terverifikasi Halaman 6` (`items_by_page[6]`) di bawah blok OSINT `curl`/DNS/WHOIS agar `EVID_ACTIVE` sinkron 100% di Hal. 1, Hal. 2 (`claims.json`), dan Hal. 6.
2. **Perketat `LEGAL_CLAIM` (Halaman 7) di `src/pipeline/03_deepseek_analyzer.py`:**
   - Hapus kata umum `"resmi"` dari `_LEGAL_CLAIM_RE`.
   - Wajibkan bukti klaim lisensi/legalitas spesifik dari HTML mentah (`PAGCOR`, `Curacao`, `BMM Testlabs`, `Gaming Labs`, `Isle of Man`, `MGA`, badge `18+`, atau tautan `/terms` / `/about` yang memuat entitas/klaim legalitas) beserta kutipan persis (`evidence_excerpt`) dari HTML mentah.
   - Jika tidak ditemukan bukti spesifik di HTML mentah, **jangan masukkan `LEGAL_CLAIM`** (hapus otomatis) agar terbebas dari penalti `[KOREKSI]`.

---

### 12.6 Tahap Perbaikan E — Identitas Tim, Pernyataan Integritas, Banner SS, & Nomor Halaman

1. **Tambahkan Strip Banner Metadata pada Screenshot (`src/pipeline/02_evidence_collector.py`):**
   - Implementasikan helper Pillow `_prepend_metadata_banner(img_path, url, timestamp_wib, sha256)`: saat `SCREENSHOT_STRIP_BANNER=true`, tambahkan strip header tipis (tinggi ~34px, latar `#0f172a`, teks putih/kuning) **di atas luar gambar** (memperpanjang kanvas ke atas tanpa menutupi piksel situs) berisi `URL: ... | Waktu: ... WIB`.
2. **Perbarui `templates/dossier.html`:**
   - **Hal. 1 (Sampul):** Tambahkan baris **Nama Tim**, **Email Kontak**, serta kotak **Pernyataan Integritas** (menyatakan bukti diambil apa adanya secara pasif, screenshot tidak diedit, tidak ada manipulasi DOM, dan menyebutkan bagian ekstraksi/narasi yang dibantu DeepSeek Uncensored via Netra).
   - **Hal. 2–10:** Hapus seluruh elemen `<span class="page-badge">Hal. X / 10</span>` agar tidak terjadi nomor halaman ganda dengan `footer_template` Playwright (`Hackathon 303 Dossier | Hal. X / 10`).
   - **Hal. 10 (Penutup):** Tambahkan blok tanda tangan/identitas penutup berisi **Nama Tim**, **Email Ketua**, dan **Tanggal**.

---

### 12.7 Tahap Perbaikan F — Pengujian, Re-Run Pipeline, & Verifikasi Akhir

1. **Perbarui & Jalankan Seluruh Test Suite:**
   - Sesuaikan unit & integration tests (`tests/test_models_and_db.py`, `test_evidence_collector.py`, `test_deepseek_analyzer.py`, `test_build_dossier.py`, `test_pdf_validator.py`, `test_web_qa.py`, `test_pipeline_e2e.py`) dengan schema `claims.json` baru, `EVID_ACTIVE` Hal. 6, validasi Netra resmi, dan banner SS.
   ```powershell
   pytest tests/ -v
   ```
2. **Re-Run Pipeline untuk `8g8gf.com` & 4 Klaster `FLAGSHIP`:**
   ```powershell
   python -m src.pipeline.02_evidence_collector --seed 8g8gf.com --force
   python -m src.pipeline.03_deepseek_analyzer --seed 8g8gf.com --force
   python -m src.pipeline.04_build_dossier --seed 8g8gf.com
   ```
   *(Ulangi dengan `--tier FLAGSHIP --limit 4 --force` untuk seluruh 4 klaster Flagship).*
3. **Checklist Cepat Sebelum Klik Submit:**
   - [ ] API Netra (`https://api.netra.sh/v1`, `deepseek/deepseek-v4.1-flash:uncensored`) terpanggil & tercatat di `ai_used` (array string).
   - [ ] Blok `claims.json` di Hal. 2 tampil **100% utuh** (termasuk `claims`, `cluster_claim`, `team`, `tools_used`, `contact`).
   - [ ] Tabel Hal. 5 menampilkan nilai nyata sinyal klaster (`favicon_mmh3` / `tracker_id` / `SAN`) + Peringatan Metodologis.
   - [ ] Seluruh `evidence_page` (`EVID_ACTIVE` = 6, dst.) sinkron di `claims.json`, Hal. 1, dan halaman bukti terkait.
   - [ ] `ss_01_home.jpg` menampilkan URL + timestamp WIB di strip banner atas luar gambar, bebas captcha/blokir.
   - [ ] Ukuran `dossier.pdf` $\le 25$ MB, tepat **10 halaman**, tanpa nomor halaman ganda, dan *text layer* aktif.

---

## 13. Tahap Pembaruan Pipeline & Dossier (Selaras `CONTEXT.md` Resmi)

Bagian ini menambahkan daftar perbaikan wajib agar generator `hackathon303_factory`, `claims.json`, dan `dossier.pdf` **100% selaras dengan `CONTEXT.md`** yang berjalan di situs `imphnen.dev`.

### 13.1 Ringkasan Perubahan Aturan (`CONTEXT.md`)

| Aspek | Perubahan Wajib | File Terdampak |
| :--- | :--- | :--- |
| **Hapus `DEEP_*`** | Seluruh item `DEEP_*` (`DEEP_ENV`, `DEEP_GIT`, `DEEP_LOG`, `DEEP_SQL`, `DEEP_DIRLIST`, `DEEP_SOURCEMAP`, `DEEP_PMA`) **dihapus & tidak diterima situs**. Matikan probing path sensitif dan `ss_05_deep.jpg`. | `config/item_catalog.json`, `src/pipeline/01_cluster_miner.py`, `src/pipeline/02_evidence_collector.py`, `src/pipeline/03_deepseek_analyzer.py` |
| **Endpoint Netra** | Wajib `https://api.netraruntime.com/v1` + `deepseek/deepseek-v4.1-flash:uncensored`. | `.env`, `src/config.py`, `src/models/claims.py` |
| **Struktur 10 Halaman Baru** | **Hal. 3** = Bukti Aktif (`EVID_BASIC`, `EVID_ACTIVE` + `curl`/DNS/RDAP/`ss_01_home.jpg`); **Hal. 4** = Elemen Judol (`EVID_KEYWORD`, `EVID_FINGERPRINT`, `LINK_ALT` + `ss_02_linkalt.jpg`); **Hal. 6** = Pembayaran (`PAY_*` + `ss_03_deposit.jpg`); **Hal. 7** = Iklan & Legal (`ADS_*`, `LEGAL_*`); **Hal. 8** = **Metode Penggunaan AI** (menggantikan `DEEP_*`); **Hal. 10** = Penutup & Kontak. | `config/item_catalog.json`, `templates/dossier.html`, `src/pipeline/04_build_dossier.py` |
| **Validasi `claims.json`** | Maks **64 KB**, `claims` **1–40 item unik** (tiap `item_code` maks 1x), `cluster_claim` maks **200 domain** (5–10 perwakilan di JSON agar Hal. 2 utuh), `ref_id` wajib di `ACT_TICKET`/`ACT_ADUAN`/`ACT_ACK`, dan `1 <= evidence_page <= total_pages`. | `src/models/claims.py`, `src/utils/pdf_validator.py`, `src/pipeline/05_submit_manager.py` |

---

### 13.2 Tahap G — Nonaktifkan `DEEP_*` & Perketat Kontrak `claims.json`

1. **`config/item_catalog.json`:**
   - Hapus (atau tandai nonaktif) seluruh item kelompok A.3 `DEEP_*`, dan perbarui `default_evidence_page` sesuai peta halaman baru:
     - Hal. 3: `EVID_BASIC`, `EVID_ACTIVE`
     - Hal. 4: `EVID_KEYWORD`, `EVID_FINGERPRINT`, `LINK_ALT`
     - Hal. 5: `KLASTER_SIG2`, `KLASTER_3`, `KLASTER_10`, `KLASTER_DOSSIER`
     - Hal. 6: `PAY_BANK`, `PAY_EWALLET`, `PAY_QRIS`, `PAY_VA`, `PAY_MAP`
     - Hal. 7: `ADS_NETWORK`, `ADS_AUDIT`, `ADS_STORE`, `ADS_REDIRECT`, `LEGAL_CLAIM`, `LEGAL_INCONSISTENT`
     - Hal. 9: `ACT_TICKET`, `ACT_ADUAN`, `ACT_ACK`, `ACT_NXDOMAIN`, `ACT_BLOCK`, `ACT_MULTIRAIL`
2. **`src/pipeline/01_cluster_miner.py` & `02_evidence_collector.py`:**
   - Nonaktifkan pemanggilan `probe_seed_exposures()` untuk path `DEEP_*` sensitif (`/.env`, `/.git/*`, `laravel.log`, `/backup.sql`, `/phpmyadmin/`, `/uploads/`, `*.js.map`) dan hentikan pembuatan `ss_05_deep.jpg`.
3. **`src/pipeline/03_deepseek_analyzer.py` & `src/models/claims.py`:**
   - Pastikan tidak ada item `DEEP_*` yang pernah dimasukkan ke `claims.json` maupun `claims_detail.json`.
   - Tambahkan validator di `ClaimsDocument`: tiap `item_code` di `claims[]` harus unik (tidak boleh duplikat), `len(claims) <= 40`, `len(cluster_claim) <= 200`, serta `ref_id` wajib terisi untuk `ACT_TICKET`, `ACT_ADUAN`, dan `ACT_ACK`.
4. **`src/utils/pdf_validator.py`:**
   - Pastikan `1 <= item.evidence_page <= page_count` dan tolak build jika masih ada item `DEEP_*` di `claims.json`.

---

### 13.3 Tahap H — Re-Layout Template `dossier.html` (10 Halaman Sesuai `CONTEXT.md`)

1. **Hal. 1 — Sampul:** `submission_id`, nama tim, `seed_domain`, kategori, `found_at`, ringkasan eksekutif, tabel klaim & poin, serta **Pernyataan Integritas**.
2. **Hal. 2 — Blok `claims.json`:** Tercetak utuh 100% tanpa terpotong.
3. **Hal. 3 — Bukti Aktif (`EVID_BASIC`, `EVID_ACTIVE`):** Pindahkan ringkasan HTTP (`curl -sSI`), DNS, WHOIS/RDAP, dan permalink arsip `urlscan.io` ke Hal. 3 bersama `ss_01_home.jpg` (dengan banner URL + waktu WIB di atas gambar).
4. **Hal. 4 — Elemen Judol (`EVID_KEYWORD`, `EVID_FINGERPRINT`, `LINK_ALT`):** Kata kunci judol, RTP, deposit/WD, pasaran, fingerprint teknologi/CDN, dan `ss_02_linkalt.jpg`.
5. **Hal. 5 — Klaster (`KLASTER_*`):** Tabel anggota klaster dengan **nilai nyata sinyal non-infra** (`Favicon mmh3`, `Tracker ID`, `SAN`), plus kotak **Peringatan Metodologis**.
6. **Hal. 6 — Pembayaran (`PAY_*`):** Tabel instrumen deposit (bank, e-wallet, QRIS NMID, VA) + `ss_03_deposit.jpg`.
7. **Hal. 7 — Iklan & Legal (`ADS_*`, `LEGAL_*`):** Jaringan iklan, tracker ID, rantai redirect iklan, dan kutipan persis klaim lisensi/ToS/badge `18+` dari HTML mentah.
8. **Hal. 8 — Metode Penggunaan AI:** Penjelasan bagian mana yang dibantu **DeepSeek Uncensored via Netra (`api.netraruntime.com`)**, metode validasi exact-match, dan kebijakan *read-only* *(menggantikan halaman `DEEP_*`)*.
9. **Hal. 9 — Tindakan (`ACT_*`):** Tabel tiket *abuse* / aduan Komdigi beserta `ref_id`, `ss_06_ticket.jpg`, dan status efek saat submit.
10. **Hal. 10 — Penutup & Kontak:** Pernyataan penutup, nama tim, email ketua tim, dan tanggal *(tanpa nomor halaman ganda)*.

---

### 13.4 Tahap I — Verifikasi & Checklist Final `CONTEXT.md`

1. Perbarui unit & E2E tests (`tests/`) agar mengikuti peta halaman & penghapusan `DEEP_*`, lalu jalankan:
   ```powershell
   pytest tests/ -v
   ```
2. Pastikan file `CONTEXT.md`, `CLAUDE.md`, dan `AGENTS.md` dari halaman tim `imphnen.dev` sudah berada di root proyek.
3. Jalankan ulang pipeline (`02 --force` $\rightarrow$ `03 --force` $\rightarrow$ `04`) sebelum unggah ke portal.
4. **Checklist Cepat `CONTEXT.md`:**
   - [ ] Nol item `DEEP_*` di `claims.json` maupun PDF.
   - [ ] `ai_used` menyebut `deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)`.
   - [ ] `claims.json` di Hal. 2 utuh ($\le 64$ KB, 1–40 item unik, `cluster_claim` $\le 200$).
   - [ ] `1 <= evidence_page <= 10` cocok 100% dengan halaman fisik PDF.
   - [ ] Hal. 5 menampilkan nilai nyata sinyal independen (`favicon_mmh3` / `tracker_id` / `SAN`), bukan hanya IP/NS Cloudflare.
   - [ ] `ACT_TICKET` / `ACT_ADUAN` / `ACT_ACK` (jika diklaim) wajib menyertakan `ref_id`.
   - [ ] PDF $\le 25$ MB, *text layer* aktif, dan bebas API key maupun PII korban.
