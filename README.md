# Hackathon 303 Automated Dossier Factory (`hackathon303_factory`)

Pipeline otomasi berbasis Python untuk menambang klaster operator situs ilegal (judol) dari database Neon PostgreSQL (`brantas_judol`), mengumpulkan bukti pasif *read-only* dari halaman publik, mengekstrak & memverifikasi klaim menggunakan **DeepSeek Uncensored via Netra (`https://api.netraruntime.com/v1`)**, serta menghasilkan paket submission siap unggah (`dossier.pdf` 10 halaman + `claims.json`) dengan antarmuka **Web Localhost QA**.

## Fitur Utama & Kepatuhan `CONTEXT.md`

- **100% Pasif, *Read-Only*, & Tanpa `DEEP_*`:** Hanya memakai `GET`/`HEAD` pada halaman publik (tanpa mutasi `POST`, tanpa DDoS, tanpa edit DOM, dan tanpa probing path sensitif `DEEP_*` sesuai `CONTEXT.md`). Tabel lama `urls` di Neon diakses secara *read-only* (`SELECT` saja).
- **Klastering Anti *White-Label*:** Menggabungkan 4 kelas sinyal independen (Konten/Tracker, TLS SAN, Pembayaran/QRIS NMID, Infrastruktur) dengan `config/stoplist.json`, *dynamic frequency cap*, dan Union-Find *disjoint* (`1 domain = 1 klaster`).
- **Exact-Match Verification Gate & Privasi:** Klaim AI (termasuk pasangan bank+rekening pada XHR/DOM dan kutipan `LEGAL_CLAIM`) diverifikasi ulang secara deterministik; PII korban (NIK, HP pribadi, email) & kredensial wajib diredaksi (`REDACTED_SHA256:<8hex>`).
- **Schema Resmi `claims.json` & PDF 10 Halaman:**
  - `claims.json` ($\le 64$ KB, 1–40 item unik, `cluster_claim` maks 200 domain, `ref_id` wajib di `ACT_TICKET`/`ACT_ADUAN`/`ACT_ACK`, `ai_used` menyebut `deepseek`).
  - `dossier.pdf` tepat **10 halaman** ber-*text-layer* aktif ($\le 25$ MB) sesuai peta `CONTEXT.md`:
    - **Hal. 1:** Sampul, identitas tim, & Pernyataan Integritas
    - **Hal. 2:** Payload `claims.json` utuh
    - **Hal. 3:** Bukti Aktif (`EVID_BASIC`, `EVID_ACTIVE` + `curl`/DNS/RDAP/`urlscan` + `ss_01_home.jpg`)
    - **Hal. 4:** Elemen Judol (`EVID_KEYWORD`, `EVID_FINGERPRINT`, `LINK_ALT` + `ss_02_linkalt.jpg`)
    - **Hal. 5:** Klaster (`KLASTER_*` dengan nilai nyata `favicon_mmh3`/`tracker_id`/`SAN` + Peringatan Metodologis)
    - **Hal. 6:** Pembayaran (`PAY_*` + QRIS/XHR + `ss_03_deposit.jpg`)
    - **Hal. 7:** Iklan & Legal (`ADS_*`, `LEGAL_*` kutipan persis HTML)
    - **Hal. 8:** Metode Penggunaan AI (DeepSeek Uncensored via Netra & validasi deterministik)
    - **Hal. 9:** Tindakan (`ACT_*` + `ref_id` + `ss_06_ticket.jpg`)
    - **Hal. 10:** Penutup, *Vantage Point*, & Kontak Tim
- **Web Localhost QA & Guard Submit:** Strip banner URL+WIB pada screenshot, input `ref_id` tiket *abuse*, *Rebuild PDF* 2–3 detik, wajib centang *Human Spot-Check*, **cooldown 5 menit (300 detik) untuk submit baru maupun update**, dan batas maksimal **5x update** per seed.

---

## Tahapan Running Program (Windows PowerShell)

Cara running CLI **tetap sama**, hanya pastikan `.env` sudah memakai endpoint Netra & identitas tim terbaru.

### 1. Persiapan Lingkungan, `.env`, & Database
```powershell
# Aktifkan virtual environment (jika belum)
.\.venv\Scripts\Activate.ps1

# (Jika setup dari awal) Install dependensi & browser Playwright
pip install -r requirements.txt
playwright install chromium

# Salin .env.example menjadi .env lalu isi nilainya
Copy-Item .env.example .env
```

Pastikan variabel wajib berikut di `.env` sudah terisi benar:
```env
DATABASE_URL=...
DATABASE_DIRECT_URL=...
NETRA_API_KEY=<key_tim_dari_imphnen.dev>
NETRA_BASE_URL=https://api.netraruntime.com/v1
NETRA_MODEL=deepseek/deepseek-v4.1-flash:uncensored
TEAM_NAME=NAMA_TIM_KAMU
TEAM_CONTACT_EMAIL=email_ketua@example.com
SCREENSHOT_STRIP_BANNER=true
```

Jalankan migrasi tabel `h303_*` ke Neon PostgreSQL (aman & idempoten, cukup sekali):
```powershell
python -c "from src.db import run_migration_sync; run_migration_sync()"
```
*(Tips: Aktifkan **Focus Assist / Do Not Disturb** Windows sebelum menjalankan mode `FLAGSHIP`).*

---

### 2. Tahap 1 — Menambang Klaster (`01_cluster_miner.py`)
```powershell
# Uji coba tanpa menulis ke database (200 domain)
python -m src.pipeline.01_cluster_miner --limit 200 --concurrency 25 --dry-run

# Eksekusi penuh (simpan klaster FLAGSHIP & FACTORY ke Neon DB)
python -m src.pipeline.01_cluster_miner --limit 500 --concurrency 25
```

---

### 3. Tahap 2 — Jalankan 4 Klaster *Flagship* Berurutan
```powershell
# 1. Kumpulkan screenshot (dengan banner URL+WIB), XHR JSON, QRIS, OSINT, & urlscan
python -m src.pipeline.02_evidence_collector --tier FLAGSHIP --limit 4

# 2. Ekstraksi AI (DeepSeek Netra <= 24 RPM) + Exact-Match Verification Gate
python -m src.pipeline.03_deepseek_analyzer --tier FLAGSHIP --limit 4

# 3. Render dossier.pdf (10 halaman) + Validasi PDF + Upload ke R2 Private
python -m src.pipeline.04_build_dossier --tier FLAGSHIP --limit 4
```

*(Jika ingin **mengulang/menimpa** hasil klaster yang sudah pernah dibuat, tambahkan `--force` pada langkah `02` dan `03`, atau `--seed <domain>` untuk 1 klaster tertentu:)*
```powershell
python -m src.pipeline.02_evidence_collector --seed <domain> --force
python -m src.pipeline.03_deepseek_analyzer --seed <domain> --force
python -m src.pipeline.04_build_dossier --seed <domain>
```

---

### 4. Tahap 3 — Verifikasi Independen & Web Localhost QA
```powershell
# (Opsional) Simulasi verifikasi ulang independen untuk 1 seed domain
python -m src.pipeline.06_independent_verifier --seed <seed_domain>

# Jalankan Web Localhost QA
uvicorn src.web.app:app --host 127.0.0.1 --port 8000
```
Buka **http://127.0.0.1:8000** di browser:
1. Periksa seluruh screenshot (`ss_01`–`ss_03`) bebas captcha, bebas blokir ISP, dan menampilkan URL + waktu WIB.
2. Klik **Re-Verify Independen** untuk memastikan situs masih hidup ($\le 24$ jam).
3. Salin draf laporan *abuse* (`abuse_draft.txt`), kirim ke Cloudflare/Registrar/Komdigi, lalu isi `ref_id` tiket (`ACT_TICKET`/`ACT_ADUAN`/`ACT_ACK`) & unggah `ss_06_ticket.jpg`.
4. Centang **Human Spot-Check PASSED**, klik **Simpan QA**, klik **Rebuild PDF (2–3 dtk)**, lalu **Download ZIP** (`dossier.pdf` + `claims.json`) dan submit ke portal (jeda **5 menit** antar submit baru maupun update).

---

### 5. Tahap 4 — Mode Pabrik Massal (`FACTORY`) & Pantau Antrean
```powershell
# Jalankan batch klaster ke-5 dst.
python -m src.pipeline.02_evidence_collector --tier FACTORY --limit 40
python -m src.pipeline.03_deepseek_analyzer --tier FACTORY --limit 40
python -m src.pipeline.04_build_dossier --tier FACTORY --limit 40

# Cek status antrean submission & kuota update
python -m src.pipeline.05_submit_manager --status
```

---

### 6. Menjalankan Pengujian Otomatis (`pytest`)
```powershell
pytest tests/ -v
```

Panduan teknis & riwayat pembaruan lengkap tersedia di [agents.md](agents.md).
