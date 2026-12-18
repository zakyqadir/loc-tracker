# BACKLOG — loc-tracker

Dashboard Location Tracker (read-only) untuk Portal Hub. **Bukan** pengganti app GAS: input patroli
dan scanner QR tetap di Apps Script. App ini membaca tabel Supabase yang sama
(`loc_patrol_logs`, `loc_areas`, `core_store_config`, `core_employee_master`).

Host: `https://control.mataharijakarta.cloud/tracker` (portal mem-proxy `/tracker/*` → `127.0.0.1:8095`,
`APP_BASE=/tracker`). Subdomain `tracker.mataharijakarta.cloud` sudah **dicabut** dari tunnel (404).
Login: token SSO dari Portal Hub (`SSO_SECRET`, `/sso`), fallback NIK + PIN `/login`.

| ID | Judul | Status | Catatan |
|---|---|---|---|
| **FEAT-001** | App scaffold: stdlib server, login SSO + PIN, token tema portal, deploy 8095 + tunnel | ✅ Done (6 Des 2026) | `https://tracker.mataharijakarta.cloud`, masuk service `loc-tracker` (watch2) |
| **FEAT-002** | Operations Dashboard read-only: 6 KPI + tren harian/jam + tabel per store + checkpoint basi | ✅ Done (6 Des 2026) | periode default bulan berjalan, filter store untuk role lintas toko |
| **FEAT-003** | Patrol Tracker harian/mingguan | ⬜ Backlog | belum disetujui |
| **FEAT-004** | Checkpoint & Area Management (edit) | ⬜ Backlog | belum disetujui |
| **FEAT-005** | Scanner QR di HP (PWA kamera) | ⬜ Backlog | tetap di GAS untuk sekarang |

## Definisi metrik (dipakai apa adanya, ditulis juga di UI)

- **Total scans** = jumlah baris `loc_patrol_logs` dalam periode.
- **Compliance rate** = scan `status_patroli = 'On-Time'` ÷ total scan.
- **Coverage** = `area_id` unik yang discan ÷ total `loc_areas` pada store dalam scope.
- **Late scans** = scan `status_patroli = 'Late'`.
- **Cross-division** = scan `division_tag = 'Cross-Division'`.
- **Supervisor aktif** = `user_id` unik yang discan dalam periode.
- **Checkpoint basi** = area tanpa scan lebih dari **24 jam** (ambang eksplisit, bukan aturan bisnis GAS).

Semua angka dihitung dari query, bukan estimasi.

## Verifikasi FEAT-001/002 (6 Des 2026)

- `GET /health` → `{"status":"ok","sb":true}`; publik `https://tracker.mataharijakarta.cloud/health` 200.
- SSO portal: `/sso?token=<valid>&next=/?embed=1` → 303 + `lt_session`; `/?embed=1` → 200, header app tidak dirender.
- Angka cocok dengan SQL langsung: MTD (1–6 Des) `count(*)` = **83**, `on-time` = **16** → app menampilkan
  83 scan, compliance 19,3%, coverage 44,4% (36 dari 81 checkpoint), 9 supervisor, 79 checkpoint basi.
  Trend 30 hari: 1.475 scan, compliance 41,8%.
- E2E browser lewat `control.mataharijakarta.cloud`: modul Operations Dashboard terbuka langsung (tanpa login),
  KPI + 2 grafik + 2 tabel tampil. Screenshot `Documents/portal-loctracker-dashboard.png`.

Temuan data yang harus disebut (bukan bug app):

1. **Pemakaian nyata ada di store Jakarta 3**: `loc_patrol_logs` = 655 Atrium Senen 967, 313 Pejaten 301,
   371 Pondok Gede 202, 272 Sawangan 4, 215 1. Tujuh store Jakarta 4 (216/302/339/371/511/555/653)
   **nol scan**. Semua store itu `is_active=false` di `core_store_config` — karena itu app **tidak**
   memfilter `is_active`; universe store diambil dari kode 3 digit yang muncul di `loc_areas`/`loc_patrol_logs`.
2. PostgREST default `max-rows` 1000 → fetch wajib pagination `Range`. Tanpa itu 491 baris lama hilang
   (gejala: total 18, bukan 83).
3. Ada baris kotor di data: `store_code` berisi nama area ("Area Kasir & Customer Service", dst, 15 baris)
   — dibuang oleh filter kode 3 digit.
4. Checkpoint basi 79 dari 81 karena scan memang jarang dalam 24 jam terakhir; ambang 24 jam ditulis di UI.


| FEAT-006 | SSO kuki bersama mds_session: terbit login/cp non-default, bootstrap GET /login, logout sapu; modul mds_sso.py. | Done (18 Des 2026) | e2e 8195 11/11 PASS |
