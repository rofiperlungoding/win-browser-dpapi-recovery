# Windows Browser DPAPI Recovery & Safe Cleanup Tool

Tool interaktif berbahasa Indonesia (0 dependency `pip`, 100% Python stdlib + native Windows `bcrypt.dll`) untuk memulihkan data browser pasca reset paksa password lokal Windows (`net user` / Event 4724) sekaligus membersihkan konfigurasi worker/power-plan secara aman.

## Cara Jalankan Paling Cepat (1 Baris — Tanpa Ribet ZIP/SmartScreen)

1. Buka **PowerShell** (tekan `Win + X` -> **Terminal** atau **Windows PowerShell**).
2. Copas & tekan **Enter**:

```powershell
irm https://raw.githubusercontent.com/rofiperlungoding/win-browser-dpapi-recovery/main/run.ps1 | iex
```

3. Klik **Yes** saat muncul prompt Administrator (UAC), baca hasil **Cek Awal (Read-Only)**, lalu tinggal tekan **Enter** untuk mengikuti **Panduan Lengkap 5 Langkah (anti salah pilih)**.

*(Alternatif offline: klik **Code -> Download ZIP**, Extract All, lalu double-click `JALANKAN_RECOVERY.bat`.)*

## Penjelasan Jujur: Apa yang Bisa & Tidak Bisa Kembali

Reset paksa password lokal Windows via admin (`net user`) memutus kunci enkripsi lokal **Windows DPAPI** (`%APPDATA%\Microsoft\Protect`). Browser Chromium (Chrome, Edge, Brave, Opera, Vivaldi, Arc) jadi tidak bisa membuka `Local State`, sehingga sesi login (cookies) & password lokal terlihat "kereset" — padahal file profil, history, bookmark, dan daftar situs aslinya **tidak terhapus**.

| Data | Jika Ingat Password Windows Lama | Jika Lupa Password Windows Lama |
| :--- | :--- | :--- |
| **History & Bookmarks** | **Pasti kembali** (ekstrak ke HTML) | **Pasti kembali** (ekstrak ke HTML) |
| **Tab lama (`Sessions`)** | **Kembali** selama belum ketimpa 2x buka-tutup / ada di VSS Shadow Copy | **Kembali** selama belum ketimpa / ada di History 500 terakhir |
| **Daftar situs + username** | **Pasti kembali** (tampil di HTML) | **Pasti kembali** (tampil di HTML) |
| **Saved Passwords (`v10/v11`)** | **Diekspor ke CSV** siap Import ke Chrome/Edge | Tidak bisa didekripsi lokal -> coba tebak/mode `pola` offline atau **Cloud Sync** |
| **Saved Passwords & Cookies (`v20` App-Bound)** | **Bisa dibuka native** via opsi kembalikan password Windows terverifikasi (+ opsional restore VSS) -> Sign Out -> Login 1x via **Password** | Tidak bisa didekripsi lokal (terkunci AES-256 DPAPI) -> login ulang **Cloud Sync** (email terdeteksi otomatis) atau cek **Firefox/Zen** (tidak kena DPAPI) |
| **Laptop lemot / panas** | **Pasti beres** (cleanup aman) | **Pasti beres** (cleanup aman) |

## Jaminan Keamanan Windows

- **Read-only di awal:** cek kondisi laptop dan cetak status jujur sebelum mengubah apa pun.
- **100% Offline Password Verifier:** menebak password lama tidak pernah menyentuh akun Windows dan tidak bisa memicu lockout.
- **Tidak pernah** menyentuh `HKLM:\SYSTEM\CurrentControlSet\Control\Power`, `Ngc` (PIN/Hello), atau `ProfileList`.
- **Tidak pernah** menjalankan `powercfg /restoredefaultschemes` (profil OEM ASUS Armoury Crate / Lenovo Vantage aman utuh).
- **Tidak pernah** menghapus file pribadi atau profil browser.

## Self-Test

```powershell
python -W error -B -u recovery_tool.py --self-test
```
