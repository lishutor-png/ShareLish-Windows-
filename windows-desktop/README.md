# ShareLish PC (Versi Windows `.exe`)

Aplikasi pendamping desktop Windows agar **HP Android (ShareLish)** dan **komputer Windows** dapat saling mengirim & menerima file melalui **Wi-Fi lokal yang sama tanpa internet**.

## Fitur Utama
- **100% kompatibel protokol ShareLish v1** (bukan web server biasa):
  - Penemuan otomatis **mDNS / DNS-SD** (`_sharelish._tcp.local.`).
  - **Mutual TLS 1.3 / 1.2** dengan sertifikat X.509 EC P-256 (`CN=ShareLish-...`).
  - **Kode verifikasi SAS 6 digit** pada koneksi pertama (atau jika sertifikat berubah) + pinning `trusted_peers.json`.
  - Autentikasi **HMAC-SHA256** terikat transcript TLS (`AUTH_CONFIRM` / `AUTH_OK`).
  - Streaming chunk 64 KiB + verifikasi **SHA-256** + penulisan atomik `.part` sebelum disimpan ke `Downloads\ShareLish`.
- **Dua arah:** bisa kirim dari **HP → Windows** maupun **Windows → HP**.
- **Tanpa instalasi Python** setelah dikemas menjadi `ShareLish-Windows.exe`.

## Cara Mendapatkan `ShareLish-Windows.exe` (Otomatis via GitHub Actions)
1. Push repository ini ke **GitHub**.
2. Buka tab **Actions** → pilih workflow **Build Windows EXE**.
3. Tunggu hingga selesai (atau klik **Run workflow**).
4. Di bagian **Artifacts**, unduh **`sharelish-windows-exe`**, lalu ekstrak **`ShareLish-Windows.exe`**.

## Cara Build Sendiri di Komputer Windows
Jika ingin membuat `.exe` langsung di PC Windows (memerlukan Python 3.10+):
1. Buka folder `windows-desktop`.
2. Klik dua kali **`build_exe.bat`**.
3. File hasil build akan muncul di `windows-desktop\dist\ShareLish-Windows.exe`.

## Cara Pakai (HP ↔ Komputer)
1. Hubungkan **HP Android** dan **Windows PC** ke **jaringan Wi-Fi atau hotspot yang sama**.
2. Jalankan **`ShareLish-Windows.exe`**.
   - Jika muncul peringatan **Windows Defender Firewall**, pilih **Allow access** untuk **Private networks** agar mDNS dan koneksi lokal tidak diblokir.
3. **Kirim dari HP → Komputer:**
   - Pastikan **Mode Terima Aktif** tercentang di ShareLish PC.
   - Di HP, buka **ShareLish** → **Kirim File** → pilih nama komputer Anda → **Hubungkan**.
   - Cocokkan **kode 6 digit** di layar HP dan komputer (hanya saat koneksi pertama).
   - Pilih file di HP → setujui daftar file di komputer → selesai tersimpan di `Downloads\ShareLish`.
4. **Kirim dari Komputer → HP:**
   - Di HP, buka **ShareLish** → **Terima File** → **Aktifkan Mode Terima**.
   - Di ShareLish PC, klik **Muat Ulang**, pilih HP Anda, lalu klik **Kirim File ke HP**.

## Catatan Keamanan & Penyimpanan Data
- Identitas sertifikat perangkat PC & daftar perangkat tepercaya disimpan lokal di `%APPDATA%\ShareLish`.
- File yang gagal verifikasi SHA-256 atau dibatalkan akan otomatis dibersihkan (`.part` dihapus).
- Beberapa router publik/kantor memblokir multicast mDNS (Client/AP Isolation). Gunakan Wi-Fi rumah atau hotspot HP jika perangkat belum muncul.
