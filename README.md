# LabPass

Portal pendaftaran akses lab untuk menyimpan profil mahasiswa, dokumen, foto, dan video. Server Go menyajikan dashboard, mengelola SQLite, dan mengenkripsi setiap berkas dengan AES-GCM, DES-CBC, serta RC4 untuk perbandingan praktikum.

## Menjalankan portal

Gunakan Go 1.24 atau lebih baru. Dari root repositori, jalankan

```sh
go run ./cmd/labpass
```

Buka [LabPass di localhost](http://127.0.0.1:5001). Jika port 5001 sudah dipakai dan menunjukkan error port sedang digunakan, maka jalankan command berikut lalu sesuaikan port berdasarkan output terminal. 
```sh
go run ./cmd/labpass -addr 127.0.0.1:0
```

Akun baru dapat dibuat melalui **Daftar akun**. Untuk mengambil foto atau merekam video tanpa audio, izinkan akses kamera, periksa pratinjau, lalu pilih **Simpan**. Kamera browser memerlukan localhost atau HTTPS. Unggahan biasa dan hasil kamera dibatasi hingga 100 MiB.

Pada setiap baris berkas, pilih algoritma dan gunakan **Unduh file asli** untuk mengambil hasil dekripsi yang telah diverifikasi, atau **Unduh file terenkripsi (.enc)** untuk mendapatkan salinan LAC1 yang tersimpan di disk. Kunci dekripsi tetap di server. DES dan RC4 disertakan untuk praktikum.

## Menggunakan data lama

Hentikan server Flask. Salin `labaccess.db` beserta seluruh direktori `blobs` sebagai satu cadangan. Arahkan versi Go ke direktori salinan untuk menguji perpindahan.

```sh
go run ./cmd/labpass -data-dir ./salinan-labpass
```

Portal menambahkan tabel metrik dan benchmark saat pertama kali dibuka. Pemilik akun login kembali dengan kata sandi lama. Berkas historis tetap dihitung dan dapat diunduh. Waktu enkripsi dan ukuran yang belum pernah dicatat ditandai di halaman analitik. Gunakan cadangan sebelum migrasi jika perlu kembali ke aplikasi lama.

## Analitik dan retensi

**Analitik → Aktivitas saya** menampilkan jumlah berkas per sumber, ukuran asli, ukuran seluruh salinan, dan rata-rata waktu enkripsi aktual per algoritma untuk akun yang masuk.

Grafik menampilkan kecepatan enkripsi aktual per berkas dan algoritma. Pada dashboard, buka Statistik atau Lihat & bandingkan untuk memeriksa setiap salinan.

Untuk membersihkan data yang masa aksesnya telah lewat, jalankan perintah berikut dari penjadwal harian dengan direktori data yang sama seperti server.

```sh
go run ./cmd/labpass cleanup -data-dir ./salinan-labpass
```

Direktori data default adalah direktori kerja. Binary yang dibuat dengan `go build -o labpass ./cmd/labpass` juga mendukung subperintah `cleanup`. Untuk terminasi HTTPS di reverse proxy, set `LABPASS_SECURE_COOKIES=1`.

## Pengujian

```sh
go test ./...
```

Tes integrasi membuka salinan database dan blob sintetis yang dibuat oleh Flask di `cmd/labpass/testdata/python-portal.zip`. 

Tes kamera dan dashboard tersedia di `tests/browser/camera.cjs`. Siapkan Node.js, Playwright Core, browser Chromium, dan binary hasil build. Set `LABPASS_BIN` dan `CHROMIUM_BIN` ke path absolut binary masing-masing. Jika Playwright Core dipasang di luar pencarian modul Node, set `PLAYWRIGHT_CORE` ke direktori paket tersebut. Jalankan `node tests/browser/camera.cjs`. Tes memakai kamera virtual dan direktori data sementara.

Kode Flask dan tes Python terdahulu tersimpan di riwayat git repositori ini, sampai commit `8eceb23` (`git checkout 8eceb23`). Hasil pengukuran Python terdahulu ada di `bench/results`.

## Benchmark

Untuk mengukur ulang dengan kode enkripsi Go yang dipakai aplikasi, jalankan `go run ./cmd/bench` dari root repositori (1 KiB sampai 100 MiB, 10 kali, median). Hasilnya (CSV, `tables.md`, dan `cipher_speed.svg`) menimpa `bench/results`. Gunakan `go run ./cmd/bench -quick` untuk uji cepat; hasilnya masuk ke `bench/results/raw` dan tidak di-commit.

## Anggota kelompok

1. Uwais Ahmad                      (5025241103)
2. Nyoman Surya Hutama Andyartha    (5025241093)
3. Willy Dava Nugraha               (5025241090)
4. Bramantya Saputra                (5025241098)
