# Praktikum 06 - Keamanan Dasar Web Service

Proyek lokal pendidikan, tidak layak dipublikasi tanpa hardening produksi.

## Persiapan
1. Node.js 24.x, npm, OpenSSL, VS Code.
2. `npm ci` atau `npm install express@5.3.0 swagger-ui-express@5.0.1 --save-exact`.
3. Salin `.env.example` menjadi `.env`, lalu isi rahasia sendiri.
4. Buat sertifikat lokal:
   `openssl req -x509 -newkey rsa:2048 -sha256 -days 7 -nodes -keyout certs/localhost.key -out certs/localhost.crt -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"`
5. `npm run docs`, lalu `npm start`.
6. Akses `https://localhost:3443/docs` hanya setelah memasang trust sertifikat **khusus lingkungan lokal**, atau gunakan client yang mempercayai CA lokal sesuai kebijakan kelas.
7. Jalankan pengujian otomatis dari terminal kedua: `node --env-file=.env client.cjs` (set `NODE_EXTRA_CA_CERTS` terlebih dahulu).

## Akun kelas
Username `admin` / `pembaca`; password dibaca dari `.env` dan tidak disimpan di kode. Token opaque berlaku 15 menit, tersimpan di memori proses.

## Batas desain
Belum ada database, audit trail formal, secret manager, persistent sessions, penjadwalan rotasi kunci, rate limiting terdistribusi, atau PKI publik. Jangan commit `.env` dan sertifikat private key.
