// test-matrix.cjs
// Script untuk menguji seluruh 15 skenario keamanan API sesuai Tabel Modul Bagian O
const fs = require('node:fs');

const BASE = 'https://localhost:3443';
const API_KEY = process.env.API_KEY;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const READER_PASSWORD = process.env.READER_PASSWORD;

async function sendRaw(method, path, body, headers = {}, isJson = true) {
  let reqHeaders = { ...headers };
  let reqBody = body;

  if (isJson && body !== undefined && typeof body === 'object') {
    reqHeaders['Content-Type'] = 'application/json';
    reqBody = JSON.stringify(body);
  }

  const response = await fetch(BASE + path, {
    method,
    headers: reqHeaders,
    body: reqBody,
    signal: AbortSignal.timeout(5000)
  });

  const raw = await response.text();
  let payload = null;
  try {
    payload = JSON.parse(raw);
  } catch {
    payload = raw.slice(0, 150);
  }

  return {
    status: response.status,
    headers: Object.fromEntries(response.headers.entries()),
    payload,
    raw: raw.slice(0, 200)
  };
}

async function login(username, password, apiKey = API_KEY) {
  return sendRaw('POST', '/auth/login', { username, password }, { 'x-api-key': apiKey });
}

async function run() {
  const results = [];

  console.log('=== MEMULAI PENGUJIAN 15 SKENARIO KEAMANAN API ===\n');

  // Siapkan token pembaca dan admin untuk pengujian
  const loginReaderRes = await login('pembaca', READER_PASSWORD);
  const readerToken = loginReaderRes.payload?.data?.access_token;

  const loginAdminRes = await login('admin', ADMIN_PASSWORD);
  const adminToken = loginAdminRes.payload?.data?.access_token;

  // 01: GET /api/buku tanpa Authorization
  {
    const res = await sendRaw('GET', '/api/buku');
    results.push({
      no: '01',
      skenario: 'GET /api/buku tanpa Authorization',
      harapan: '401 TOKEN_REQUIRED',
      kontrolRisiko: 'Broken authentication (OWASP API2)',
      statusAktual: res.status,
      kodeError: res.payload?.error?.code || '-',
      pesanError: res.payload?.error?.message || '-',
      lulus: res.status === 401 && res.payload?.error?.code === 'TOKEN_REQUIRED',
      keterangan: 'Request ditolak karena header Authorization tidak dikirimkan.'
    });
  }

  // 02: Login dengan x-api-key salah
  {
    const res = await sendRaw('POST', '/auth/login', { username: 'admin', password: ADMIN_PASSWORD }, { 'x-api-key': 'kunci_salah_12345' });
    results.push({
      no: '02',
      skenario: 'Login dengan x-api-key salah',
      harapan: '401 INVALID_API_KEY',
      kontrolRisiko: 'Identitas aplikasi (API Key)',
      statusAktual: res.status,
      kodeError: res.payload?.error?.code || '-',
      pesanError: res.payload?.error?.message || '-',
      lulus: res.status === 401 && res.payload?.error?.code === 'INVALID_API_KEY',
      keterangan: 'Aplikasi pemanggil tidak memiliki identitas terdaftar yang valid.'
    });
  }

  // 03: Login dengan password salah
  {
    const res = await login('admin', 'PasswordSalahTotal123');
    results.push({
      no: '03',
      skenario: 'Login dengan password salah',
      harapan: '401 INVALID_CREDENTIALS',
      kontrolRisiko: 'Verifikasi password (scrypt timingSafeEqual)',
      statusAktual: res.status,
      kodeError: res.payload?.error?.code || '-',
      pesanError: res.payload?.error?.message || '-',
      lulus: res.status === 401 && res.payload?.error?.code === 'INVALID_CREDENTIALS',
      keterangan: 'Verifikasi kriptografi scrypt gagal mencocokkan password pengguna.'
    });
  }

  // 05: Reader POST /api/buku
  {
    const res = await sendRaw('POST', '/api/buku', { judul: 'Buku Penetrasi', tersedia: true }, {
      'Authorization': `Bearer ${readerToken}`
    });
    results.push({
      no: '05',
      skenario: 'Reader POST /api/buku',
      harapan: '403 FORBIDDEN',
      kontrolRisiko: 'Broken function-level authorization (OWASP API5)',
      statusAktual: res.status,
      kodeError: res.payload?.error?.code || '-',
      pesanError: res.payload?.error?.message || '-',
      lulus: res.status === 403 && res.payload?.error?.code === 'FORBIDDEN',
      keterangan: 'Identitas valid tapi role reader tidak memiliki izin operasi tulis (POST).'
    });
  }

  // 06: Admin POST body tersedia string
  {
    const res = await sendRaw('POST', '/api/buku', { judul: 'Buku Tipe Salah', tersedia: 'true' }, {
      'Authorization': `Bearer ${adminToken}`
    });
    results.push({
      no: '06',
      skenario: 'Admin POST body tersedia string',
      harapan: '400 INVALID_BOOK',
      kontrolRisiko: 'Validasi input / mass assignment (OWASP API3)',
      statusAktual: res.status,
      kodeError: res.payload?.error?.code || '-',
      pesanError: res.payload?.error?.message || '-',
      lulus: res.status === 400 && res.payload?.error?.code === 'INVALID_BOOK',
      keterangan: 'Tipe data tersedia wajib boolean, string ditolak oleh validasi skema.'
    });
  }

  // 07: GET /api/buku/abc dengan token
  {
    const res = await sendRaw('GET', '/api/buku/abc', undefined, {
      'Authorization': `Bearer ${readerToken}`
    });
    results.push({
      no: '07',
      skenario: 'GET /api/buku/abc dengan token',
      harapan: '400 INVALID_ID',
      kontrolRisiko: 'Validasi parameter URL',
      statusAktual: res.status,
      kodeError: res.payload?.error?.code || '-',
      pesanError: res.payload?.error?.message || '-',
      lulus: res.status === 400 && res.payload?.error?.code === 'INVALID_ID',
      keterangan: 'Parameter ID buku harus berupa integer positif (regex ^[1-9]\\d*$).'
    });
  }

  // 08: GET /api/buku/999 dengan token
  {
    const res = await sendRaw('GET', '/api/buku/999', undefined, {
      'Authorization': `Bearer ${readerToken}`
    });
    results.push({
      no: '08',
      skenario: 'GET /api/buku/999 dengan token',
      harapan: '404 BOOK_NOT_FOUND',
      kontrolRisiko: 'Keberadaan objek katalog',
      statusAktual: res.status,
      kodeError: res.payload?.error?.code || '-',
      pesanError: res.payload?.error?.message || '-',
      lulus: res.status === 404 && res.payload?.error?.code === 'BOOK_NOT_FOUND',
      keterangan: 'Data buku dengan ID 999 tidak ditemukan dalam array repositori.'
    });
  }

  // 09: Token acak atau kedaluwarsa
  {
    const fakeToken = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    const res = await sendRaw('GET', '/api/buku', undefined, {
      'Authorization': `Bearer ${fakeToken}`
    });
    results.push({
      no: '09',
      skenario: 'Token acak atau kedaluwarsa',
      harapan: '401 INVALID_TOKEN',
      kontrolRisiko: 'Manajemen sesi (Session Hash Map)',
      statusAktual: res.status,
      kodeError: res.payload?.error?.code || '-',
      pesanError: res.payload?.error?.message || '-',
      lulus: res.status === 401 && res.payload?.error?.code === 'INVALID_TOKEN',
      keterangan: 'Digest hash token tidak ditemukan di penyimpanan sesi aktif server.'
    });
  }

  // 10: Token setelah logout
  {
    const tempLogin = await login('pembaca', READER_PASSWORD);
    const tempToken = tempLogin.payload?.data?.access_token;
    await sendRaw('POST', '/auth/logout', undefined, { 'Authorization': `Bearer ${tempToken}` });
    const res = await sendRaw('GET', '/api/buku', undefined, { 'Authorization': `Bearer ${tempToken}` });
    results.push({
      no: '10',
      skenario: 'Token setelah logout',
      harapan: '401 INVALID_TOKEN',
      kontrolRisiko: 'Pencabutan sesi aktif (Session Revocation)',
      statusAktual: res.status,
      kodeError: res.payload?.error?.code || '-',
      pesanError: res.payload?.error?.message || '-',
      lulus: res.status === 401 && res.payload?.error?.code === 'INVALID_TOKEN',
      keterangan: 'Sesi token telah dihapus dari Map sesi saat logout, token dicabut.'
    });
  }

  // 11: Content-Type text/plain saat POST admin
  {
    const res = await sendRaw('POST', '/api/buku', 'bukan json tapi text biasa', {
      'Authorization': `Bearer ${adminToken}`,
      'Content-Type': 'text/plain'
    }, false);
    results.push({
      no: '11',
      skenario: 'Content-Type text/plain saat POST admin',
      harapan: '415 UNSUPPORTED_MEDIA_TYPE',
      kontrolRisiko: 'Kontrak media type (Strict MIME check)',
      statusAktual: res.status,
      kodeError: res.payload?.error?.code || '-',
      pesanError: res.payload?.error?.message || '-',
      lulus: res.status === 415 && res.payload?.error?.code === 'UNSUPPORTED_MEDIA_TYPE',
      keterangan: 'Middleware jsonOnly menolak request tanpa header Content-Type application/json.'
    });
  }

  // 12: Body lebih dari 10kb
  {
    const largeBody = { judul: 'A'.repeat(12000), tersedia: true };
    const res = await sendRaw('POST', '/api/buku', largeBody, {
      'Authorization': `Bearer ${adminToken}`
    });
    results.push({
      no: '12',
      skenario: 'Body lebih dari 10kb',
      harapan: '413 PAYLOAD_TOO_LARGE',
      kontrolRisiko: 'Batas resource / DoS (OWASP API4)',
      statusAktual: res.status,
      kodeError: res.payload?.error?.code || '-',
      pesanError: res.payload?.error?.message || '-',
      lulus: res.status === 413 && res.payload?.error?.code === 'PAYLOAD_TOO_LARGE',
      keterangan: 'Express body parser dengan limit 10kb memotong dan menolak payload raksasa.'
    });
  }

  // 13: GET /health
  {
    const res = await sendRaw('GET', '/health');
    results.push({
      no: '13',
      skenario: 'GET /health',
      harapan: '200 {"status":"ok"}',
      kontrolRisiko: 'Observabilitas dasar sistem',
      statusAktual: res.status,
      kodeError: '-',
      pesanError: JSON.stringify(res.payload),
      lulus: res.status === 200 && res.payload?.status === 'ok',
      keterangan: 'Endpoint health check publik mengembalikan respons kesehatan service.'
    });
  }

  // 14: GET /openapi.json
  {
    const res = await sendRaw('GET', '/openapi.json');
    results.push({
      no: '14',
      skenario: 'GET /openapi.json',
      harapan: '200 Dokumen JSON OpenAPI 3.1.0',
      kontrolRisiko: 'Inventaris endpoint & kontrak API (OWASP API9)',
      statusAktual: res.status,
      kodeError: '-',
      pesanError: `openapi: ${res.payload?.openapi}`,
      lulus: res.status === 200 && res.payload?.openapi === '3.1.0',
      keterangan: 'Spesifikasi kontrak keamanan dan dokumentasi OpenAPI 3.1.0 disajikan.'
    });
  }

  // 15: GET /docs/
  {
    const res = await sendRaw('GET', '/docs/');
    const isHtml = res.headers['content-type']?.includes('text/html');
    results.push({
      no: '15',
      skenario: 'GET /docs/',
      harapan: '200 HTML Swagger UI',
      kontrolRisiko: 'Dokumentasi interaktif Swagger',
      statusAktual: res.status,
      kodeError: '-',
      pesanError: `Content-Type: ${res.headers['content-type']}`,
      lulus: res.status === 200 && isHtml,
      keterangan: 'Swagger UI interaktif disajikan oleh engine swagger-ui-express.'
    });
  }

  // 04: 6 percobaan login salah dalam 60 detik dari IP sama (Dijalankan terakhir agar tidak memengaruhi tes lain)
  {
    let lastRes = null;
    for (let i = 0; i < 5; i++) {
      await login('admin', 'PasswordSalahBerulang' + i);
    }
    // Percobaan ke-6
    lastRes = await login('admin', 'PasswordSalahBerulangKeenam');
    results.push({
      no: '04',
      skenario: '6 percobaan login salah dalam 60 detik dari IP sama',
      harapan: '429 TOO_MANY_ATTEMPTS',
      kontrolRisiko: 'Brute force sederhana (OWASP API4)',
      statusAktual: lastRes.status,
      kodeError: lastRes.payload?.error?.code || '-',
      pesanError: lastRes.payload?.error?.message || '-',
      lulus: lastRes.status === 429 && lastRes.payload?.error?.code === 'TOO_MANY_ATTEMPTS',
      keterangan: 'Rate limit login berbasis IP menahan serangan brute force credential.'
    });
  }

  // Sort kembali sesuai urutan nomor 01 - 15
  results.sort((a, b) => parseInt(a.no) - parseInt(b.no));

  console.log('No | Skenario | Harapan | Aktual | Status | Kontrol/Risiko');
  console.log('---|----------|---------|--------|--------|---------------');
  for (const r of results) {
    console.log(`${r.no} | ${r.skenario} | ${r.harapan} | ${r.statusAktual} ${r.kodeError} | ${r.lulus ? 'PASS' : 'FAIL'} | ${r.kontrolRisiko}`);
  }

  const passedCount = results.filter(r => r.lulus).length;
  console.log(`\nTOTAL PENGUJIAN: ${passedCount}/${results.length} LULUS`);

  fs.writeFileSync('bukti/hasil-matriks-15.json', JSON.stringify(results, null, 2));
  console.log('Hasil pengujian matriks disimpan di: bukti/hasil-matriks-15.json');
  if (passedCount !== results.length) process.exitCode = 1;
}

run().catch((err) => { console.error(err); process.exitCode = 1; });
