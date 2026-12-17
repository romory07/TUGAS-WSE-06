// Jalankan dengan: node --env-file=.env client.cjs
// Untuk sertifikat self-signed lokal, atur NODE_EXTRA_CA_CERTS sebelum proses Node dimulai.
const BASE = 'https://localhost:3443';
const API_KEY = process.env.API_KEY;
const checks = [];

async function send(method, path, body, headers = {}) {
  const response = await fetch(BASE + path, {
    method,
    headers: {
      Accept: 'application/json', ...headers,
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' })
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    signal: AbortSignal.timeout(5000)
  });
  const raw = await response.text();
  let payload = null;
  if (raw) { try { payload = JSON.parse(raw); } catch {} }
  return {
    status: response.status, payload,
    location: response.headers.get('location'), raw
  };
}

function record(label, got, expected) {
  const pass = got === expected;
  checks.push(pass);
  console.log(`${pass ? 'PASS' : 'FAIL'} ${label}: ${got} (harapan ${expected})`);
}

async function login(username, password) {
  return send('POST', '/auth/login', { username, password },
    { 'x-api-key': API_KEY });
}

async function main() {
  record('Tanpa token', (await send('GET', '/api/buku')).status, 401);
  record('API key salah', (await send('POST', '/auth/login',
    { username: 'admin', password: process.env.ADMIN_PASSWORD },
    { 'x-api-key': 'salah' })).status, 401);
  const reader = await login('pembaca', process.env.READER_PASSWORD);
  record('Login pembaca', reader.status, 200);
  if (reader.status !== 200) throw new Error('Login pembaca gagal, periksa .env');
  const r = { Authorization: `Bearer ${reader.payload.data.access_token}` };
  record('Pembaca membaca', (await send('GET', '/api/buku', undefined, r)).status, 200);
  record('Pembaca ditolak membuat', (await send('POST', '/api/buku',
    { judul: 'Tidak boleh', tersedia: true }, r)).status, 403);
  const admin = await login('admin', process.env.ADMIN_PASSWORD);
  record('Login admin', admin.status, 200);
  if (admin.status !== 200) throw new Error('Login admin gagal, periksa .env');
  const a = { Authorization: `Bearer ${admin.payload.data.access_token}` };
  const created = await send('POST', '/api/buku',
    { judul: 'Keamanan API Dasar', tersedia: true }, a);
  record('Admin membuat buku', created.status, 201);
  if (created.status === 201) {
    const id = created.payload.data.id;
    record('Header Location', created.location, `/api/buku/${id}`);
    record('Admin menghapus', (await send('DELETE', `/api/buku/${id}`, undefined, a)).status, 204);
  }
  record('Validasi tipe', (await send('POST', '/api/buku',
    { judul: 'Tidak valid', tersedia: 'true' }, a)).status, 400);
  record('Logout admin', (await send('POST', '/auth/logout', undefined, a)).status, 204);
  record('Token dicabut', (await send('GET', '/api/buku', undefined, a)).status, 401);
  console.log(`HASIL: ${checks.filter(Boolean).length}/${checks.length} lulus`);
  if (checks.some((x) => !x)) process.exitCode = 1;
}

main().catch((err) => { console.error('GAGAL:', err.message); process.exitCode = 1; });
