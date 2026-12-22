import { safeFetch } from '../utils/httpClient.js';

const SENSITIVE_PATHS = [
  {
    path: '/.env',
    severity: 'critical',
    title: 'File .env terekspos ke publik',
    signature: /^(APP_KEY|DB_HOST|DB_PASSWORD|DATABASE_URL|PORT|NODE_ENV)=/m,
    rejectHtml: true,
  },
  {
    path: '/.git/config',
    severity: 'critical',
    title: 'Folder .git/config terekspos ke publik',
    signature: /\[core\]/i,
    rejectHtml: true,
  },
  {
    path: '/robots.txt',
    severity: 'info',
    title: 'File robots.txt ditemukan (periksa apakah ada path sensitif)',
    signature: /(user-agent|disallow):/i,
    rejectHtml: true,
  },
];

export async function checkExposedFiles(origin) {
  const findings = [];
  let score = 100;

  for (const target of SENSITIVE_PATHS) {
    try {
      const url = `${origin}${target.path}`;
      const res = await safeFetch(url, { method: 'GET', redirect: 'manual' });

      if (res.status !== 200) continue;

      const contentType = res.headers.get('content-type') || '';
      if (target.rejectHtml && contentType.includes('text/html')) {
        // Kemungkinan besar halaman custom 404 / SPA fallback
        continue;
      }

      // Ambil potongan awal body saja (hemat memori & aman)
      const bodyText = (await res.text()).slice(0, 2000);

      if (target.signature.test(bodyText)) {
        if (target.severity === 'critical') score -= 45;
        findings.push({
          type: 'EXPOSED_FILE',
          severity: target.severity,
          title: target.title,
          path: target.path,
          recommendation: `Segera blokir akses publik ke ${target.path} melalui konfigurasi web server atau pindahkan file dari root folder publik.`,
        });
      }
    } catch {
      // Skip jika timeout atau koneksi ditolak
    }
  }

  return { module: 'exposedFiles', score: Math.max(0, score), findings };
}