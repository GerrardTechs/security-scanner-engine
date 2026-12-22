import { safeFetch } from '../utils/httpClient.js';

const REQUIRED_HEADERS = [
  { key: 'strict-transport-security', label: 'HSTS', severity: 'high' },
  { key: 'content-security-policy', label: 'CSP', severity: 'high' },
  { key: 'x-frame-options', label: 'X-Frame-Options', severity: 'medium' },
  { key: 'x-content-type-options', label: 'X-Content-Type-Options', severity: 'medium' },
  { key: 'referrer-policy', label: 'Referrer-Policy', severity: 'low' },
];

export async function checkHeaders(origin) {
  const findings = [];
  const present = [];
  let score = 100;

  try {
    const res = await safeFetch(origin, { method: 'GET' });
    const headers = res.headers;

    for (const item of REQUIRED_HEADERS) {
      const value = headers.get(item.key);
      if (value) {
        present.push({ header: item.label, value });
      } else {
        const penalty = item.severity === 'high' ? 20 : item.severity === 'medium' ? 10 : 5;
        score -= penalty;
        findings.push({
          type: 'MISSING_HEADER',
          severity: item.severity,
          title: `Header ${item.label} tidak ditemukan`,
          recommendation: `Tambahkan header ${item.label} pada konfigurasi web server (Nginx/Apache/framework).`,
        });
      }
    }

    // Cek information disclosure
    const serverHeader = headers.get('server');
    const poweredBy = headers.get('x-powered-by');
    if (poweredBy || (serverHeader && /\d+\.\d+/.test(serverHeader))) {
      score -= 5;
      findings.push({
        type: 'INFO_DISCLOSURE',
        severity: 'low',
        title: 'Server membocorkan versi software',
        evidence: [serverHeader, poweredBy].filter(Boolean).join(' | '),
        recommendation: 'Sembunyikan header X-Powered-By dan detail versi pada header Server.',
      });
    }

    return { module: 'headers', score: Math.max(0, score), present, findings };
  } catch (err) {
    return { module: 'headers', score: 0, error: err.message, findings: [] };
  }
}