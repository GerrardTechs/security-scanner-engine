import { normalizeUrl } from './utils/normalizeUrl.js';
import { assertSafeTarget } from './utils/ssrfGuard.js';
import { checkHeaders } from './scanners/headers.js';
import { checkSSL } from './scanners/ssl.js';
import { checkDNS } from './scanners/dns.js';
import { checkExposedFiles } from './scanners/exposedFiles.js';

export async function runSecurityScan(rawUrl) {
  const { origin, hostname } = normalizeUrl(rawUrl);

  // Validasi SSRF paling awal sebelum membuka koneksi TLS/HTTP apa pun
  await assertSafeTarget(origin);

  const [headers, ssl, dns, exposedFiles] = await Promise.all([
    checkHeaders(origin),
    checkSSL(hostname),
    checkDNS(hostname),
    checkExposedFiles(origin),
  ]);

function getGrade(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

  const totalScore = Math.round(
    headers.score * 0.3 +
    ssl.score * 0.25 +
    dns.score * 0.15 +
    exposedFiles.score * 0.3
  );

  return {
    target: origin,
    scannedAt: new Date().toISOString(),
    overallScore: totalScore,
    grade: getGrade(totalScore),
    results: { headers, ssl, dns, exposedFiles },
  };
}