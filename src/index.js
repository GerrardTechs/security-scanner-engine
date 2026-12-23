import { normalizeUrl } from './utils/normalizeUrl.js';
import { assertSafeTarget } from './utils/ssrfGuard.js';
import { checkHeaders } from './scanners/headers.js';
import { checkSSL } from './scanners/ssl.js';
import { checkDNS } from './scanners/dns.js';
import { checkExposedFiles } from './scanners/exposedFiles.js';
import { scanWebHygiene } from './scanners/webHygiene.js';

function getGrade(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

export async function runSecurityScan(rawUrl) {
  const { origin, hostname } = normalizeUrl(rawUrl);

  // Validasi SSRF paling awal sebelum membuka koneksi TLS/HTTP apa pun
  await assertSafeTarget(origin);

  const [headers, ssl, dns, exposedFiles, webHygiene] = await Promise.all([
    checkHeaders(origin),
    checkSSL(hostname),
    checkDNS(hostname),
    checkExposedFiles(origin),
    scanWebHygiene(origin),
  ]);

  const totalScore = Math.round(
    headers.score * 0.25 +
    ssl.score * 0.20 +
    dns.score * 0.15 +
    exposedFiles.score * 0.20 +
    webHygiene.score * 0.20
  );

  return {
    target: origin,
    scannedAt: new Date().toISOString(),
    overallScore: totalScore,
    grade: getGrade(totalScore),
    results: { headers, ssl, dns, exposedFiles, webHygiene },
  };
}