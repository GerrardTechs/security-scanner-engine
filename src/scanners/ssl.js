import tls from 'node:tls';

export function checkSSL(hostname, port = 443) {
  return new Promise((resolve) => {
    const findings = [];
    let score = 100;

    const socket = tls.connect(
      { host: hostname, port, servername: hostname, rejectUnauthorized: false, timeout: 6000 },
      () => {
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();
        const authorized = socket.authorized;

        socket.end();

        if (!cert || Object.keys(cert).length === 0) {
          return resolve({
            module: 'ssl',
            score: 0,
            findings: [{ type: 'NO_CERT', severity: 'critical', title: 'Sertifikat SSL tidak ditemukan' }],
          });
        }

        const validTo = new Date(cert.valid_to);
        const daysRemaining = Math.floor((validTo.getTime() - Date.now()) / (1000 * 60 * 60 * 24));

        if (!authorized) {
          score -= 40;
          findings.push({
            type: 'SSL_UNTRUSTED',
            severity: 'high',
            title: 'Sertifikat SSL tidak tervalidasi / self-signed',
            evidence: socket.authorizationError,
          });
        }

        if (daysRemaining < 0) {
          score = 0;
          findings.push({ type: 'SSL_EXPIRED', severity: 'critical', title: 'Sertifikat SSL sudah kedaluwarsa' });
        } else if (daysRemaining < 30) {
          score -= 20;
          findings.push({
            type: 'SSL_EXPIRING_SOON',
            severity: 'medium',
            title: `Sertifikat SSL akan berakhir dalam ${daysRemaining} hari`,
          });
        }

        if (protocol === 'TLSv1' || protocol === 'TLSv1.1') {
          score -= 30;
          findings.push({
            type: 'OLD_TLS',
            severity: 'high',
            title: `Server masih menggunakan protokol usang (${protocol})`,
            recommendation: 'Nonaktifkan TLS 1.0/1.1 dan gunakan minimal TLS 1.2 atau 1.3.',
          });
        }

        resolve({
          module: 'ssl',
          score: Math.max(0, score),
          meta: { issuer: cert.issuer?.O, validTo: cert.valid_to, daysRemaining, protocol },
          findings,
        });
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({ module: 'ssl', score: 0, error: 'SSL connection timeout', findings: [] });
    });

    socket.on('error', (err) => {
      resolve({ module: 'ssl', score: 0, error: err.message, findings: [] });
    });
  });
}