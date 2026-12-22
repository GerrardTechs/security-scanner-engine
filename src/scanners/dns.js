import dns from 'node:dns/promises';

export async function checkDNS(hostname) {
  const rootDomain = hostname.replace(/^www\./i, '');
  const findings = [];
  let score = 100;
  let spfRecord = null;
  let dmarcRecord = null;

  try {
    const txtRecords = await dns.resolveTxt(rootDomain);
    const flatTxt = txtRecords.map((chunks) => chunks.join(''));
    spfRecord = flatTxt.find((r) => r.startsWith('v=spf1')) || null;
  } catch {
    // Abaikan jika tidak ada TXT record
  }

  if (!spfRecord) {
    score -= 25;
    findings.push({
      type: 'MISSING_SPF',
      severity: 'medium',
      title: 'Record SPF tidak ditemukan',
      recommendation: 'Tambahkan DNS TXT record SPF untuk mencegah email spoofing atas nama domain Anda.',
    });
  }

  try {
    const dmarcRecords = await dns.resolveTxt(`_dmarc.${rootDomain}`);
    const flatDmarc = dmarcRecords.map((chunks) => chunks.join(''));
    dmarcRecord = flatDmarc.find((r) => r.startsWith('v=DMARC1')) || null;
  } catch {
    // Abaikan jika _dmarc tidak ada
  }

  if (!dmarcRecord) {
    score -= 25;
    findings.push({
      type: 'MISSING_DMARC',
      severity: 'medium',
      title: 'Record DMARC tidak ditemukan',
      recommendation: 'Tambahkan TXT record di _dmarc.' + rootDomain + ' (minimal policy p=none atau p=quarantine).',
    });
  }

  return {
    module: 'dns',
    score: Math.max(0, score),
    meta: { spfRecord, dmarcRecord },
    findings,
  };
}