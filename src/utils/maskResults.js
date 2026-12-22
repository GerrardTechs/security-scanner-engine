/**
 * Menyembunyikan detail sensitif (evidence, path, recommendation)
 * jika laporan belum dibayar (isUnlocked === false).
 */
export function maskPaidDetails(results) {
    if (!results) return null;
  
    const masked = structuredClone(results);
  
    for (const key of Object.keys(masked)) {
      if (Array.isArray(masked[key]?.findings)) {
        masked[key].findings = masked[key].findings.map((finding) => ({
          type: finding.type,
          severity: finding.severity,
          title: finding.title,
          locked: true,
        }));
      }
    }
  
    return masked;
  }