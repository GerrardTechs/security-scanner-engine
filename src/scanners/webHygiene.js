/**
 * Modul Web Hygiene & Passive Vulnerability Audit (PortSwigger-Inspired)
 * Memeriksa:
 * 1. Information Disclosure (Header, Meta Generator, Komentar HTML Sensitif)
 * 2. Hardcoded Secret / API Key Leak di HTML
 * 3. Cookie Security Flags (HttpOnly, Secure, SameSite)
 * 4. HTML Passive Audit (Mixed Content, Insecure Form, Missing SRI)
 * 5. CSRF Form Protection Indicator
 * 6. Advanced CORS Misconfiguration (Arbitrary Origin, Origin: null, Subdomain Bypass)
 */

const SECRET_PATTERNS = [
    { name: 'Google API Key', regex: /AIza[0-9A-Za-z\-_]{35}/g, severity: 'medium' },
    { name: 'AWS Access Key ID', regex: /AKIA[0-9A-Z]{16}/g, severity: 'critical' },
    { name: 'Stripe Live Secret Key', regex: /sk_live_[0-9a-zA-Z]{24,}/g, severity: 'critical' },
    { name: 'GitHub Personal Access Token', regex: /ghp_[0-9a-zA-Z]{36}/g, severity: 'critical' },
    { name: 'Slack Token', regex: /xox[baprs]-[0-9a-zA-Z-]{10,48}/g, severity: 'high' },
    { name: 'Private Key Block', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, severity: 'critical' },
  ];
  
  const SENSITIVE_COMMENT_KEYWORDS =
    /\b(todo|fixme|hack|password|passwd|pwd|secret|apikey|api_key|token|admin|staging|debug|internal|credential|db_pass)\b/i;
  
  function maskSecret(val) {
    if (!val || val.length <= 12) return '***';
    return `${val.slice(0, 6)}***${val.slice(-4)}`;
  }
  
  async function probeCors(targetUrl, originHeader) {
    try {
      const res = await fetch(targetUrl, {
        method: 'GET',
        redirect: 'follow',
        signal: AbortSignal.timeout(7000),
        headers: {
          'User-Agent': 'SafeScan-AuditBot/1.0',
          Origin: originHeader,
        },
      });
      return {
        origin: originHeader,
        acao: res.headers.get('access-control-allow-origin'),
        acac: res.headers.get('access-control-allow-credentials'),
      };
    } catch {
      return null;
    }
  }
  
  export async function scanWebHygiene(targetUrl) {
    const findings = [];
    let score = 100;
  
    const deduct = (severity) => {
      const map = { critical: 30, high: 20, medium: 10, low: 5, info: 0 };
      score = Math.max(0, score - (map[severity] ?? 0));
    };
  
    const parsedUrl = new URL(targetUrl);
    const isHttps = parsedUrl.protocol === 'https:';
  
    try {
      // 1. Fetch halaman utama
      const res = await fetch(targetUrl, {
        method: 'GET',
        redirect: 'follow',
        signal: AbortSignal.timeout(10000),
        headers: { 'User-Agent': 'SafeScan-AuditBot/1.0' },
      });
  
      // Batasi parsing HTML maksimal 250KB agar ringan & aman dari ReDoS
      const rawHtml = await res.text();
      const html = rawHtml.slice(0, 250_000);
  
      // --- A. INFORMATION DISCLOSURE (Header & Meta) ---
      const poweredBy = res.headers.get('x-powered-by');
      if (poweredBy) {
        deduct('low');
        findings.push({
          type: 'info_disclosure_powered_by',
          severity: 'low',
          title: `Header X-Powered-By mengekspos teknologi server (${poweredBy})`,
          evidence: `X-Powered-By: ${poweredBy}`,
          recommendation: 'Hapus header X-Powered-By agar penyerang tidak mudah menargetkan celah spesifik framework/bahasa server.',
        });
      }
  
      const serverHeader = res.headers.get('server');
      if (serverHeader && /\/[\d.]+/.test(serverHeader)) {
        deduct('low');
        findings.push({
          type: 'info_disclosure_server_version',
          severity: 'low',
          title: `Versi web server terekspos di header Server (${serverHeader})`,
          evidence: `Server: ${serverHeader}`,
          recommendation: 'Sembunyikan nomor versi pada header Server di konfigurasi web server.',
        });
      }
  
      const generatorMatch = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i);
      if (generatorMatch?.[1]) {
        deduct('low');
        findings.push({
          type: 'info_disclosure_generator',
          severity: 'low',
          title: `Tag meta generator mengekspos versi CMS (${generatorMatch[1]})`,
          evidence: `<meta name="generator" content="${generatorMatch[1]}">`,
          recommendation: 'Hapus meta tag generator agar versi CMS/framework tidak mudah diidentifikasi secara otomatis.',
        });
      }
  
      // --- B. HTML COMMENTS & SECRET LEAK SCANNER (PortSwigger Info Disclosure) ---
      const commentMatches = [...html.matchAll(/<!--([\s\S]*?)-->/g)];
      const sensitiveComments = commentMatches
        .map((m) => m[1].trim())
        .filter((c) => c.length > 3 && c.length < 300 && SENSITIVE_COMMENT_KEYWORDS.test(c));
  
      if (sensitiveComments.length > 0) {
        deduct('low');
        findings.push({
          type: 'html_sensitive_comment',
          severity: 'low',
          title: `Ditemukan ${sensitiveComments.length} komentar HTML yang berpotensi membocorkan catatan internal`,
          evidence: sensitiveComments.slice(0, 2).map((c) => `<!-- ${c.slice(0, 120)} -->`).join('\n'),
          recommendation: 'Hapus komentar developer (TODO, debug, kredensial, path internal) dari kode HTML produksi.',
        });
      }
  
      for (const pattern of SECRET_PATTERNS) {
        const matches = html.match(pattern.regex);
        if (matches && matches.length > 0) {
          const uniqueMasked = [...new Set(matches)].slice(0, 3).map(maskSecret);
          deduct(pattern.severity);
          findings.push({
            type: 'hardcoded_secret_leak',
            severity: pattern.severity,
            title: `Potensi kebocoran ${pattern.name} pada kode sumber publik`,
            evidence: `Terdeteksi (${matches.length}): ${uniqueMasked.join(', ')}`,
            recommendation: `Segera cabut/rotasi ${pattern.name} tersebut dan pindahkan penyimpanan secret ke environment variable di sisi server.`,
          });
        }
      }
  
      // --- C. COOKIE SECURITY AUDIT ---
      const rawCookies =
        typeof res.headers.getSetCookie === 'function'
          ? res.headers.getSetCookie()
          : res.headers.get('set-cookie')
            ? [res.headers.get('set-cookie')]
            : [];
  
      for (const cookieStr of rawCookies) {
        const cookieName = cookieStr.split('=')[0]?.trim() || 'unknown';
        const lower = cookieStr.toLowerCase();
        const missingFlags = [];
  
        if (!lower.includes('httponly')) missingFlags.push('HttpOnly');
        if (isHttps && !lower.includes('secure')) missingFlags.push('Secure');
        if (!lower.includes('samesite=')) missingFlags.push('SameSite');
  
        if (missingFlags.length > 0) {
          deduct('medium');
          findings.push({
            type: 'insecure_cookie',
            severity: 'medium',
            title: `Cookie "${cookieName}" tidak memiliki flag keamanan (${missingFlags.join(', ')})`,
            evidence: `Set-Cookie: ${cookieName}=*** (Kurang: ${missingFlags.join(', ')})`,
            recommendation: `Tambahkan atribut ${missingFlags.join(', ')} pada cookie "${cookieName}" untuk mencegah pencurian sesi via XSS/CSRF.`,
          });
        }
      }
  
      // --- D. HTML PASSIVE AUDIT (Mixed Content, Insecure Form, Missing SRI) ---
      if (isHttps) {
        const mixedMatches = html.match(/<(?:script|iframe|link)[^>]+(?:src|href)=["']http:\/\/[^"']+["']/gi);
        if (mixedMatches && mixedMatches.length > 0) {
          deduct('high');
          findings.push({
            type: 'mixed_content',
            severity: 'high',
            title: `Terdeteksi ${mixedMatches.length} aset aktif dimuat melalui HTTP tidak terenkripsi (Mixed Content)`,
            evidence: mixedMatches.slice(0, 3).join('\n'),
            recommendation: 'Ubah semua URL aset eksternal (script, CSS, iframe) dari http:// menjadi https://.',
          });
        }
  
        const insecureForms = html.match(/<form[^>]+action=["']http:\/\/[^"']+["']/gi);
        if (insecureForms && insecureForms.length > 0) {
          deduct('high');
          findings.push({
            type: 'insecure_form',
            severity: 'high',
            title: 'Formulir mengirim data ke alamat HTTP tanpa enkripsi',
            evidence: insecureForms[0],
            recommendation: 'Pastikan atribut action pada semua tag <form> menggunakan HTTPS.',
          });
        }
      }
  
      const scriptTags = html.match(/<script[^>]+src=["']https?:\/\/[^"']+["'][^>]*>/gi) || [];
      const externalNoSri = scriptTags.filter((tag) => {
        const srcMatch = tag.match(/src=["'](https?:\/\/[^"']+)["']/i);
        if (!srcMatch) return false;
        try {
          const scriptHost = new URL(srcMatch[1]).hostname;
          return scriptHost !== parsedUrl.hostname && !/integrity=/i.test(tag);
        } catch {
          return false;
        }
      });
  
      if (externalNoSri.length > 0) {
        deduct('low');
        findings.push({
          type: 'missing_sri',
          severity: 'low',
          title: `${externalNoSri.length} script eksternal (CDN) tidak menggunakan Subresource Integrity (SRI)`,
          evidence: externalNoSri.slice(0, 2).join('\n'),
          recommendation: 'Tambahkan atribut integrity="sha384-..." dan crossorigin="anonymous" pada script dari CDN pihak ketiga.',
        });
      }
  
      // --- E. CSRF FORM PROTECTION INDICATOR (PortSwigger CSRF) ---
      const formBlocks = html.match(/<form\b[^>]*>[\s\S]*?<\/form>/gi) || [];
      const postFormsNoToken = formBlocks.filter((formHtml) => {
        const openTag = formHtml.match(/<form\b[^>]*>/i)?.[0] || '';
        const isPost = /method\s*=\s*["']?post["']?/i.test(openTag);
        if (!isPost) return false;
        const hasCsrfInput = /<input[^>]+(?:csrf|xsrf|_token|authenticity_token|nonce)[^>]*>/i.test(formHtml);
        return !hasCsrfInput;
      });
  
      if (postFormsNoToken.length > 0) {
        deduct('medium');
        findings.push({
          type: 'csrf_missing_token',
          severity: 'medium',
          title: `Indikator Potensi CSRF: ${postFormsNoToken.length} form POST tidak memiliki hidden anti-CSRF token`,
          evidence: postFormsNoToken[0].match(/<form\b[^>]*>/i)?.[0] || '<form method="POST">',
          recommendation: 'Sertakan token anti-CSRF unik pada setiap form POST dan pastikan cookie sesi menggunakan SameSite=Lax atau Strict.',
        });
      }
  
      // --- F. ADVANCED CORS MISCONFIGURATION (3 Vektor PortSwigger) ---
      const arbitraryOrigin = 'https://evil-safescan-audit.example';
      const prefixBypassOrigin = `https://${parsedUrl.hostname}.evil-safescan-audit.example`;
  
      const [arbitraryRes, nullRes, prefixRes] = await Promise.all([
        probeCors(targetUrl, arbitraryOrigin),
        probeCors(targetUrl, 'null'),
        probeCors(targetUrl, prefixBypassOrigin),
      ]);
  
      if (arbitraryRes?.acao === arbitraryOrigin) {
        const isCritical = arbitraryRes.acac?.toLowerCase() === 'true';
        const sev = isCritical ? 'critical' : 'high';
        deduct(sev);
        findings.push({
          type: 'cors_arbitrary_origin',
          severity: sev,
          title: isCritical
            ? 'CORS Misconfiguration Kritis: Origin sembarang diizinkan dengan Credentials'
            : 'CORS Misconfiguration: Server memantulkan Origin pihak ketiga secara bebas',
          evidence: `Origin: ${arbitraryOrigin}\nAccess-Control-Allow-Origin: ${arbitraryRes.acao}\nAccess-Control-Allow-Credentials: ${arbitraryRes.acac || 'tidak ada'}`,
          recommendation: 'Batasi Access-Control-Allow-Origin hanya ke daftar domain tepercaya (whitelist), jangan memantulkan header Origin secara otomatis.',
        });
      } else if (prefixRes?.acao === prefixBypassOrigin) {
        // Hanya laporkan bypass prefix jika arbitrary origin sebelumnya ditolak (artinya ada regex whitelist yang bocor)
        const isCritical = prefixRes.acac?.toLowerCase() === 'true';
        const sev = isCritical ? 'critical' : 'high';
        deduct(sev);
        findings.push({
          type: 'cors_regex_bypass',
          severity: sev,
          title: 'CORS Whitelist Bypass: Regex validasi Origin menerima domain tiruan berawalan nama domain Anda',
          evidence: `Origin: ${prefixBypassOrigin}\nAccess-Control-Allow-Origin: ${prefixRes.acao}\nAccess-Control-Allow-Credentials: ${prefixRes.acac || 'tidak ada'}`,
          recommendation: 'Gunakan pencocokan exact-match (===) pada daftar Origin tepercaya, bukan regex startsWith/includes.',
        });
      }
  
      if (nullRes?.acao === 'null') {
        const isCritical = nullRes.acac?.toLowerCase() === 'true';
        const sev = isCritical ? 'high' : 'medium';
        deduct(sev);
        findings.push({
          type: 'cors_null_origin',
          severity: sev,
          title: 'CORS Misconfiguration: Server mengizinkan Origin "null" (rentan bypass sandboxed iframe)',
          evidence: `Origin: null\nAccess-Control-Allow-Origin: null\nAccess-Control-Allow-Credentials: ${nullRes.acac || 'tidak ada'}`,
          recommendation: 'Hapus "null" dari daftar Origin yang diizinkan pada konfigurasi CORS server Anda.',
        });
      }
    } catch (err) {
      findings.push({
        type: 'web_hygiene_error',
        severity: 'info',
        title: 'Sebagian pemeriksaan Web Hygiene tidak dapat diselesaikan',
        evidence: err.message,
        recommendation: 'Pastikan website dapat diakses publik tanpa memblokir permintaan HTTP standar.',
      });
    }
  
    return { score, findings };
  }