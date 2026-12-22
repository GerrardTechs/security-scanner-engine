import dns from 'node:dns/promises';
import net from 'node:net';

/**
 * Mengecek apakah sebuah alamat IPv4 termasuk rentang privat/lokal/metadata.
 */
function isPrivateIPv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true; // Tolak jika format tidak valid
  }

  const [a, b] = parts;

  return (
    a === 0 ||                                // 0.0.0.0/8 (Current network)
    a === 10 ||                               // 10.0.0.0/8 (Private network)
    a === 127 ||                              // 127.0.0.0/8 (Loopback)
    (a === 100 && b >= 64 && b <= 127) ||     // 100.64.0.0/10 (Carrier-grade NAT)
    (a === 169 && b === 254) ||               // 169.254.0.0/16 (Link-local / Cloud Metadata AWS/GCP)
    (a === 172 && b >= 16 && b <= 31) ||      // 172.16.0.0/12 (Private network)
    (a === 192 && b === 168) ||               // 192.168.0.0/16 (Private network)
    (a === 192 && b === 0 && parts[2] === 2) || // 192.0.2.0/24 (TEST-NET-1)
    a >= 224                                  // 224.0.0.0+ (Multicast & Reserved)
  );
}

/**
 * Mengecek apakah sebuah alamat IPv6 termasuk rentang privat/lokal/mapped IPv4.
 */
function isPrivateIPv6(ip) {
  const normalized = ip.toLowerCase();

  // Tangani IPv4-mapped IPv6 seperti ::ffff:127.0.0.1
  if (normalized.startsWith('::ffff:')) {
    const mappedV4 = normalized.slice(7);
    if (net.isIPv4(mappedV4)) {
      return isPrivateIPv4(mappedV4);
    }
  }

  return (
    normalized === '::1' ||                   // Loopback
    normalized === '::' ||                    // Unspecified
    normalized.startsWith('fc') ||            // fc00::/7 (Unique local)
    normalized.startsWith('fd') ||            // fc00::/7 (Unique local)
    normalized.startsWith('fe80:') ||         // fe80::/10 (Link-local)
    normalized.startsWith('ff')               // ff00::/8 (Multicast)
  );
}

export function isPrivateIP(ip) {
  const ipVersion = net.isIP(ip);
  if (ipVersion === 4) return isPrivateIPv4(ip);
  if (ipVersion === 6) return isPrivateIPv6(ip);
  return true; // Tolak jika bukan IP valid
}

/**
 * Memvalidasi URL target dan melakukan DNS resolution untuk memastikan
 * tidak ada satu pun IP tujuan yang mengarah ke jaringan internal.
 */
export async function assertSafeTarget(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error('SSRF_BLOCKED: Format URL tidak valid.');
  }

  // 1. Hanya izinkan protokol http dan https
  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new Error(`SSRF_BLOCKED: Protokol ${url.protocol} tidak diizinkan.`);
  }

  // 2. Blokir port sensitif (misal: SSH 22, DB 3306/5432, Redis 6379)
  const allowedPorts = new Set(['', '80', '443']);
  if (!allowedPorts.has(url.port)) {
    throw new Error(`SSRF_BLOCKED: Port ${url.port} tidak diizinkan untuk pemindaian.`);
  }

  const hostname = url.hostname.replace(/^\[|\]$/g, ''); // Bersihkan bracket IPv6

  // 3. Blokir nama host lokal umum secara langsung
  if (hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    throw new Error('SSRF_BLOCKED: Target mengarah ke hostname lokal.');
  }

  // 4. Jika input sudah berupa IP literal, langsung validasi
  if (net.isIP(hostname) !== 0) {
    if (isPrivateIP(hostname)) {
      throw new Error(`SSRF_BLOCKED: IP ${hostname} termasuk jaringan privat/terlarang.`);
    }
    return { url, resolvedIPs: [hostname] };
  }

  // 5. Lakukan DNS resolution untuk domain (IPv4 & IPv6)
  let addresses = [];
  try {
    addresses = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new Error(`SSRF_BLOCKED: Domain ${hostname} gagal di-resolve melalui DNS.`);
  }

  if (addresses.length === 0) {
    throw new Error(`SSRF_BLOCKED: Tidak ada alamat IP yang ditemukan untuk ${hostname}.`);
  }

  // Tolak jika salah satu IP hasil resolve adalah IP privat
  for (const record of addresses) {
    if (isPrivateIP(record.address)) {
      throw new Error(
        `SSRF_BLOCKED: Domain ${hostname} mengarah ke IP privat/terlarang (${record.address}).`
      );
    }
  }

  return { url, resolvedIPs: addresses.map((a) => a.address) };
}