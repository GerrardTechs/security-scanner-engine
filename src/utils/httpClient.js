import { assertSafeTarget } from './ssrfGuard.js';

export async function safeFetch(url, options = {}) {
  const maxRedirects = options.maxRedirects ?? 3;
  let currentUrl = url;
  let redirectsLeft = maxRedirects;

  while (true) {
    // Validasi SSRF pada URL awal maupun setiap URL hasil redirect
    await assertSafeTarget(currentUrl);

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), options.timeout || 8000);

    try {
      const response = await fetch(currentUrl, {
        ...options,
        signal: controller.signal,
        redirect: 'manual', // Jangan biarkan fetch mengikuti redirect secara otomatis
        headers: {
          'User-Agent': 'SafeHealthCheckScanner/1.0 (+https://example.com/bot)',
          ...options.headers,
        },
      });

      const isRedirect = [301, 302, 303, 307, 308].includes(response.status);
      const followRedirect = options.redirect !== 'manual';

      if (isRedirect && followRedirect && redirectsLeft > 0) {
        const location = response.headers.get('location');
        if (!location) return response;

        currentUrl = new URL(location, currentUrl).href;
        redirectsLeft -= 1;
        continue;
      }

      return response;
    } finally {
      clearTimeout(timeoutId);
    }
  }
}