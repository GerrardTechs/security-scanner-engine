export function normalizeUrl(input) {
    let formatted = input.trim();
    if (!/^https?:\/\//i.test(formatted)) {
      formatted = `https://${formatted}`;
    }
    const url = new URL(formatted);
    return {
      origin: url.origin,
      hostname: url.hostname,
      href: url.href,
    };
  }