import { createHash } from 'node:crypto';

// Hash of the single intentional JSON-LD block in index.html. Updating the
// block intentionally requires updating this value AND vercel.json; the build
// and tests refuse any accidental change or additional inline script.
export const JSON_LD_HASH = "'sha256-LBPON/KOvHhDYHo/PLk/j5vgDKIwy223hBeF0eHAm+o='";
export const PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), display-capture=(), browsing-topics=()';
export const HSTS_VALUE = 'max-age=63072000';

export const CSP_DIRECTIVES = Object.freeze({
  'default-src': ["'self'"],
  'script-src': ["'self'", JSON_LD_HASH],
  'script-src-attr': ["'none'"],
  'style-src': ["'self'"],
  'style-src-elem': ["'self'"],
  // React applies controlled CSS custom properties for colors and themes.
  // This exception is confined to style attributes, not script execution.
  'style-src-attr': ["'unsafe-inline'"],
  'img-src': ["'self'", 'blob:', 'data:'],
  'font-src': ["'self'"],
  'connect-src': ["'self'"],
  'object-src': ["'none'"],
  'base-uri': ["'self'"],
  'frame-ancestors': ["'none'"],
  'frame-src': ["'none'"],
  'form-action': ["'self'"],
  'worker-src': ["'self'"],
  'media-src': ["'self'"],
  'manifest-src': ["'self'"],
});
export const CSP = Object.entries(CSP_DIRECTIVES).map(([key, values]) => [key, ...values].join(' ')).join('; ');

export function assertJsonLdHash(html) {
  const inline = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)]
    .filter(([, attrs]) => !/\bsrc\s*=/i.test(attrs));
  if (inline.length !== 1 || !/^\s*type\s*=\s*["']application\/ld\+json["']\s*$/i.test(inline[0][1])) {
    throw new Error('Expected exactly one audited JSON-LD inline script.');
  }
  const actual = "'sha256-" + createHash('sha256').update(inline[0][2], 'utf8').digest('base64') + "'";
  if (actual !== JSON_LD_HASH) throw new Error('JSON-LD changed: review and regenerate the explicit CSP hash.');
}

export function helmetSecurityOptions(secure) {
  const directives = Object.fromEntries(Object.entries(CSP_DIRECTIVES).map(([key, values]) => [key, [...values]]));
  return {
    contentSecurityPolicy: secure ? { useDefaults: false, directives } : false,
    strictTransportSecurity: secure ? { maxAge: 63072000, includeSubDomains: false, preload: false } : false,
    xFrameOptions: { action: 'deny' },
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    crossOriginEmbedderPolicy: false,
  };
}
