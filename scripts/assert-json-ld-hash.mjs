import { createHash } from 'node:crypto';
import { parse } from 'parse5';
import { JSON_LD_HASH } from '../server/security-headers.js';

const HTML_NAMESPACE = 'http://www.w3.org/1999/xhtml';

// Build-time assertion for our own static Vite output, never a sanitizer.
// Parse HTML with browser-compatible semantics and hash the exact source text.
export function assertJsonLdHash(html) {
  if (typeof html !== 'string' || Buffer.byteLength(html, 'utf8') > 2 * 1024 * 1024) {
    throw new Error('Invalid static HTML input.');
  }
  const document = parse(html, {
    sourceCodeLocationInfo: true,
    scriptingEnabled: true,
    onParseError(error) {
      throw new Error('Malformed static HTML: ' + error.code);
    },
  });
  const inline = [];
  const pending = [document];
  while (pending.length) {
    const node = pending.pop();
    for (const child of node.childNodes ?? []) pending.push(child);
    if (node.content) pending.push(node.content); // inspect template content too
    if (node.tagName !== 'script') continue;

    const loc = node.sourceCodeLocation;
    if (node.namespaceURI !== HTML_NAMESPACE || !loc?.startTag || !loc?.endTag) {
      throw new Error('Unexpected or malformed script element in static HTML.');
    }
    const content = html.slice(loc.startTag.endOffset, loc.endTag.startOffset);
    const attrs = node.attrs ?? [];
    const src = attrs.find(attr => attr.name === 'src' && !attr.namespace && !attr.prefix);
    if (src) {
      // An actual src attribute, never a substring such as data-src or quoted text.
      // Require a non-empty source and forbid hidden inline bodies.
      if (!src.value.trim() || content.trim()) {
        throw new Error('Expected external script with an empty inline body.');
      }
      continue;
    }
    inline.push({ node, attrs, content });
  }
  const script = inline[0];
  if (inline.length !== 1 || script.node.parentNode?.tagName !== 'head' ||
      script.attrs.length !== 1 || script.attrs[0].name !== 'type' ||
      script.attrs[0].value !== 'application/ld+json') {
    throw new Error('Expected exactly one audited JSON-LD inline script.');
  }
  const actual = "'sha256-" + createHash('sha256').update(script.content, 'utf8').digest('base64') + "'";
  if (actual !== JSON_LD_HASH) throw new Error('JSON-LD changed: review and regenerate the explicit CSP hash.');
}
