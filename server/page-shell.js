import { readFile } from 'node:fs/promises';
import path from 'node:path';

export const readBuiltPage = () => readFile(path.join(process.cwd(), 'dist/index.html'), 'utf8');

const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, character => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[character]);

export const SITE_ADMIN_PATH = '/gerenciar-site';

function metadata(html, title, tags) {
  return html.replace(/<!--site-meta-->(?:[\s\S]*?<!--\/site-meta-->)?/, () => tags)
    .replace(/<!--home-fallback-->[\s\S]*?<!--\/home-fallback-->/, '')
    .replace(/<title>.*?<\/title>/, () => `<title>${escapeHtml(title)}</title>`);
}

export function notFoundDocument(html) {
  return metadata(html, 'Página não encontrada | dwya', '<meta name="robots" content="noindex, nofollow">')
    .replace('<div id="root">', '<div id="root" data-dwya-page="not-found">');
}

export function privateDocument(html, title = 'dwya') {
  return metadata(html, title, '<meta name="robots" content="noindex, nofollow">');
}

export function adminDocument(html) {
  return metadata(html, 'Administração do site | dwya', '<meta name="robots" content="noindex, nofollow">');
}

export function profileDocument(html, profile, username, origin) {
  const seo = profile.seo || {};
  const url = origin ? origin + '/' + encodeURIComponent(username) : '';
  const escapedUrl = escapeHtml(url);
  const tags = `<meta name="description" content="${escapeHtml(seo.description)}"><meta property="og:title" content="${escapeHtml(seo.title)}"><meta property="og:description" content="${escapeHtml(seo.description)}"><meta property="og:type" content="profile"><meta property="og:site_name" content="dwya">${url ? `<meta property="og:url" content="${escapedUrl}"><link rel="canonical" href="${escapedUrl}">` : ''}<meta name="twitter:card" content="summary_large_image">${origin && seo.image ? `<meta property="og:image" content="${escapeHtml(origin + seo.image)}">` : ''}`;
  return metadata(html, profile.name || seo.title || 'dwya', tags);
}
