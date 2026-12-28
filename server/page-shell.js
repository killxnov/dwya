import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { safeImagePath, safeLinkUrl, linkDestination, safeSocialIcon } from '../src/profile-safety.js';
import { getProfileTheme } from '../src/profile-theme.js';
import { getProfileButtonFinish } from '../src/profile-button-finish.js';
import { publicImageResponsiveAttributes } from '../src/profile-media.js';

export const readBuiltPage = () => readFile(path.join(process.cwd(), 'dist/index.html'), 'utf8');

const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, character => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[character]);

export const SITE_ADMIN_PATH = '/gerenciar-site';
export const CANONICAL_SITE_ORIGIN = 'https://www.dwya.lat';

function replaceSection(html, start, end, value) {
  // Literal delimiters: no regex backtracking, including malformed long shells.
  const from = html.indexOf(start);
  if (from < 0) throw new Error('Invalid page shell');
  const to = html.indexOf(end, from + start.length);
  if (to < 0) throw new Error('Invalid page shell');
  return html.slice(0, from) + value + html.slice(to + end.length);
}

function metadata(html, title, tags, fallback = '') {
  const withoutHomeMeta = replaceSection(html, '<!--site-meta-->', '<!--/site-meta-->', tags);
  const withFallback = replaceSection(withoutHomeMeta, '<!--home-fallback-->', '<!--/home-fallback-->', fallback);
  return replaceSection(withFallback, '<title>', '</title>', '<title>' + escapeHtml(title) + '</title>');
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

function canonicalOrigin(value) {
  try {
    const url = new URL(value);
    if (url.origin !== value || !['https:', 'http:'].includes(url.protocol)) return '';
    return url.origin;
  } catch { return ''; }
}

const publicImage = value => safeImagePath(value, false);
const roundIcons = new Set(['instagram', 'github', 'linkedin', 'youtube', 'twitter', 'dribbble', 'figma', 'music', 'twitch', 'discord', 'spotify', 'applemusic']);
const number = (value, fallback, min, max) => typeof value === 'number' && Number.isFinite(value) && value >= min && value <= max ? value : fallback;

function responsiveHtml(profile, variants, image, kind) {
  const {srcSet,sizes}=publicImageResponsiveAttributes(profile,variants,image,kind);
  return srcSet ? ' srcset="' + escapeHtml(srcSet) + '" sizes="' + escapeHtml(sizes) + '"' : '';
}

function publicProfileFallback(profile, username, name, mediaVariants) {
  // This is the same public projection used by the interactive profile. Never use drafts.
  const a = profile.appearance || {};
  const { mode, background, canvas } = getProfileTheme(a);
  const finish = getProfileButtonFinish(a);
  const accent = typeof a.accent === 'string' && /^#[0-9a-f]{6}(?:[0-9a-f]{2})?$/i.test(a.accent) ? a.accent : '#cccccc';
  const variables = '--profile-canvas:' + canvas + ';--page-bg:' + background + ';--accent:' + accent
    + ';--glass-alpha:' + number(a.glass,36,8,90)/400 + ';--glass-blur:' + number(a.blur,18,0,40) + 'px'
    + ';--banner-position:' + number(a.bannerDesktop,48,0,100) + '%;--banner-mobile:' + number(a.bannerMobile,48,0,100)
    + '%;--gradient:' + number(a.gradient,85,0,100)/100;
  const avatar = publicImage(profile.avatar);
  const banner = publicImage(a.banner);
  const initials = name.split(' ').map(part => part[0]).slice(0, 2).join('');
  const portrait = avatar ? '<img class="avatar" itemprop="image" width="100" height="100" alt="Foto de ' + escapeHtml(name) + '" src="' + escapeHtml(avatar) + '"' + responsiveHtml(profile, mediaVariants, avatar, 'avatar') + ' fetchpriority="high">' : '<div class="avatar avatar-fallback">' + escapeHtml(initials) + '</div>';
  const links = (Array.isArray(profile.links) ? profile.links : []).slice(0, 30).filter(link => link?.visible === true).map(link => {
    const url = safeLinkUrl(link.url);
    if (!url) return '';
    const variant = link.featured ? 'featured-card' : roundIcons.has(safeSocialIcon(link.icon, url)) ? 'round-social' : '';
    const css = ['social-card', finish==='glass' ? 'glass' : '', variant].filter(Boolean).join(' ');
    const destination = linkDestination(url);
    const title = String(link.title || destination);
    const icon = publicImage(link.customIcon);
    const iconMarkup = icon ? '<img class="custom-icon" alt="" width="24" height="24" src="' + escapeHtml(icon) + '">' : escapeHtml(title.slice(0,2).toUpperCase());
    const copy = link.featured ? '<div class="featured-copy"><span class="featured-eyebrow">' + escapeHtml(title) + '</span><h2>' + escapeHtml(link.subtitle || '') + '</h2><span class="featured-cta">Explore meu trabalho</span></div>' :
      '<span class="social-icon" aria-hidden="true">' + iconMarkup + '</span><div class="social-copy"><h2>' + escapeHtml(title) + '</h2>' + (link.subtitle ? '<p>' + escapeHtml(link.subtitle) + '</p>' : '') + '</div>';
    return '<a class="' + css + '" href="' + escapeHtml(url) + '" target="_blank" rel="noopener noreferrer ugc nofollow" title="' + escapeHtml(destination) + '" aria-label="' + escapeHtml(title + ' - destino: ' + destination + ' (abre em nova aba)') + '">' + copy + '</a>';
  }).join('');
  return '<div class="profile-page" data-theme="' + mode + '" data-profile-surface="' + finish + '" style="' + escapeHtml(variables) + '">'
    + '<a class="skip-link" href="#profile-content">Pular para o conteúdo</a><div class="landscape" aria-hidden="true">'
    + (banner ? '<img src="' + escapeHtml(banner) + '"' + responsiveHtml(profile, mediaVariants, banner, 'banner') + ' alt="" fetchpriority="high">' : '') + '<div class="landscape-shade"></div></div>'
    + '<header class="corner-nav" data-align="start"><a class="corner-nav-link" href="/">Home</a></header><div class="site-header" aria-hidden="true"></div>'
    + '<main id="profile-content" class="profile-content" itemscope itemtype="https://schema.org/ProfilePage"><section class="identity" aria-labelledby="profile-name" itemprop="mainEntity" itemscope itemtype="https://schema.org/Person">'
    + '<div class="avatar-wrap">' + portrait + '</div><div class="profile-handle" itemprop="alternateName">@' + escapeHtml(username) + '</div><h1 id="profile-name"><span itemprop="name">' + escapeHtml(name) + '</span><span class="name-period">.</span></h1>'
    + '<p class="profile-role">' + escapeHtml(profile.role) + '</p><p class="bio" itemprop="description">' + escapeHtml(profile.bio) + '</p><div class="profile-details">'
    + (profile.location ? '<span>' + escapeHtml(profile.location) + '</span>' : '') + (profile.location && profile.available ? '<i></i>' : '') + (profile.available ? '<span><b class="status-dot"></b>' + escapeHtml(profile.availability) + '</span>' : '')
    + '</div></section><section class="connections" aria-label="Redes sociais e links"><div class="links-grid profile-link-grid">' + links + '</div>'
    + (links ? '' : '<p class="empty-links">Novas conexões em breve.</p>') + '</section><small class="profile-external-note">Links de terceiros são fornecidos pelo proprietário do perfil.</small><nav class="profile-legal-links" aria-label="Documentos legais"><a href="/privacidade">Privacidade</a><a href="/termos">Termos</a></nav></main></div>';
}

export function profileDocument(html, profile, username, origin, mediaVariants) {
  const seo = profile.seo || {};
  const name = String(profile.name || seo.title || 'dwya');
  const title = String(seo.title || name).trim() || name;
  const description = String(seo.description || '').trim()
    || String(profile.bio || profile.role || '').trim().slice(0, 200)
    || 'Conheça o perfil de ' + name + ' (@' + username + ') no dwya.';
  const siteOrigin = canonicalOrigin(origin);
  const url = siteOrigin ? siteOrigin + '/' + encodeURIComponent(username) : '';
  const headed = value => escapeHtml(value);
  const image = publicImage(seo.image) || publicImage(profile.avatar);
  const imageUrl = image && siteOrigin ? siteOrigin + image : '';
  const tags = '<meta name="description" content="' + headed(description) + '"><meta property="og:title" content="' + headed(title) + '"><meta property="og:description" content="' + headed(description) + '"><meta property="og:type" content="profile"><meta property="og:site_name" content="dwya"><meta property="og:locale" content="pt_BR">'
    + (url ? '<meta property="og:url" content="' + headed(url) + '"><link rel="canonical" href="' + headed(url) + '">' : '')
    + '<meta name="twitter:card" content="' + (publicImage(seo.image) && imageUrl ? 'summary_large_image' : 'summary') + '"><meta name="twitter:title" content="' + headed(title) + '"><meta name="twitter:description" content="' + headed(description) + '">'
    + (imageUrl ? '<meta property="og:image" content="' + headed(imageUrl) + '"><meta property="og:image:alt" content="' + headed(name) + '"><meta name="twitter:image" content="' + headed(imageUrl) + '">' : '');
  return metadata(html, name, tags, publicProfileFallback(profile, username, name, mediaVariants))
    .replace('<div id="root">', '<div id="root" data-dwya-ssr-profile>');
}
