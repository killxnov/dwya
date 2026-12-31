import { z } from 'zod';
import { safeImagePath, safeLinkUrl } from '../src/profile-safety.js';
import { isLegacyUsername, usernameError } from '../src/username-rules.js';

// Retired icon names stay readable/savable for existing profiles; the UI falls back to Link.
export const icons = ['instagram', 'github', 'linkedin', 'youtube', 'twitter', 'mail', 'globe', 'figma', 'music', 'dribbble', 'link', 'coffee', 'twitch', 'discord', 'spotify', 'applemusic'];
const text = (max) => z.string().trim().max(max);
const image = z.string().max(200).refine(v => v === '' || /^\/(?:uploads\/[a-f0-9-]+\.webp|images\/[a-z-]+\.(?:webp|svg|png)|(?:media|api\/profile-settings\/media)\/[a-f0-9-]+\/[a-f0-9-]+\.webp)$/.test(v), 'Selecione uma imagem enviada ao servidor.');
export function isSafeLink(value) {
  if(typeof value !== 'string' || !safeLinkUrl(value) || /[\u0000-\u001f\u007f]/.test(value))return false;
  try {
    const url=new URL(value);
    if(url.protocol==='https:')return Boolean(url.hostname&&!url.username&&!url.password);
    if(url.protocol==='mailto:')return !url.search&&!url.hash&&/^[^\s@%/?#]+@[^\s@%/?#]+\.[^\s@%/?#]+$/.test(url.pathname);
    return false;
  } catch{return false;}
}
const color = z.string().regex(/^#[\da-fA-F]{6}(?:[\da-fA-F]{2})?$/, 'Cor inválida.');
const number = (min, max) => z.number().min(min).max(max);
export const usernameSchema = z.string().trim().superRefine((name, ctx) => {
  const message = usernameError(name);
  if (message) ctx.addIssue({ code: 'custom', message });
}).transform(name => name.toLowerCase());

// Compatibility for reading and logging in to existing accounts only.
export const existingUsernameSchema = usernameSchema.or(z.string().trim().refine(isLegacyUsername));
export const profileWriteSchema = currentUsername => profileSchema.extend({
  username: typeof currentUsername === 'string' && isLegacyUsername(currentUsername)
    ? usernameSchema.or(z.literal(currentUsername)) : usernameSchema,
});
export const profileSchema = z.object({
  name: text(60).min(1), username: usernameSchema, bio: text(240), role: text(80), location: text(80), available: z.boolean(), availability: text(60), avatar: image,
  links: z.array(z.object({ id: z.string().uuid(), title: text(60).min(1), subtitle: text(100), url: z.string().max(2048).refine(isSafeLink, 'Use um endereço HTTPS ou e-mail válido, sem credenciais.'), icon: z.enum(icons), customIcon: image, visible: z.boolean(), featured: z.boolean() })).max(30),
  appearance: z.object({ defaultTheme: z.enum(['dark', 'light']), background: color, lightBackground: color, accent: color, banner: image, bannerDesktop: number(0, 100), bannerMobile: number(0, 100), gradient: number(0, 100), liquidGlass: z.boolean().default(true), buttonFinish: z.enum(['glass', 'matte', 'metal']).optional(), glass: number(8, 90), blur: number(0, 40), effect: z.enum(['none', 'rain', 'snow', 'orbs']), intensity: number(1, 100), speed: number(1, 100), size: number(1, 100), opacity: number(1, 100) }),
  seo: z.object({ title: text(100).min(1), description: text(200), image }),
}).strict();

export const initialProfile = {
  name: 'Alex Morgan', username: 'alexmorgan', role: 'Designer & desenvolvedor', location: 'São Paulo, Brasil', bio: 'Transformando ideias em experiências digitais.\nDesign, código e um pouco de curiosidade.', available: true, availability: 'Disponível para novos projetos', avatar: '/images/avatar.webp',
  links: [
    { id: 'e39cb12d-43d9-4ca9-b4d0-e7ae4561f001', title: 'Meu portfólio', subtitle: 'Ideias que viram experiências.', url: 'https://www.behance.net/', icon: 'globe', customIcon: '', visible: true, featured: true },
    ...[['Instagram', 'Fragmentos do meu dia', 'https://www.instagram.com/', 'instagram'], ['GitHub', 'Ideias em código', 'https://github.com/', 'github'], ['LinkedIn', 'Vamos nos conectar', 'https://www.linkedin.com/', 'linkedin'], ['Meu site', 'Projetos em destaque', 'https://example.com/', 'globe'], ['YouTube', 'Processo, ideias e criação', 'https://www.youtube.com/', 'youtube'], ['Vamos conversar', 'Uma boa ideia começa com um oi', 'mailto:hello@example.com', 'mail']].map((l, i) => ({ id: `e39cb12d-43d9-4ca9-b4d0-e7ae4561f00${i + 2}`, title: l[0], subtitle: l[1], url: l[2], icon: l[3], customIcon: '', visible: true, featured: false }))
  ],
  appearance: { defaultTheme: 'dark', background: '#000000', lightBackground: '#f2f2f2', accent: '#ffffff', banner: '/images/mountains.webp', bannerDesktop: 48, bannerMobile: 48, gradient: 85, liquidGlass: true, glass: 36, blur: 18, effect: 'orbs', intensity: 18, speed: 20, size: 32, opacity: 12 },
  seo: { title: 'Alex Morgan — Design, código e conexões', description: 'Designer e desenvolvedor. Conheça meu trabalho, acompanhe minhas ideias e vamos criar algo juntos.', image: '/images/mountains.webp' }
};


function imagesOf(profile) {
  if(!profile||!Array.isArray(profile.links)||!profile.appearance||!profile.seo)return [];
  return [profile.avatar,profile.appearance.banner,profile.seo.image,...profile.links.map(link=>link.customIcon)];
}
const mediaReference = /^\/(?:media|api\/profile-settings\/media)\/([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})\/([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})\.webp$/;
export function validateOwnedImages(profile, owner) {
  if(!profile||typeof owner!=='string')return false;
  return imagesOf(profile).every(value=>value===''||/^\/images\/(?:avatar\.webp|mountains\.webp|dwya-social\.png)$/.test(value)||mediaReference.exec(value)?.[1]===owner);
}
export function sanitizePublishedProfile(payload, username){
  if(!payload||typeof payload!=='object'||Array.isArray(payload)||!Array.isArray(payload.links)||payload.links.length>30||!payload.appearance||!payload.seo)return null;
  // Preserve candidate fail-closed staging protection; sanitize other legacy unsafe image references
  // and strip unknown public fields as in the deployed hotfix (never mutate stored data).
  let data;
  try {
    data=structuredClone(payload);
    data.links=data.links.filter(link=>link?.visible===true).map(link=>{
      if(typeof link.url==='string'&&/^http:\/\//i.test(link.url))link.url='https://'+link.url.slice(7);
      return link;
    }).filter(link=>isSafeLink(link.url));
    if(imagesOf(data).some(value=>typeof value==='string'&&value.startsWith('/api/')))return null;
    data.avatar=safeImagePath(data.avatar);
    data.appearance.banner=safeImagePath(data.appearance.banner);
    data.seo.image=safeImagePath(data.seo.image);
    data.links=data.links.map(link=>({...link,url:safeLinkUrl(link.url),customIcon:safeImagePath(link.customIcon)}));
  }catch{return null;}
  const result=profileWriteSchema(username).strip().safeParse(data);
  if(!result.success||result.data.username!==username||imagesOf(result.data).some(v=>v.startsWith('/api/')))return null;
  return result.data;
}
