// Client-side defense in depth. Authorization and canonical validation are server duties.
const uuid='[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}';
const publicMedia=new RegExp(`^/media/${uuid}/${uuid}\\.webp$`,'i');
const privateMedia=new RegExp(`^/api/profile-settings/media/${uuid}/${uuid}\\.webp$`,'i');
const localUpload=new RegExp(`^/uploads/${uuid}\\.webp$`,'i');
const safeAsset=/^\/images\/(?:avatar\.webp|mountains\.webp|dwya-social\.png)$/;
const color=/^#[\da-f]{6}(?:[\da-f]{2})?$/i;
const icons=new Set(['instagram','github','linkedin','youtube','twitter','mail','globe','figma','music','dribbble','link','coffee','twitch','discord','spotify','applemusic']);
const bounded=(v,n)=>typeof v==='string' && v.length<=n;
const bool=v=>typeof v==='boolean';
const range=(v,min,max)=>typeof v==='number' && Number.isFinite(v) && v>=min && v<=max;
const record=v=>!!v && typeof v==='object' && !Array.isArray(v);
export function safeImagePath(value, allowPrivate = false) {
  if(typeof value!=='string'||value.length>250)return '';
  return publicMedia.test(value)||localUpload.test(value)||safeAsset.test(value)||(allowPrivate&&privateMedia.test(value))?value:'';
}
export function safeLinkUrl(value) {
  if(typeof value!=='string'||!value||value.length>2048||/[\u0000-\u0020\u007f\\]/.test(value))return '';
  if(/^mailto:/i.test(value)) {
    const address=value.slice(7);
    return /^[^\s@?&#%<>]+@[^\s@?&#%<>]+\.[^\s@?&#%<>]+$/.test(address)?'mailto:'+address:'';
  }
  if(!/^https?:\/\//i.test(value))return '';
  try {
    const url=new URL(value);
    return ['https:','http:'].includes(url.protocol)&&url.hostname&&!url.username&&!url.password&&url.href.length<=2048?url.href:'';
  }catch{return '';}
}
export function linkDestination(value) {
  const href=safeLinkUrl(value);
  if(!href)return '';
  return href.startsWith('mailto:')?href.slice(7):new URL(href).host;
}
const brandHosts={
 instagram:['instagram.com'],github:['github.com'],linkedin:['linkedin.com'],youtube:['youtube.com','youtu.be'],twitter:['x.com','twitter.com'],
 dribbble:['dribbble.com'],figma:['figma.com'],twitch:['twitch.tv'],discord:['discord.com','discord.gg'],spotify:['spotify.com'],applemusic:['music.apple.com']
};
export function safeSocialIcon(icon,value){
 const approved=Object.hasOwn(brandHosts,icon)?brandHosts[icon]:null;
 if(!approved)return icons.has(icon)?icon:'link';
 const url=safeLinkUrl(value);
 if(!url||url.startsWith('mailto:'))return 'link';
 const host=new URL(url).hostname.toLowerCase();
 return approved.some(domain=>host===domain||host.endsWith('.'+domain))?icon:'link';
}
