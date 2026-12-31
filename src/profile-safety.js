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
  if(!/^https:\/\//i.test(value))return '';
  try {
    const url=new URL(value);
    return url.protocol==='https:'&&url.hostname&&!url.username&&!url.password&&url.href.length<=2048?url.href:'';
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
export function readProfile(value,{allowPrivate=false}={}) {
  if(!record(value)||!record(value.appearance)||!record(value.seo)||!Array.isArray(value.links)||value.links.length>30)return null;
  const a=value.appearance,s=value.seo;
  if(!bounded(value.name,60)||(!allowPrivate&&!value.name.trim())||!bounded(value.username,40)||!bounded(value.bio,240)||!bounded(value.role,80)||!bounded(value.location,80)||!bool(value.available)||!bounded(value.availability,60)||!['dark','light'].includes(a.defaultTheme)||!color.test(a.background)||!color.test(a.lightBackground)||!color.test(a.accent)||!range(a.bannerDesktop,0,100)||!range(a.bannerMobile,0,100)||!range(a.gradient,0,100)||!range(a.glass,8,90)||!range(a.blur,0,40)||!['none','rain','snow','orbs'].includes(a.effect)||!['intensity','speed','size','opacity'].every(k=>range(a[k],1,100))||!bounded(s.title,100)||!bounded(s.description,200))return null;
  const ids=new Set();
  const links=[];
  for(const l of value.links) {
    if(!record(l)||typeof l.id!=='string'||!new RegExp('^'+uuid+'$','i').test(l.id)||ids.has(l.id)||!bounded(l.title,60)||!bounded(l.subtitle,100)||!bounded(l.url,2048)||!bool(l.visible)||!bool(l.featured))return null;
    ids.add(l.id);
    if(!allowPrivate && (!l.visible || !safeLinkUrl(l.url)))continue;
    links.push({id:l.id,title:l.title,subtitle:l.subtitle,url:l.url,icon:icons.has(l.icon)?l.icon:'link',customIcon:safeImagePath(l.customIcon,allowPrivate),visible:l.visible,featured:l.featured});
  }
  return {name:value.name,username:value.username,bio:value.bio,role:value.role,location:value.location,available:value.available,availability:value.availability,avatar:safeImagePath(value.avatar,allowPrivate),links,
    appearance:{defaultTheme:a.defaultTheme,background:a.background,lightBackground:a.lightBackground,accent:a.accent,banner:safeImagePath(a.banner,allowPrivate),bannerDesktop:a.bannerDesktop,bannerMobile:a.bannerMobile,gradient:a.gradient,liquidGlass:a.liquidGlass!==false,buttonFinish:['glass','matte','metal'].includes(a.buttonFinish)?a.buttonFinish:undefined,glass:a.glass,blur:a.blur,effect:a.effect,intensity:a.intensity,speed:a.speed,size:a.size,opacity:a.opacity},
    seo:{title:s.title,description:s.description,image:safeImagePath(s.image,allowPrivate)}};
}
