import { safeImagePath } from './profile-safety.js';

const uuid='[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}';
const mediaPattern=new RegExp(`^/media/(${uuid})/(${uuid})\\.webp$`);
const record=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);

// Variants are an optional read-only projection from the server. Do not derive
// URLs from filenames or accept variant URLs from editable profile fields.
export function readPublicMediaVariants(profile, raw) {
  const output=Object.create(null);
  if(!record(raw))return output;
  const parents=new Set([profile?.avatar,profile?.appearance?.banner]);
  for(const parent of parents) {
    const original=typeof parent==='string'&&mediaPattern.exec(parent);
    if(!original||!safeImagePath(parent)||!Object.hasOwn(raw,parent))continue;
    const entries=raw[parent];
    if(!Array.isArray(entries)||entries.length<2||entries.length>4)continue;
    const widths=new Set(),urls=new Set(),safe=[];
    let valid=true;
    for(const entry of entries) {
      if(!record(entry)||typeof entry.url!=='string'||
          !Number.isInteger(entry.width)||entry.width<64||entry.width>1920||
          widths.has(entry.width)||urls.has(entry.url)||
          (entry.url!==parent&&(![192,256,640,1024].includes(entry.width)||entry.url!==parent+'?w='+entry.width))) {
        valid=false;break;
      }
      widths.add(entry.width);urls.add(entry.url);
      safe.push({url:entry.url,width:entry.width});
    }
    if(!valid||!urls.has(parent))continue;
    safe.sort((a,b)=>a.width-b.width);
    // The optimized original remains the maximum candidate for desktop.
    if(safe.at(-1).url!==parent)continue;
    output[parent]=safe;
  }
  return output;
}

export function publicImageResponsiveAttributes(profile, raw, parent, kind) {
  if(!['banner','avatar'].includes(kind))return {};
  const expected=kind==='banner'?profile?.appearance?.banner:profile?.avatar;
  if(parent!==expected||!parent)return {};
  const variants=readPublicMediaVariants(profile,raw)[parent];
  if(!variants)return {};
  return {
    srcSet:variants.map(entry=>`${entry.url} ${entry.width}w`).join(', '),
    sizes:kind==='banner'?'100vw':'100px',
  };
}
