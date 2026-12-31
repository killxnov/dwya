import {safeImagePath,safeLinkUrl} from './profile-safety.js';
import {usernameError,isLegacyUsername} from './username-rules.js';
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
export const WHOLE_PROFILE='whole_profile';
export const WHOLE_REFERENCE=Object.freeze({kind:WHOLE_PROFILE});
export function normalizeReportUsername(value){return typeof value==='string'?value.trim().replace(/^@/,'').toLowerCase():'';}
export function readReportVersion(value){return typeof value==='string'&&uuid.test(value)?value.toLowerCase():null;}
export function reportContext(profile,version){
 const username=normalizeReportUsername(profile?.username),observedVersion=readReportVersion(version);
 if(!observedVersion||!username||(usernameError(username)&&!isLegacyUsername(username)))return null;
 const items=[{key:WHOLE_PROFILE,label:'Perfil inteiro',reference:WHOLE_REFERENCE}];
 const add=(key,label,reference)=>items.push({key,label,reference});
 for(const [field,label] of [['name','Nome'],['bio','Biografia'],['role','Descrição da atividade'],['location','Localização'],['availability','Disponibilidade']]){if(typeof profile[field]==='string'&&profile[field].trim()&&(field!=='availability'||profile.available===true))add('text:'+field,label,{kind:'profile_text',field});}
 for(const [field,label,media] of [['avatar','Foto de perfil',profile.avatar],['banner','Banner',profile.appearance?.banner],['seo_image','Imagem de compartilhamento',profile.seo?.image]])if(safeImagePath(media,false))add('media:'+field,label,{kind:'profile_media',field});
 const visible=(Array.isArray(profile.links)?profile.links:[]).filter(link=>link?.visible===true&&safeLinkUrl(link.url)&&typeof link.id==='string'&&uuid.test(link.id));
 const counts=new Map();for(const link of visible){const id=link.id.toLowerCase();counts.set(id,(counts.get(id)||0)+1);}
 let index=0;for(const link of visible){index++;const linkId=link.id.toLowerCase();if(counts.get(linkId)!==1)continue;add('link:'+linkId,'Link '+index,{kind:'link',linkId});if(safeImagePath(link.customIcon,false))add('icon:'+linkId,'Ícone do link '+index,{kind:'link_icon',linkId});}
 return {username,observedVersion,items};
}
export function reportReference(context,username,selected){
 if(!context||context.username!==normalizeReportUsername(username)||!readReportVersion(context.observedVersion))return {reference:WHOLE_REFERENCE};
 const item=context.items.find(item=>item.key===selected);return {observedVersion:context.observedVersion,reference:item?.reference||WHOLE_REFERENCE};
}
