const allowed=(value,keys)=>value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).every(key=>keys.includes(key));
const types=(value,keys)=>allowed(value,Object.keys(keys))&&Object.entries(value).every(([key,v])=>typeof v===keys[key]&&(typeof v!=='number'||Number.isFinite(v)));
const strings=keys=>Object.fromEntries(keys.split(' ').map(key=>[key,'string']));
const numbers=keys=>Object.fromEntries(keys.split(' ').map(key=>[key,'number']));
const booleans=keys=>Object.fromEntries(keys.split(' ').map(key=>[key,'boolean']));
const main={...strings('name username bio role location availability avatar'),available:'boolean'};
const link={...strings('id title subtitle url icon customIcon'),...booleans('visible featured')};
const appearance={...strings('defaultTheme background lightBackground accent banner buttonFinish effect'),...numbers('bannerDesktop bannerMobile gradient glass blur intensity speed size opacity'),liquidGlass:'boolean'};
const seo=strings('title description image');
function profile(value){
 if(value===null)return true;
 if(!allowed(value,[...Object.keys(main),'appearance','seo','links']))return false;
 const fields=Object.fromEntries(Object.entries(value).filter(([key])=>Object.hasOwn(main,key)));
 return types(fields,main)&&(!Object.hasOwn(value,'appearance')||types(value.appearance,appearance))&&
   (!Object.hasOwn(value,'seo')||types(value.seo,seo))&&(!Object.hasOwn(value,'links')||(Array.isArray(value.links)&&value.links.every(row=>types(row,link))));
}
export function ownExportJson(value){
 const keys=['ok','version','account','profile','publishedProfile','profileDates','mediaIncluded'];
 if(!allowed(value,keys)||keys.some(key=>!Object.hasOwn(value,key))||value.ok!==true||value.version!==1||value.mediaIncluded!==false||
    !types(value.account,strings('email created_at email_confirmed_at'))||!types(value.profileDates,strings('updated_at published_at published_username'))||
    !profile(value.profile)||!profile(value.publishedProfile))throw new Error('O servidor não confirmou o formato dos dados.');
 const {version,account,profile:ownProfile,publishedProfile,profileDates,mediaIncluded}=value;
 return JSON.stringify({version,account,profile:ownProfile,publishedProfile,profileDates,mediaIncluded},null,2);
}
