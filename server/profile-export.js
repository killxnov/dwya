// Export only the fields that belong to the current account's editable/public document.
// Legacy malformed JSON is never reflected wholesale, and media bytes are not included.
const profileShape={name:'string',username:'string',bio:'string',role:'string',location:'string',available:'boolean',availability:'string',avatar:'string'};
const linkShape={id:'string',title:'string',subtitle:'string',url:'string',icon:'string',customIcon:'string',visible:'boolean',featured:'boolean'};
const appearanceShape={defaultTheme:'string',background:'string',lightBackground:'string',accent:'string',banner:'string',bannerDesktop:'number',bannerMobile:'number',gradient:'number',liquidGlass:'boolean',buttonFinish:'string',glass:'number',blur:'number',effect:'string',intensity:'number',speed:'number',size:'number',opacity:'number'};
const seoShape={title:'string',description:'string',image:'string'};
function fields(input,shape){
 const output={};
 if(!input||typeof input!=='object'||Array.isArray(input))return output;
 for(const [key,type] of Object.entries(shape)){
  if(!Object.hasOwn(input,key))continue;
  const value=input[key];
  if(typeof value===type&&(type!=='number'||Number.isFinite(value)))output[key]=value;
 }
 return output;
}
const ownMedia=(value,owner)=>typeof value==='string'&&(value===''||/^\/images\/(?:avatar\.webp|mountains\.webp|dwya-social\.png)$/.test(value)||/^\/(?:media|api\/profile-settings\/media)\/([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\.webp$/.exec(value)?.[1]===owner);
function stripForeignMedia(record,key,owner){if(Object.hasOwn(record,key)&&!ownMedia(record[key],owner))delete record[key];}
export function exportProfileDocument(input,owner){
 if(!input||typeof input!=='object'||Array.isArray(input))return null;
 const data=fields(input,profileShape);stripForeignMedia(data,'avatar',owner);
 if(input.appearance&&typeof input.appearance==='object'){data.appearance=fields(input.appearance,appearanceShape);stripForeignMedia(data.appearance,'banner',owner);}
 if(input.seo&&typeof input.seo==='object'){data.seo=fields(input.seo,seoShape);stripForeignMedia(data.seo,'image',owner);}
 if(Array.isArray(input.links))data.links=input.links.filter(x=>x&&typeof x==='object'&&!Array.isArray(x)).map(link=>{const data=fields(link,linkShape);stripForeignMedia(data,'customIcon',owner);return data;});
 return data;
}
export function ownAccountExport(user,record){
 if(typeof user?.id!=='string'||!user.id||!record||typeof record!=='object')throw new Error('Invalid account export');
 const account=fields(user,{email:'string',created_at:'string',email_confirmed_at:'string'});
 const dates=fields(record,{updated_at:'string',published_at:'string',published_username:'string'});
 const output={ok:true,version:1,account,profile:exportProfileDocument(record.draft,user.id),publishedProfile:exportProfileDocument(record.published,user.id),profileDates:dates,mediaIncluded:false};
 const json=JSON.stringify(output,null,2);
 if(Buffer.byteLength(json)>300*1024)throw new Error('Legacy account data requires assisted export');
 return json;
}