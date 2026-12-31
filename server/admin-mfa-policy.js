// This configuration is server-only. Invalid or absent allowlists never grant admin assurance.
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
export const validFactorId=value=>typeof value==='string'&&uuid.test(value);
export function adminMfaPolicy({raw,siteAdminIds,env=process.env}={}){
 const allowed=new Map();
 try{
  const parsed=JSON.parse(raw||'{}');
  if(!parsed||typeof parsed!=='object'||Array.isArray(parsed))throw Error('Invalid administrator factor policy');
  const used=new Set();
  for(const [owner,list] of Object.entries(parsed)){
   const id=owner.toLowerCase();
   if(!validFactorId(owner)||!siteAdminIds?.has(id)||allowed.has(id)||!Array.isArray(list)||list.length<2||list.length>10||!list.every(validFactorId))throw Error('Invalid administrator factor policy');
   const ids=new Set(list.map(x=>x.toLowerCase()));if(ids.size!==list.length||[...ids].some(x=>used.has(x)))throw Error('Invalid administrator factor policy');
   for(const factor of ids)used.add(factor);allowed.set(id,ids);
  }
 }catch{allowed.clear();}
 // Only the exact dedicated integration stack may bootstrap synthetic factors. Never in Vercel or production.
 const bootstrap=env.DWYA_DISPOSABLE_STACK==='true'&&env.SITE_ADMIN_MFA_BOOTSTRAP==='true'&&!env.VERCEL&&env.NODE_ENV!=='production'&&env.APP_ORIGIN==='http://127.0.0.1:55569'&&env.SUPABASE_URL==='http://127.0.0.1:55561';
 return Object.freeze({bootstrap,hasOwner(owner){return typeof owner==='string'&&allowed.has(owner.toLowerCase());},approved(owner,factor){return validFactorId(owner)&&validFactorId(factor)&&Boolean(siteAdminIds?.has(owner.toLowerCase()))&&(bootstrap||Boolean(allowed.get(owner.toLowerCase())?.has(factor.toLowerCase())));}});
}