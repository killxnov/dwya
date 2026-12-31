import {z} from 'zod';
export const termsVersionSchema=z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/);
const binding=z.strictObject({version:termsVersionSchema,sourceHash:z.string().regex(/^[0-9a-f]{64}$/)});
export async function activeSignupTerms({enabled,rpc,loadLegalBinding}){
 if(!enabled)return null;
 try{
  // No public options request should reach the provider before a real legal release exists.
  const legal=binding.safeParse(await loadLegalBinding());
  if(!legal.success)return null;
  const policy=binding.safeParse(await rpc('dwya_signup_terms',{}));
  if(!policy.success||policy.data.version!==legal.data.version||policy.data.sourceHash!==legal.data.sourceHash)return null;
  return policy.data;
 }catch{return null;}
}
export function termsInputError(raw,active){
 if(!raw||raw.termsAccepted!==true||!termsVersionSchema.safeParse(raw.termsVersion).success)
  return {status:400,code:'TERMS_REQUIRED'};
 if(raw.termsVersion!==active.version)return {status:409,code:'TERMS_VERSION_STALE'};
 return null;
}
