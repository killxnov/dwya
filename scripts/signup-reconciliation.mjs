import { pathToFileURL } from 'node:url';
import { createClient } from '@supabase/supabase-js';

const UUID=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const STATES=new Set(['missing-auth','confirmed-reconcile','unconfirmed-hold','mismatch-hold','provisioned-hold']);
const origin='http://127.0.0.1:55561';
async function rpc(client,name,args){const result=await client.rpc(name,args);if(!result||result.error)throw new Error('Signup review RPC failed');return result.data;}
export async function reviewSignupCandidates(client,limit=100){
 if(!Number.isInteger(limit)||limit<1||limit>100)throw new Error('Invalid review limit');
 const rows=await rpc(client,'dwya_review_signup_candidates',{p_limit:limit});
 if(!Array.isArray(rows)||rows.length>limit||!rows.every(r=>r&&UUID.test(r.owner_id)&&STATES.has(r.state)&&typeof r.expired==='boolean')||new Set(rows.map(r=>r.owner_id)).size!==rows.length)throw new Error('Invalid candidate response');
 return rows.map(r=>({owner_id:r.owner_id,state:r.state,expired:r.expired}));
}
export async function releaseMissingSignup(client,owner){
 if(typeof owner!=='string'||!UUID.test(owner))throw new Error('Invalid explicit owner');
 // The RPC atomically rechecks expiry and the absence of Auth, account, profile and claims.
 // No script or RPC here ever deletes an Auth user, including unconfirmed users.
 const result=await rpc(client,'dwya_release_missing_signup',{p_owner:owner});
 if(typeof result!=='boolean')throw new Error('Invalid release response');
 return result;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 try{
  const args=process.argv.slice(2);const mode=args[1]??'';
  if(args.length!==2||args[0]!=='--disposable-local-only'||(mode!=='--dry-run'&&!/^--release-missing-auth=[0-9a-f-]{36}$/i.test(mode))||
   process.env.DWYA_DISPOSABLE_STACK!=='true'||process.env.DWYA_TEST_SUPABASE_URL!==origin||!process.env.DWYA_TEST_SECRET_KEY)throw new Error('Explicit disposable opt-in required');
  const safeFetch=(input,init)=>{const target=new URL(typeof input==='string'||input instanceof URL?input:input.url);if(target.origin!==origin)throw new Error('Network target outside disposable stack');return fetch(input,{...init,redirect:'error'});};
  const client=createClient(origin,process.env.DWYA_TEST_SECRET_KEY,{global:{fetch:safeFetch},auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false}});
  if(mode==='--dry-run'){const rows=await reviewSignupCandidates(client);console.log(JSON.stringify({mode:'dry-run',limit:100,candidates:rows}));}
  else {const released=await releaseMissingSignup(client,mode.split('=')[1]);console.log(JSON.stringify({mode:'explicit-release-missing-auth',released}));if(!released)process.exitCode=1;}
 }catch{console.error('Signup review did not complete. Verify the disposable stack and arguments.');process.exitCode=1;}
}