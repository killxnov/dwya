import {createHmac,hkdfSync,randomUUID} from 'node:crypto';
import {EncryptJWT,jwtDecrypt,decodeJwt} from 'jose';

const ttl=300;
const maxCookie=3800;
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const issuer='dwya-deletion-only', audience='dwya:pending-account';
const type='dwya-deletion+jwt';
const validId=v=>typeof v==='string'&&uuid.test(v);
const now=()=>Math.floor(Date.now()/1000);

export function createDeletionSessionCodec(master){
 if(typeof master!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(master))return null;
 const bytes=Buffer.from(master,'base64url');
 if(bytes.length!==32||bytes.toString('base64url')!==master)return null;
 // Disjoint key derivation and token purpose; normal session cookies cannot
 // be interpreted as deletion-only credentials, or vice versa.
 const key=purpose=>new Uint8Array(hkdfSync('sha256',bytes,'dwya-deletion-session-v1',purpose,32));
 const sealing=key('jwe-encryption'),csrfKey=key('csrf-token');
 const csrf=sid=>createHmac('sha256',csrfKey).update(sid).digest('hex');
 return {
  async seal(access,owner,providerSid){
   if(!validId(owner)||!validId(providerSid)||typeof access!=='string'||!access)throw new Error('Invalid deletion credential');
   const claims=decodeJwt(access),iat=now(),exp=Math.min(iat+ttl,claims.exp??0),sid=randomUUID();
   if(claims.sub!==owner||claims.session_id!==providerSid||!Number.isInteger(exp)||exp<=iat)throw new Error('Invalid provider session');
   const cookie=await new EncryptJWT({v:1,purpose:'deletion-only',sid,providerSid,access})
    .setProtectedHeader({alg:'dir',enc:'A256GCM',typ:type})
    .setIssuer(issuer).setAudience(audience).setSubject(owner).setIssuedAt(iat).setExpirationTime(exp).encrypt(sealing);
   if(cookie.length>maxCookie)throw new Error('Deletion session exceeds cookie capacity');
   return {cookie,sid,providerSid,exp,csrf:csrf(sid),maxAge:(exp-iat)*1000};
  },
  async open(cookie){
   try{
    if(typeof cookie!=='string'||!cookie||cookie.length>maxCookie)return null;
    const {payload:p,protectedHeader:h}=await jwtDecrypt(cookie,sealing,{issuer,audience,
      keyManagementAlgorithms:['dir'],contentEncryptionAlgorithms:['A256GCM'],typ:type,
      requiredClaims:['sub','iat','exp','sid','providerSid','purpose','access'],maxTokenAge:ttl});
    if(h.typ!==type||p.v!==1||p.purpose!=='deletion-only'||!validId(p.sub)||!validId(p.sid)||!validId(p.providerSid)||
      !Number.isInteger(p.iat)||!Number.isInteger(p.exp)||p.exp<=p.iat||p.exp-p.iat>ttl||typeof p.access!=='string')return null;
    const claims=decodeJwt(p.access);
    if(claims.sub!==p.sub||claims.session_id!==p.providerSid||!Number.isInteger(claims.exp)||claims.exp<p.exp)return null;
    return {sub:p.sub,sid:p.sid,providerSid:p.providerSid,access:p.access,csrf:csrf(p.sid),exp:p.exp};
   }catch{return null;}
  }
 };
}
