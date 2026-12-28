import { createHmac } from 'node:crypto';
import { isIP } from 'node:net';
import { ipKeyGenerator } from 'express-rate-limit';
export class SecurityError extends Error {
  constructor(status, message, code = 'SECURITY_REQUEST_REJECTED') { super(message); this.status = status; this.code = code; }
}
const unavailable = () => new SecurityError(503,'Segurança temporariamente indisponível. Tente novamente.','SECURITY_UNAVAILABLE');
export async function trustedRpc(service, name, args) {
  try {
    const { data, error } = await service().rpc(name,args);
    if(error) {
      if(error.code==='40001'&&['dwya_media_to_publish','dwya_promote_media','dwya_publish_profile'].includes(name))throw new SecurityError(409,'O rascunho mudou em outra aba. Revise antes de publicar.','DRAFT_CHANGED');
      if(error.code === '23505') throw new SecurityError(409,'Este nome de usuário já está em uso.','CONFLICT');
      if(['22023','23514','22P02'].includes(error.code)) throw new SecurityError(400,'Dados inválidos.','INVALID_INPUT');
      throw unavailable();
    }
    return data;
  } catch(error) {
    if(error instanceof SecurityError) throw error;
    throw unavailable();
  }
}
export function requestAddress(req, isVercel) {
  // Vercel substitutes its own forwarding header at ingress. In local mode trust the actual peer only.
  const candidate = isVercel ? req.get('x-vercel-forwarded-for') : req.socket?.remoteAddress;
  if(typeof candidate !== 'string' || !isIP(candidate)) return 'unidentified';
  // The reviewed library normalizes IPv4-mapped IPv6 and applies the existing /64 policy.
  try{return ipKeyGenerator(candidate,64);}catch{return 'unidentified';}
}
export function quotaGuard(rpc, key, isVercel) {
  if(typeof key !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(key)) return async()=>{throw unavailable()};
  const hash = value => createHmac('sha256',Buffer.from(key,'base64url')).update(value).digest('hex');
  return async (req,scope,identifier,limits={})=>{
    const {ip=20,identity=10,window=900,global=300,globalWindow=3600} = limits;

    if(ip!==null&&!await rpc('dwya_consume_quota',{p_scope:scope+':ip',p_key:hash(requestAddress(req,isVercel)),p_limit:ip,p_window_seconds:window})) throw new SecurityError(429,'Muitas tentativas. Aguarde antes de tentar novamente.','RATE_LIMITED');
    if(identifier && !await rpc('dwya_consume_quota',{p_scope:scope+':identity',p_key:hash(String(identifier)),p_limit:identity,p_window_seconds:window})) throw new SecurityError(429,'Muitas tentativas. Aguarde antes de tentar novamente.','RATE_LIMITED');
    if(global!==null&&!await rpc('dwya_consume_quota',{p_scope:scope+':global',p_key:hash('global'),p_limit:global,p_window_seconds:globalWindow})) throw new SecurityError(429,'Muitas tentativas. Aguarde antes de tentar novamente.','RATE_LIMITED');
  };
}
