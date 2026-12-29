import { rateLimit } from 'express-rate-limit';
import { ipKeyGenerator } from 'express-rate-limit';
import { isIP } from 'node:net';
export function requestAddress(req,isVercel){
 const candidate=isVercel?req.get('x-vercel-forwarded-for'):req.socket?.remoteAddress;
 if(typeof candidate!=='string'||!isIP(candidate))return 'unidentified';
 try{return ipKeyGenerator(candidate,64);}catch{return 'unidentified';}
}

// In-memory ingress budgets are intentionally per process, not distributed:
// deployment workers can start fresh. They complement (never replace) the
// provider-side rate limits. They do not enforce distributed or account quotas.
export const REQUEST_RATE_POLICY = Object.freeze({
  api: Object.freeze({ clientLimit: 600, processLimit: 3000, privateResponse: true }),
  admin: Object.freeze({ clientLimit: 60, processLimit: 600, privateResponse: true }),
  publicPage: Object.freeze({ clientLimit: 120, processLimit: 1200, privateResponse: false }),
});

// Keep limiter construction explicit at the HTTP boundary. Shared options ensure
// every boundary uses the same trusted address, fail-closed handler and headers.
export function requestRateLimitOptions({
  limit, scope, windowMs=60_000,
  isVercel=Boolean(process.env.VERCEL), privateResponse=false,
}) {
  if (!Number.isSafeInteger(limit) || limit<1 || !['process','client'].includes(scope) ||
      !Number.isSafeInteger(windowMs) || windowMs<1000 || windowMs>3_600_000) {
    throw new TypeError('Invalid request rate limit configuration');
  }
  return {
    windowMs, limit, standardHeaders:false, legacyHeaders:false, passOnStoreError:false,
    keyGenerator:scope==='process'?()=> 'global':req=>requestAddress(req,isVercel),
    requestPropertyName:scope==='process'?'dwyaProcessRate':'dwyaClientRate',
    handler(req,res,_next,options){
      const reset=req[options.requestPropertyName]?.resetTime;
      const seconds=reset instanceof Date ? Math.max(1,Math.ceil((reset.getTime()-Date.now())/1000)) : Math.ceil(windowMs/1000);
      res.set({'Cache-Control':'private, no-store','Retry-After':String(seconds)});
      if(privateResponse)res.set({'X-Robots-Tag':'noindex, nofollow','Referrer-Policy':'no-referrer'});
      return res.status(429).json({error:'Muitas tentativas. Aguarde antes de tentar novamente.',code:'RATE_LIMITED'});
    },
  };
}

export function createRequestBudget({
  clientLimit, processLimit, windowMs=60_000,
  isVercel=Boolean(process.env.VERCEL), privateResponse=false,
}) {
  if (!Number.isSafeInteger(clientLimit) || clientLimit<1 ||
      !Number.isSafeInteger(processLimit) || processLimit<clientLimit ||
      !Number.isSafeInteger(windowMs) || windowMs<1000 || windowMs>60_000) {
    throw new TypeError('Invalid request budget configuration');
  }
  // Process budget is charged first to bound the per-client store cardinality.
  return [
    rateLimit(requestRateLimitOptions({windowMs,limit:processLimit,scope:'process',isVercel,privateResponse})),
    rateLimit(requestRateLimitOptions({windowMs,limit:clientLimit,scope:'client',isVercel,privateResponse})),
  ];
}
export function createApiRequestBudget(isVercel=Boolean(process.env.VERCEL)){
  return createRequestBudget({...REQUEST_RATE_POLICY.api,isVercel});
}
export function createAdminPageBudget(isVercel=Boolean(process.env.VERCEL)){
  return createRequestBudget({...REQUEST_RATE_POLICY.admin,isVercel});
}
export function createPublicPageBudget(isVercel=Boolean(process.env.VERCEL)){
  return createRequestBudget({...REQUEST_RATE_POLICY.publicPage,isVercel});
}
