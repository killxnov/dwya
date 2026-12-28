import { rateLimit } from 'express-rate-limit';
import { requestAddress } from './security-controls.js';

// In-memory ingress budgets are intentionally per process, not distributed:
// deployment workers can start fresh. They complement (never replace) the
// persistent identity/action quotas and provider-side edge protections.
export const REQUEST_RATE_POLICY = Object.freeze({
  api: Object.freeze({ clientLimit: 600, processLimit: 3000, privateResponse: true }),
  admin: Object.freeze({ clientLimit: 60, processLimit: 600, privateResponse: true }),
  publicPage: Object.freeze({ clientLimit: 120, processLimit: 1200, privateResponse: false }),
});

export function createRequestBudget({
  clientLimit, processLimit, windowMs=60_000,
  isVercel=Boolean(process.env.VERCEL), privateResponse=false,
}) {
  if (!Number.isSafeInteger(clientLimit) || clientLimit<1 ||
      !Number.isSafeInteger(processLimit) || processLimit<clientLimit ||
      !Number.isSafeInteger(windowMs) || windowMs<1000 || windowMs>60_000) {
    throw new TypeError('Invalid request budget configuration');
  }
  const common={
    windowMs, standardHeaders:false, legacyHeaders:false,
    passOnStoreError:false,
    handler(req,res,_next,options){
      const reset=req[options.requestPropertyName]?.resetTime;
      const seconds=reset instanceof Date ? Math.max(1,Math.ceil((reset.getTime()-Date.now())/1000)) : Math.ceil(windowMs/1000);
      res.set({'Cache-Control':'private, no-store','Retry-After':String(seconds)});
      if(privateResponse)res.set({'X-Robots-Tag':'noindex, nofollow','Referrer-Policy':'no-referrer'});
      return res.status(429).json({error:'Muitas tentativas. Aguarde antes de tentar novamente.',code:'RATE_LIMITED'});
    },
  };
  // The process-wide constant key is charged first, so the second store cannot
  // accumulate arbitrary distinct IPs beyond the finite budget in a window.
  // Neither limit trusts a caller-supplied X-Forwarded-For header.
  return [
    rateLimit({...common,limit:processLimit,keyGenerator:()=> 'global',requestPropertyName:'dwyaProcessRate'}),
    rateLimit({...common,limit:clientLimit,keyGenerator:req=>requestAddress(req,isVercel),requestPropertyName:'dwyaClientRate'}),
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
