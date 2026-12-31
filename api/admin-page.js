import express from 'express';
import { rateLimit } from 'express-rate-limit';
import { serveSiteAdminDocument } from '../server/cloud.js';
import { readBuiltPage } from '../server/page-shell.js';
import { requestRateLimitOptions, REQUEST_RATE_POLICY } from '../server/request-rate-limits.js';

export function createAdminPageHandler(readShell = readBuiltPage, {clientLimit=REQUEST_RATE_POLICY.admin.clientLimit,processLimit=REQUEST_RATE_POLICY.admin.processLimit,isVercel=Boolean(process.env.VERCEL)} = {}) {
  const app = express();
  app.disable('x-powered-by');
  if(processLimit<clientLimit) throw new TypeError('Invalid admin page budget');
  app.use(
    rateLimit(requestRateLimitOptions({scope:'process',limit:processLimit,privateResponse:true,isVercel})),
    rateLimit(requestRateLimitOptions({scope:'client',limit:clientLimit,privateResponse:true,isVercel})));
  app.use(async (req, res) => {
    res.set({'Cache-Control':'private, no-store','X-Robots-Tag':'noindex, nofollow','Referrer-Policy':'no-referrer'});
    if (req.method !== 'GET' && req.method !== 'HEAD') return res.set('Allow', 'GET, HEAD').sendStatus(405);
    return serveSiteAdminDocument(req, res, readShell);
  });
  app.use((_err, _req, res, _next) => {
    res.set({'Cache-Control':'private, no-store','X-Robots-Tag':'noindex, nofollow','Referrer-Policy':'no-referrer'}).status(503).type('text').send('Não foi possível carregar esta página. Tente novamente.');
  });
  return app;
}

export default createAdminPageHandler();
