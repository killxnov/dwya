import express from 'express';
import { rateLimit } from 'express-rate-limit';
import { requestRateLimitOptions, REQUEST_RATE_POLICY } from '../server/request-rate-limits.js';
import { serveSiteAdminDocument } from '../server/cloud.js';
import { readBuiltPage } from '../server/page-shell.js';

export function createAdminPageHandler(readShell = readBuiltPage) {
  const app = express();
  app.disable('x-powered-by');
  app.use(rateLimit(requestRateLimitOptions({scope:'process',limit:REQUEST_RATE_POLICY.admin.processLimit,privateResponse:true})));
  app.use(rateLimit(requestRateLimitOptions({scope:'client',limit:REQUEST_RATE_POLICY.admin.clientLimit,privateResponse:true})));
  app.use(async (req, res) => {
    res.set({'Cache-Control':'private, no-store','X-Robots-Tag':'noindex, nofollow','Referrer-Policy':'no-referrer'});
    if (req.method !== 'GET' && req.method !== 'HEAD') return res.set('Allow', 'GET, HEAD').sendStatus(405);
    return serveSiteAdminDocument(req, res, readShell);
  });
  app.use((_err, _req, res, _next) => {
    res.status(503).type('text').send('Não foi possível carregar esta página. Tente novamente.');
  });
  return app;
}

export default createAdminPageHandler();
