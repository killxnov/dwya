import express from 'express';
import { rateLimit } from 'express-rate-limit';
import { requestRateLimitOptions, REQUEST_RATE_POLICY } from '../server/request-rate-limits.js';
import { loadPublicProfile } from '../server/cloud.js';
import { notFoundDocument, profileDocument, readBuiltPage } from '../server/page-shell.js';

export function createPageHandler(readShell = readBuiltPage) {
  const app=express();app.disable('x-powered-by');
  app.use(rateLimit(requestRateLimitOptions({scope:'process',limit:REQUEST_RATE_POLICY.publicPage.processLimit})));
  app.use(rateLimit(requestRateLimitOptions({scope:'client',limit:REQUEST_RATE_POLICY.publicPage.clientLimit})));
  app.use(async function profilePage(req,res) {
    res.setHeader('Cache-Control', 'private, no-store');
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.setHeader('Allow', 'GET, HEAD');
      res.statusCode = 405;
      return res.end();
    }
    try {
      const url = new URL(req.url, 'http://localhost');
      const value = req.query?.username ?? url.searchParams.get('username');
      const username = typeof value === 'string' ? value.toLowerCase() : '';
      const row = await loadPublicProfile(username);
      res.statusCode = row ? 200 : 404;
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      if (!row) res.setHeader('X-Robots-Tag', 'noindex, nofollow');
      if (req.method === 'HEAD') return res.end();
      const html = await readShell();
      const origin = process.env.APP_ORIGIN || 'https://www.dwya.lat';
      return res.end(row ? profileDocument(html, row.published, username, origin) : notFoundDocument(html));
    } catch {
      res.statusCode = 503;
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      return res.end('Não foi possível carregar esta página. Tente novamente.');
    }
  });
  app.use((_err,_req,res,_next)=>res.set('Cache-Control','private, no-store').status(503).type('text').send('Não foi possível carregar esta página. Tente novamente.'));
  return app;
}

export default createPageHandler();
