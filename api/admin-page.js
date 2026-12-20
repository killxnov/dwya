import express from 'express';
import { serveSiteAdminDocument } from '../server/cloud.js';
import { readBuiltPage } from '../server/page-shell.js';

export function createAdminPageHandler(readShell = readBuiltPage) {
  const app = express();
  app.disable('x-powered-by');
  app.use(async (req, res) => {
    res.set('Cache-Control', 'private, no-store');
    if (req.method !== 'GET' && req.method !== 'HEAD') return res.set('Allow', 'GET, HEAD').sendStatus(405);
    return serveSiteAdminDocument(req, res, readShell);
  });
  app.use((_err, _req, res, _next) => {
    res.status(503).type('text').send('Não foi possível carregar esta página. Tente novamente.');
  });
  return app;
}

export default createAdminPageHandler();
