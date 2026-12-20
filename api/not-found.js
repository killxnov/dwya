import { notFoundDocument, readBuiltPage } from '../server/page-shell.js';

export function createNotFoundHandler(readShell = readBuiltPage) {
  return async function notFoundHandler(req, res) {
    res.setHeader('Cache-Control', 'private, no-store');
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');
    res.statusCode = 404;
    try {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.end(req.method === 'HEAD' ? undefined : notFoundDocument(await readShell()));
    } catch {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.end('Página não encontrada.');
    }
  };
}

export default createNotFoundHandler();
