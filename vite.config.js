import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import path from 'node:path';
import { privateDocument } from './server/page-shell.js';
import { JSON_LD_HASH } from './server/security-headers.js';
import { createHash } from 'node:crypto';

function privateShell() {
  let outDir;
  return {
    name: 'dwya-private-shell',
    apply: 'build',
    configResolved(config) { outDir = path.resolve(config.root, config.build.outDir); },
    async closeBundle() {
      const html = await readFile(path.join(outDir,'index.html'),'utf8');
      // Fail closed if Vite introduces a second inline script or changes the
      // exact JSON-LD bytes covered by CSP; no unsafe-inline fallback.
      const inline=[...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].filter(m=>!/\bsrc=/i.test(m[1]));
      if(inline.length!==1||!/application\/ld\+json/.test(inline[0][1])||
        "'sha256-"+createHash('sha256').update(inline[0][2]).digest('base64')+"'"!==JSON_LD_HASH)throw new Error('Unexpected inline script in production build');
      const folder = path.join(outDir,'assets');
      await mkdir(folder,{recursive:true});
      await writeFile(path.join(folder,'auth-shell.html'), privateDocument(html));
    },
  };
}
export default defineConfig({ plugins: [react(), privateShell()], build: { sourcemap: false } });
