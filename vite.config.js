import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import path from 'node:path';
import { privateDocument } from './server/page-shell.js';
import { assertJsonLdHash } from './scripts/assert-json-ld-hash.mjs';
import { loadLegalRelease } from './scripts/legal-release-core.mjs';

function privateShell() {
  let outDir;
  return {
    name: 'dwya-private-shell',
    apply: 'build',
    configResolved(config) { outDir = path.resolve(config.root, config.build.outDir); },
    async closeBundle() {
      const html = await readFile(path.join(outDir,'index.html'),'utf8');
      assertJsonLdHash(html);
      const folder = path.join(outDir,'assets');
      await mkdir(folder,{recursive:true});
      await writeFile(path.join(folder,'auth-shell.html'), privateDocument(html));
    },
  };
}
export default defineConfig(async ({command}) => ({
  plugins: [react(), privateShell()],
  define: {__DWYA_LEGAL_PUBLIC__: JSON.stringify(command === 'build' ? await loadLegalRelease() : null)},
  build: { sourcemap: false },
}));
