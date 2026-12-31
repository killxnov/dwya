import test from 'node:test';import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';import {mkdtemp,writeFile,rm,readFile} from 'node:fs/promises';import {tmpdir} from 'node:os';import path from 'node:path';
import {loadPasswordBlocklist,passwordBlocklist,PASSWORD_BLOCKLIST_ENTRIES,PASSWORD_BLOCKLIST_SHA256} from '../server/password-blocklist.js';
const digest=value=>createHash('sha256').update(value).digest();
test('approved defensive asset is available, exact-length SHA-256 pinned, and server-only included in Vercel functions',async()=>{
 assert.equal(passwordBlocklist.available,true);const asset=await readFile(new URL('../server/password-blocklist.bin',import.meta.url));assert.equal(asset.length,32*PASSWORD_BLOCKLIST_ENTRIES);assert.equal(digest(asset).toString('hex'),PASSWORD_BLOCKLIST_SHA256);
 const cfg=JSON.parse(await readFile(new URL('../vercel.json',import.meta.url),'utf8'));
 for(const file of ['api/index.js','api/page.js','api/admin-page.js'])assert.match(cfg.functions[file].includeFiles,/server\/password-blocklist\.bin/);
});
test('exact full-password comparison normalizes only lookup and missing/corrupt asset fails closed',async()=>{
 const dir=await mkdtemp(path.join(tmpdir(),'dwya-blocklist-fixture-'));try{
  const fixture='Synthetic-only-demo-passphrase';const file=path.join(dir,'fixture.bin');const binary=digest(fixture.normalize('NFKC').toLowerCase());const options={file,expectedEntries:1,expectedSha:digest(binary).toString('hex')};
  const missing=loadPasswordBlocklist(options);assert.equal(missing.available,false);assert.equal(missing.matches('Synthetic other fixture'),true);
  await writeFile(file,binary);const approved=loadPasswordBlocklist(options);assert.equal(approved.available,true);assert.equal(approved.matches(fixture.toUpperCase()),true);assert.equal(approved.matches('Ｓynthetic-only-demo-passphrase'),true);assert.equal(approved.matches(fixture+' other words'),false);
  await writeFile(file,Buffer.alloc(32,1));const changed=loadPasswordBlocklist(options);assert.equal(changed.available,false);assert.equal(changed.matches('Synthetic other fixture'),true);
 }finally{await rm(dir,{recursive:true,force:true});}
});
test('short common password entries now included and comparison remains exact',()=>{
 assert.equal(passwordBlocklist.matches('password'),true);
 assert.equal(passwordBlocklist.matches('PASSWORD'),true);
 assert.equal(passwordBlocklist.matches('12345678'),true);
 assert.equal(passwordBlocklist.matches('Qx7!vC2z'),false);
});
