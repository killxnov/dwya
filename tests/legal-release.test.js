import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
const gate=fileURLToPath(new URL('../scripts/legal-release-check.mjs',import.meta.url));
const env={...process.env};delete env.VERCEL;delete env.VERCEL_ENV;
test('development build allowed and unfinished legal release blocks production',async()=>{
 assert.equal(spawnSync(process.execPath,[gate],{env}).status,0);
 assert.equal(spawnSync(process.execPath,[gate,'--production'],{env}).status,1);
 assert.equal(spawnSync(process.execPath,[gate],{env:{...env,VERCEL:'1',VERCEL_ENV:'production'}}).status,1);
 assert.equal(spawnSync(process.execPath,[gate],{env:{...env,VERCEL:'1'}}).status,1);
 assert.equal(spawnSync(process.execPath,[gate],{env:{...env,VERCEL:'1',VERCEL_ENV:'preview'}}).status,0);
 const example=JSON.parse(await readFile(new URL('../docs/legal-release.example.json',import.meta.url),'utf8'));
 assert.equal(example.approved,false);
 for(const key of ['retentionReviewed','processorsReviewed','rightsChannelTested','incidentRunbookApproved','backupRestoreTested'])assert.equal(example[key],false);
});