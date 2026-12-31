import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {spawnSync} from 'node:child_process';

test('SQLite draft revision migration preserves the existing profile and stable revision on restart',async()=>{
 const directory=await mkdtemp(path.join(tmpdir(),'dwya-revision-test-'));
 try{
  const legacy=new DatabaseSync(path.join(directory,'profile.sqlite'));
  legacy.exec('CREATE TABLE profiles (id INTEGER PRIMARY KEY CHECK(id=1), published TEXT NOT NULL, draft TEXT NOT NULL, updated_at TEXT NOT NULL)');
  legacy.prepare('INSERT INTO profiles VALUES(1,?,?,?)').run(JSON.stringify({name:'Published fixture'}),JSON.stringify({name:'Private fixture'}),'2026-01-01T00:00:00.000Z');legacy.close();
  const inspect=()=>{
   const result=spawnSync(process.execPath,['--input-type=module','-e',"import {db,readProfile} from './server/db.js';console.log(JSON.stringify({draft:readProfile(true),published:readProfile()}));db.close();"],{cwd:process.cwd(),env:{...process.env,DATA_DIR:directory,SUPABASE_URL:''},encoding:'utf8',windowsHide:true});
   assert.equal(result.status,0,result.stderr);return JSON.parse(result.stdout);
  };
  const first=inspect(),second=inspect();assert.equal(first.draft.profile.name,'Private fixture');assert.equal(first.published.profile.name,'Published fixture');assert.equal(first.published.updatedAt,'2026-01-01T00:00:00.000Z');assert.match(first.draft.revision,/^[a-f0-9-]{36}$/);assert.equal(second.draft.revision,first.draft.revision);
 }finally{await rm(directory,{recursive:true,force:true});}
});