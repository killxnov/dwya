// Explicitly opted-in synthetic PostgreSQL fixture; never accepts host, URL, credentials or project ID.
// Requires an already installed image. No pull, network, mounts, real data or Storage API access.
import {spawnSync} from 'node:child_process';
import {mkdtemp,mkdir,writeFile,readFile,rm} from 'node:fs/promises';
import {randomUUID,randomBytes,createHash} from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import {createBackup,copyBackup,restorePreview} from './backup-core.mjs';
const IMAGE='public.ecr.aws/supabase/postgres:17.12.0.009';
const nonce=randomUUID(), container='dwya-recovery-fixture-'+nonce;
const password=randomBytes(24).toString('hex'); // synthetic isolated container only
const ownerA='10000000-0000-4000-8000-000000000001', ownerB='10000000-0000-4000-8000-000000000002', deleted='10000000-0000-4000-8000-000000000003';
const sha=b=>createHash('sha256').update(b).digest('hex');
function docker(args,{input,allowFail=false,timeout=60000}={}){
 const r=spawnSync('docker',args,{input,timeout,maxBuffer:24*1024*1024,windowsHide:true});
 if(!allowFail&&(r.error||r.status!==0))throw Error('Isolated fixture Docker step failed: '+args[0]);
 return r;
}
function psql(db,input){return docker(['exec','-i','-e','PGPASSWORD='+password,container,'psql','-U','postgres','-d',db,'-X','-q','-A','-t','-v','ON_ERROR_STOP=1'],{input}).stdout.toString('utf8').trim();}
function dump(db,option){return docker(['exec','-e','PGPASSWORD='+password,container,'pg_dump','-U','postgres','-d',db,'--schema=fixture','--no-owner',option]).stdout;}
function safeContainer(){
 const r=docker(['inspect','--format','{{index .Config.Labels "dwya.recovery.fixture"}}|{{.HostConfig.NetworkMode}}',container],{allowFail:true});
 return r.status===0&&r.stdout.toString().trim()===nonce+'|none';
}
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function main(){
 if(process.argv.length!==3||process.argv[2]!=='--run-synthetic-docker-fixture')throw Error('Explicit synthetic fixture opt-in required.');
 const imageCheck=docker(['image','inspect','--format','{{.Id}}',IMAGE],{allowFail:true});
 if(imageCheck.status!==0)throw Error('Pinned local image unavailable; no image will be pulled.');
 const root=await mkdtemp(path.join(os.tmpdir(),'dwya-pg-rehearsal-'));
 const dirs=Object.fromEntries(['source','vault','copy','restore','key'].map(n=>[n,path.join(root,n)]));

 try{
  for(const d of Object.values(dirs))await mkdir(d);
  await mkdir(path.join(dirs.source,'database'));
  await mkdir(path.join(dirs.source,'storage'));
  const start=Date.now();
  docker(['run','--detach','--rm','--pull=never','--network','none','--name',container,'--label','dwya.recovery.fixture='+nonce,'--memory','768m','--cpus','1','-e','POSTGRES_PASSWORD='+password,IMAGE],{timeout:45000});

  if(!safeContainer())throw Error('Fixture container identity/network verification failed.');
  let ready=false;
  for(let i=0;i<40;i++){
   const r=docker(['exec','-e','PGPASSWORD='+password,container,'psql','-h','127.0.0.1','-U','postgres','-d','postgres','-X','-q','-A','-t','-c','select 1'],{allowFail:true,timeout:5000});
   if(r.status===0){ready=true;break;}
   await delay(1000);
  }
  if(!ready)throw Error('Fixture DB unavailable.');
  psql('postgres',"CREATE DATABASE dwya_source; CREATE DATABASE dwya_restore;".replace('; CREATE',';\nCREATE'));
  const roles="DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='dwya_fixture_reader') THEN CREATE ROLE dwya_fixture_reader NOLOGIN; END IF; END $$;\nGRANT dwya_fixture_reader TO postgres WITH SET TRUE;\n";
  psql('dwya_source',roles);
  psql('dwya_source',`
CREATE SCHEMA fixture;
CREATE TABLE fixture.users(id uuid PRIMARY KEY, email text NOT NULL, password_hash text NOT NULL);
CREATE TABLE fixture.drafts(owner_id uuid PRIMARY KEY REFERENCES fixture.users(id) ON DELETE CASCADE, content jsonb NOT NULL);
CREATE TABLE fixture.profiles(owner_id uuid PRIMARY KEY REFERENCES fixture.users(id) ON DELETE CASCADE, content jsonb NOT NULL);
ALTER TABLE fixture.drafts ENABLE ROW LEVEL SECURITY;
CREATE POLICY owner_read ON fixture.drafts FOR SELECT TO dwya_fixture_reader USING (owner_id=current_setting('dwya.fixture_owner',true)::uuid);
GRANT USAGE ON SCHEMA fixture TO dwya_fixture_reader;
GRANT SELECT ON fixture.drafts TO dwya_fixture_reader;
INSERT INTO fixture.users VALUES ('${ownerA}','a@example.invalid','synthetic-placeholder-A'),('${ownerB}','b@example.invalid','synthetic-placeholder-B'),('${deleted}','z@example.invalid','synthetic-removed');
INSERT INTO fixture.drafts VALUES ('${ownerA}','{"name":"fixture-a"}'),('${ownerB}','{"name":"fixture-b"}'),('${deleted}','{"name":"fixture-deleted"}');
INSERT INTO fixture.profiles VALUES ('${ownerA}','{"name":"public-a"}'),('${deleted}','{"name":"public-deleted"}');
`);
  const rolesFile=Buffer.from(roles), schema=dump('dwya_source','--schema-only'), data=dump('dwya_source','--data-only');
  assert.ok(schema.length>0&&data.length>0);
  const image=Buffer.from('SYNTHETIC FIXTURE IMAGE BYTE CONTENT — NOT PERSONAL DATA');
  const files={
   '.dwya-export.json':JSON.stringify({format:'dwya-offline-export-v1',liveProduction:false,mode:'synthetic',authIncluded:true,storageIncluded:true,deletionsIncluded:true,snapshotAt:new Date().toISOString()}),
   'database/roles.sql':rolesFile,'database/schema.sql':schema,'database/data.sql':data,
   'catalog.json':JSON.stringify({fixture:true,storage:[{path:'storage/test-fixture.bin',size:image.length,sha256:sha(image)}]}),
   'deletions.json':JSON.stringify({fixture:true,tombstones:[{owner_hash:sha(deleted),requested_at:new Date().toISOString()}]}),
   'storage/test-fixture.bin':image
  };
  for(const [name,content] of Object.entries(files))await writeFile(path.join(dirs.source,...name.split('/')),content);
  const keyFile=path.join(dirs.key,'fixture.key');await writeFile(keyFile,randomBytes(32),{mode:0o600});
  const backup=await createBackup({source:dirs.source,destination:dirs.vault,keyFile});
  const copied=await copyBackup({archive:backup.archive,destination:dirs.copy,keyFile,approved:true});
  const restore=await restorePreview({archive:copied.archive,destination:dirs.restore,keyFile});
  for(const [name,content] of Object.entries(files))assert.equal(sha(await readFile(path.join(restore.directory,...name.split('/')))),sha(Buffer.from(content)));
  for(const name of ['roles.sql','schema.sql','data.sql'])psql('dwya_restore',await readFile(path.join(restore.directory,'database',name)));
  assert.equal(psql('dwya_restore','SELECT count(*) FROM fixture.users;'),'3');
  assert.equal(psql('dwya_restore','SELECT count(*) FROM fixture.profiles;'),'2');
  assert.equal(psql('dwya_restore',`SET ROLE dwya_fixture_reader; SET dwya.fixture_owner='${ownerA}'; SELECT count(*) FROM fixture.drafts;`),'1');
  // Explicit rehearsal of a known synthetic tombstone, not an automatic DB restore job.
  const journal=JSON.parse(await readFile(path.join(restore.directory,'deletions.json'),'utf8'));
  assert.equal(journal.tombstones[0].owner_hash,sha(deleted));
  psql('dwya_restore',`DELETE FROM fixture.users WHERE pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(id::text,'UTF8')),'hex')='${journal.tombstones[0].owner_hash}';`);
  assert.equal(psql('dwya_restore','SELECT count(*) FROM fixture.users;'),'2');
  assert.equal(psql('dwya_restore','SELECT count(*) FROM fixture.profiles;'),'1');
  assert.equal(psql('dwya_restore','SELECT count(*) FROM fixture.drafts;'),'2');
  assert.equal(psql('dwya_source','SELECT count(*) FROM fixture.users;'),'3');
  console.log(JSON.stringify({synthetic:true,pgImport:true,fixtureRls:true,fixtureDeletionReplay:true,sourceUnchanged:true,storageFileHashVerified:true,actualSupabaseAuthStorageApi:false,rehearsalMs:Date.now()-start,files:restore.files}));
 }finally{
  if(safeContainer())docker(['rm','-f','-v',container],{allowFail:true,timeout:30000});
  await rm(root,{recursive:true,force:true});
 }
}
try{await main();}catch(error){console.error('DWYA synthetic PG rehearsal stopped safely: '+(error?.message?.startsWith('Isolated fixture')?error.message:'verify isolated local setup and fixture inputs.'));process.exitCode=1;}
