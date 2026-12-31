import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,readFile,readdir,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {randomBytes,createHash} from 'node:crypto';
import {createBackup,copyBackup,restorePreview,cliArgs} from '../scripts/backup-core.mjs';

async function fixture(t,mode='synthetic'){
 const root=await mkdtemp(path.join(os.tmpdir(),'dwya-synthetic-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const dirs=Object.fromEntries(['source','vault','outside-copy','restore','keys'].map(d=>[d,path.join(root,d)]));
 for(const d of Object.values(dirs))await mkdir(d);
 await mkdir(path.join(dirs.source,'database'));
 await mkdir(path.join(dirs.source,'storage'));
 await mkdir(path.join(dirs.source,'storage','fixture'));
 const files={
  '.dwya-export.json':JSON.stringify({format:'dwya-offline-export-v1',liveProduction:false,mode,authIncluded:true,storageIncluded:true,deletionsIncluded:true}),
  'database/roles.sql':'-- fake roles, no credentials\n',
  'database/schema.sql':'CREATE TABLE test_account (id text PRIMARY KEY, name text NOT NULL);\n',
  'database/data.sql':"INSERT INTO test_account VALUES ('fixture','Synthetic only');\n",
  'catalog.json':'',
  'deletions.json':JSON.stringify({tombstones:[]}),
  'storage/fixture/fake.webp':Buffer.from([82,73,70,70,12,0,0,0,87,69,66,80,1,2,3,4]),
  'storage/fixture/empty.bin':Buffer.alloc(0),
 };
 files['catalog.json']=JSON.stringify({source:'synthetic local fixture',storage:Object.entries(files).filter(([name])=>name.startsWith('storage/')).map(([name,data])=>({path:name,size:data.length,sha256:createHash('sha256').update(data).digest('hex')}))});
 for(const [f,data] of Object.entries(files))await writeFile(path.join(dirs.source,...f.split('/')),data);
 const keyFile=path.join(dirs.keys,'key.bin');await writeFile(keyFile,randomBytes(32));
 return {...dirs,files,keyFile};
}
test('synthetic archive round-trip and approved independent encrypted copy',async t=>{
 const f=await fixture(t);
 const result=await createBackup({source:f.source,destination:f.vault,keyFile:f.keyFile});
 const objects=await readdir(result.archive);
 assert.equal(objects.length,Object.keys(f.files).length+1);
 assert.ok(objects.every(n=>n==='manifest.dwya'||/^\d{5}\.dwya$/.test(n)));
 for(const object of objects){const raw=await readFile(path.join(result.archive,object));assert.equal(raw.includes(Buffer.from('Synthetic only')),false);}
 await assert.rejects(copyBackup({archive:result.archive,destination:f['outside-copy'],keyFile:f.keyFile}),/explicit/);
 const copy=await copyBackup({archive:result.archive,destination:f['outside-copy'],keyFile:f.keyFile,approved:true});
 for(const name of objects)assert.deepEqual(await readFile(path.join(copy.archive,name)),await readFile(path.join(result.archive,name)));
 const restored=await restorePreview({archive:copy.archive,destination:f.restore,keyFile:f.keyFile});
 for(const [name,data] of Object.entries(f.files))assert.deepEqual(await readFile(path.join(restored.directory,...name.split('/'))),Buffer.from(data));
 assert.equal(restored.files,Object.keys(f.files).length);assert.equal(restored.id,result.id);
});
test('wrong key and individual ciphertext mutation never produce a restored directory',async t=>{
 const f=await fixture(t);const result=await createBackup({source:f.source,destination:f.vault,keyFile:f.keyFile});
 const wrong=path.join(f.keys,'wrong.bin');await writeFile(wrong,randomBytes(32));
 await assert.rejects(restorePreview({archive:result.archive,destination:f.restore,keyFile:wrong}));
 assert.deepEqual(await readdir(f.restore),[]);
 const object=path.join(result.archive,'00000.dwya'),bytes=await readFile(object);bytes[13]^=1;await writeFile(object,bytes);
 await assert.rejects(restorePreview({archive:result.archive,destination:f.restore,keyFile:f.keyFile}));
 assert.deepEqual(await readdir(f.restore),[]);
 await assert.rejects(copyBackup({archive:result.archive,destination:f['outside-copy'],keyFile:f.keyFile,approved:true}));
 assert.deepEqual(await readdir(f['outside-copy']),[]);
});
test('unapproved offline exports, in-repository paths and overlapping locations fail closed',async t=>{
 const f=await fixture(t,'owner-approved-offline-export');
 await assert.rejects(createBackup({source:f.source,destination:f.vault,keyFile:f.keyFile}),/requires/);
 await assert.rejects(createBackup({source:f.source,destination:f.source,keyFile:f.keyFile,allowOffline:true}),/separate/);
 await assert.rejects(createBackup({source:f.source,destination:process.cwd(),keyFile:f.keyFile,allowOffline:true}),/outside the repository/);
 const archived=await createBackup({source:f.source,destination:f.vault,keyFile:f.keyFile,allowOffline:true});
 await assert.rejects(restorePreview({archive:archived.archive,destination:f.restore,keyFile:f.keyFile}),/approval/);
 assert.deepEqual(await readdir(f.restore),[]);
});
test('invalid marker and incomplete export leave old backup untouched',async t=>{
 const f=await fixture(t);const first=await createBackup({source:f.source,destination:f.vault,keyFile:f.keyFile});
 await writeFile(path.join(f.source,'.dwya-export.json'),JSON.stringify({format:'dwya-offline-export-v1',liveProduction:true}));
 await assert.rejects(createBackup({source:f.source,destination:f.vault,keyFile:f.keyFile}),/offline/);
 assert.deepEqual(await readdir(f.vault),[path.basename(first.archive)]);
});
test('ambiguous CLI input rejected',()=>{
 assert.throws(()=>cliArgs(['--destination','x','--destination','y'],['destination']));
 assert.throws(()=>cliArgs(['--production'],['destination']));
 assert.throws(()=>cliArgs(['--destination'],['destination']));
});

test('unexpected export file, invalid metadata and missing contents are rejected',async t=>{
 const f=await fixture(t);
 await writeFile(path.join(f.source,'unexpected.env'),'synthetic sentinel only');
 await assert.rejects(createBackup({source:f.source,destination:f.vault,keyFile:f.keyFile}),/Unexpected file/);
 assert.deepEqual(await readdir(f.vault),[]);
 await rm(path.join(f.source,'unexpected.env'));
 await writeFile(path.join(f.source,'catalog.json'),'not json');
 await assert.rejects(createBackup({source:f.source,destination:f.vault,keyFile:f.keyFile}));
 assert.deepEqual(await readdir(f.vault),[]);
 await writeFile(path.join(f.source,'catalog.json'),f.files['catalog.json']);
 await rm(path.join(f.source,'database','data.sql'));
 await assert.rejects(createBackup({source:f.source,destination:f.vault,keyFile:f.keyFile}),/incomplete/);
 assert.deepEqual(await readdir(f.vault),[]);
});

test('scheduled runner is opt-in, rejects stale exports and makes verified copies only for current synthetic source',async t=>{
 const f=await fixture(t);const {spawnSync}=await import('node:child_process');
 const runner=new URL('../scripts/backup-run-scheduled.mjs',import.meta.url);
 const config=path.join(f.keys,'schedule.json');
 const base={enabled:true,ownerApproved:true,source:f.source,localDestination:f.vault,approvedExternalDestination:f['outside-copy'],keyFile:f.keyFile,allowOfflineExport:false,maxSourceAgeHours:24};
 const run=()=>spawnSync(process.execPath,[fileURLToPath(runner),'--config',config],{encoding:'utf8'});
 const {fileURLToPath}=await import('node:url');
 await writeFile(config,JSON.stringify({...base,enabled:false}));
 assert.equal(run().status,1);
 await writeFile(config,JSON.stringify(base));
 assert.equal(run().status,1,'missing snapshot timestamp must fail');
 const marker=JSON.parse(await readFile(path.join(f.source,'.dwya-export.json'),'utf8'));
 await writeFile(path.join(f.source,'.dwya-export.json'),JSON.stringify({...marker,snapshotAt:new Date(Date.now()-72*3600000).toISOString()}));
 assert.equal(run().status,1,'stale snapshot must fail');
 assert.deepEqual(await readdir(f.vault),[]);
 await writeFile(path.join(f.source,'.dwya-export.json'),JSON.stringify({...marker,snapshotAt:new Date().toISOString()}));
 const fresh=run();assert.equal(fresh.status,0,fresh.stderr);
 assert.equal((await readdir(f.vault)).length,1);assert.equal((await readdir(f['outside-copy'])).length,1);
});

test('storage inventory must exactly reconcile size, digest, missing and extra media; tombstone format fails closed',async t=>{
 const f=await fixture(t);
 const input={source:f.source,destination:f.vault,keyFile:f.keyFile};
 const target=path.join(f.source,'storage','fixture','fake.webp');
 await writeFile(target,Buffer.alloc(f.files['storage/fixture/fake.webp'].length,17));
 await assert.rejects(createBackup(input),/Storage inventory object mismatch/);
 await writeFile(target,f.files['storage/fixture/fake.webp']);
 await rm(target);
 await assert.rejects(createBackup(input),/Storage inventory incomplete/);
 await writeFile(target,f.files['storage/fixture/fake.webp']);
 const extra=path.join(f.source,'storage','fixture','extra.bin');
 await writeFile(extra,Buffer.from('synthetic'));
 await assert.rejects(createBackup(input),/Storage inventory incomplete/);
 await rm(extra);
 await writeFile(path.join(f.source,'deletions.json'),JSON.stringify({tombstones:['bad-id']}));
 await assert.rejects(createBackup(input),/Invalid deletion tombstone/);
 assert.deepEqual(await readdir(f.vault),[]);
});
test('hardlinks in an offline export cannot be archived',async t=>{
 const f=await fixture(t);const {link}=await import('node:fs/promises');
 const alias=path.join(f.source,'storage','fixture','alias.bin');
 await link(path.join(f.source,'storage','fixture','fake.webp'),alias);
 await assert.rejects(createBackup({source:f.source,destination:f.vault,keyFile:f.keyFile}),/hardlink/);
 assert.deepEqual(await readdir(f.vault),[]);
});
