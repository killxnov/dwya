import {spawnSync} from 'node:child_process';import {mkdtempSync,mkdirSync,readFileSync,writeFileSync,readdirSync,copyFileSync,existsSync,lstatSync,realpathSync,renameSync} from 'node:fs';import {tmpdir} from 'node:os';import path from 'node:path';import {createHash} from 'node:crypto';import {createServer} from 'node:http';import {once} from 'node:events';import assert from 'node:assert/strict';
import {assertSnapshotPath,safeEnvironment} from './ci-gate.mjs';import {cleanupTemporaryDirectory} from './ci-gitleaks.mjs';
// Local-only artifact rehearsal. The baseline is the immutable pre-upgrade revision.
import { fileURLToPath } from 'node:url';
const root=realpathSync(fileURLToPath(new URL('../',import.meta.url)));
if(process.argv.length!==3||process.argv[2]!=='--run-synthetic-rehearsal'||realpathSync(process.cwd())!==root)throw Error('Run from DWYA checkout root with --run-synthetic-rehearsal.');
const prefix='dwya-ci-rollback-build-',dir=mkdtempSync(path.join(tmpdir(),prefix)), old=path.join(dir,'old'), candidate=path.join(dir,'candidate');mkdirSync(old);mkdirSync(candidate);writeFileSync(path.join(dir,'empty.npmrc'),'');writeFileSync(path.join(dir,'empty-global.npmrc'),'');const env=safeEnvironment(process.env,dir);
const sha=b=>createHash('sha256').update(b).digest('hex');
const inside=(parent,child)=>{const rel=path.relative(parent,child);return rel!==''&&rel!=='..'&&!rel.startsWith('..'+path.sep)&&!path.isAbsolute(rel)};
function exec(bin,args,cwd=root){const r=spawnSync(bin,args,{cwd,env,encoding:'utf8',timeout:180000,maxBuffer:10*1024*1024,windowsHide:true});if(r.error||r.status!==0)throw Error('isolated step failed: '+path.basename(bin)+' '+args[0]);return r.stdout}
function git(args){return exec('git',args)}
function npm(args,cwd){const cli=path.join(path.dirname(process.execPath),'node_modules','npm','bin','npm-cli.js');return process.platform==='win32'?exec(process.execPath,[cli,...args],cwd):exec('npm',args,cwd)}
const count=[];function pass(name){count.push(name);console.log('PASS '+name)}
let server;
try{
 const headBefore=git(['rev-parse','HEAD']).trim();
 const head='579c0064e9ed270c12ec3b551a0e9527fb8a0d73';
 const oldEntries=git(['ls-tree','-r','-z',head]).split('\0').filter(Boolean);for(const entry of oldEntries){const m=entry.match(/^(100644|100755) blob [0-9a-f]{40,64}\t(.+)$/s);assert.ok(m,'unsupported old git object');assertSnapshotPath(m[2]);}
 const tar=path.join(dir,'old.tar');git(['archive','--format=tar','--output',tar,head]);exec('tar',['-xf',tar,'-C',old],old);
 let staged=0;const paths=[...new Set(git(['ls-files','-z','--cached','--others','--exclude-standard']).split('\0').filter(Boolean))];
 for(const relative of paths){assertSnapshotPath(relative);const from=path.resolve(root,relative),to=path.resolve(candidate,relative);assert.ok(inside(root,from)&&inside(candidate,to));if(!existsSync(from))continue;assert.ok(lstatSync(from).isFile()&&inside(root,realpathSync(from)));mkdirSync(path.dirname(to),{recursive:true});copyFileSync(from,to);staged++}
 console.log('Rollback fixture source '+head.slice(0,7)+' ('+oldEntries.length+' tracked paths) and working tree ('+staged+' paths), no real .env');
 for(const source of [old,candidate]){npm(['ci','--ignore-scripts','--include=dev','--no-audit','--no-fund'],source);npm(['run','build'],source);assert.ok(existsSync(path.join(source,'dist','index.html')))}
 pass('old immutable revision and candidate both built from lockfiles, without production env');
 function manifest(base){const files=[];function walk(p){for(const name of readdirSync(p).sort()){const full=path.join(p,name),st=lstatSync(full);assert.ok(!st.isSymbolicLink());if(st.isDirectory())walk(full);else{assert.ok(st.isFile());files.push({name:path.relative(base,full).split(path.sep).join('/'),size:st.size,sha256:sha(readFileSync(full))})}}}walk(base);return files;}
 const releases={old:path.join(old,'dist'),candidate:path.join(candidate,'dist')};
 const known=Object.fromEntries(Object.entries(releases).map(([name,base])=>[name,manifest(base)]));
 function verify(name){assert.ok(Object.hasOwn(releases,name));assert.deepEqual(manifest(releases[name]),known[name],'artifact checksum mismatch')}
 verify('old');verify('candidate');assert.notEqual(sha(JSON.stringify(known.old)),sha(JSON.stringify(known.candidate)));pass('distinct full release manifests and SHA-256 integrity checked');
 const pointer=path.join(dir,'active.json');function promote(name){verify(name);const next=path.join(dir,'active.next');writeFileSync(next,JSON.stringify({release:name}));renameSync(next,pointer)}
 promote('old');
 server=createServer((req,res)=>{try{const active=JSON.parse(readFileSync(pointer,'utf8')).release;if(!Object.hasOwn(releases,active))throw Error('bad release');const url=new URL(req.url,'http://localhost');const rel=url.pathname==='/'?'index.html':url.pathname.slice(1);const full=path.resolve(releases[active],rel);if(!inside(releases[active],full)||!known[active].some(x=>x.name===rel)||!existsSync(full)){res.writeHead(404);res.end();return}const body=readFileSync(full);res.setHeader('X-Local-Release',active);res.end(body)}catch{res.writeHead(503);res.end()}});
 server.listen(0,'127.0.0.1');await once(server,'listening');const base='http://127.0.0.1:'+server.address().port;
 async function verifyHttp(name){const h=await fetch(base+'/',{redirect:'manual'});assert.equal(h.status,200);assert.equal(h.headers.get('x-local-release'),name);const bytes=Buffer.from(await h.arrayBuffer());assert.equal(sha(bytes),known[name].find(x=>x.name==='index.html').sha256);const js=bytes.toString().match(/<script[^>]+src=["'](\/assets\/[^"']+\.js)["']/i)?.[1];assert.ok(js,'compiled JS asset missing');const asset=await fetch(base+js,{redirect:'manual'});assert.equal(asset.status,200);assert.equal(sha(Buffer.from(await asset.arrayBuffer())),known[name].find(x=>'/'+x.name===js).sha256);return js}
 const oldAsset=await verifyHttp('old');pass('old release served over isolated loopback and JS hash matches manifest');
 promote('candidate');const newAsset=await verifyHttp('candidate');assert.notEqual(oldAsset,newAsset);pass('candidate promoted and emitted JS asset served with new hash');
 promote('old');assert.equal(await verifyHttp('old'),oldAsset);pass('rollback to old release restored exact original index and JS asset');
 const candidateIndex=path.join(releases.candidate,'index.html'),original=readFileSync(candidateIndex);writeFileSync(candidateIndex,Buffer.concat([original,Buffer.from('tampered synthetic bytes')]));assert.throws(()=>promote('candidate'),/artifact checksum mismatch/);assert.equal(await verifyHttp('old'),oldAsset);writeFileSync(candidateIndex,original);verify('candidate');pass('tampered candidate refused; previous active release unchanged');
 assert.equal(git(['rev-parse','HEAD']).trim(),headBefore);console.log(JSON.stringify({passed:count.length,oldFiles:known.old.length,newFiles:known.candidate.length,oldManifest:sha(JSON.stringify(known.old)),newManifest:sha(JSON.stringify(known.candidate)),head:head.slice(0,7),actualVercelRollback:false,realData:false}));
}finally{if(server?.listening)await new Promise(resolve=>server.close(resolve));cleanupTemporaryDirectory(dir,prefix)}
