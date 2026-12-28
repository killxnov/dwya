import { createReadStream, createWriteStream } from 'node:fs';
import { mkdir, mkdtemp, readdir, readFile, writeFile, lstat, realpath, rename, rm, open } from 'node:fs/promises';
import { randomBytes, randomUUID, createCipheriv, createDecipheriv, createHash } from 'node:crypto';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const VERSION = 'DWYA-BACKUP-V1';
const MARKER = '.dwya-export.json';
const REQUIRED = [MARKER, 'database/roles.sql', 'database/schema.sql', 'database/data.sql', 'catalog.json', 'deletions.json'];
const MAX_FILES = 20000;
const MAX_BYTES = 2 * 1024 ** 3;
const MAX_MANIFEST = 16 * 1024 ** 2;
const NONCE = 12, TAG = 16;
const hash = () => createHash('sha256');
function within(a, b) { const r=path.relative(a,b); return r==='' || (!r.startsWith('..'+path.sep)&&r!=='..'&&!path.isAbsolute(r)); }
function separated(a,b){if(within(a,b)||within(b,a))throw Error('Source, destination and key locations must be separate.');}
function noRepo(p) {if(within(REPO,p))throw Error('Backups, keys and restored data must be outside the repository.');}
function checkedPath(p) {if(typeof p!=='string'||!path.isAbsolute(p)||p.startsWith('\\\\')||p.startsWith('//'))throw Error('Use an explicit absolute local filesystem path.');return p;}
async function directory(p){const q=await realpath(checkedPath(p));if(!(await lstat(q)).isDirectory())throw Error('Expected an existing directory.');noRepo(q);return q;}
async function file(p){const n=checkedPath(p);const s=await lstat(n);if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1)throw Error('Expected a regular non-link file.');return realpath(n);}
function allowedEntry(rel){return REQUIRED.includes(rel)||/^database\/[a-z0-9][a-z0-9_.-]*\.sql$/i.test(rel)||rel.startsWith('storage/');}
function relativeSafe(rel) {
  if(typeof rel!=='string'||rel.length===0||rel.length>512||rel.includes('\\'))throw Error('Invalid archive path.');
  const parts=rel.split('/');
  for(const segment of parts){
    if(!segment||segment==='.'||segment==='..'||/[<>:"|?*\x00-\x1f\x7f]/u.test(segment)||/[ .]$/.test(segment)||/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iu.test(segment))throw Error('Unsafe archive path.');
  }
  return rel;
}
const localPath=(base,rel)=>{const target=path.join(base,...relativeSafe(rel).split('/'));if(!within(base,target))throw Error('Unsafe archive path.');return target;};
function fileMeter(h,onCount){return new Transform({transform(chunk,_encoding,callback){try{h.update(chunk);onCount?.(chunk.length);callback(null,chunk);}catch(error){callback(error);}}});}
async function keyAt(p, roots=[]){
  const q=await file(p); noRepo(q);
  for(const r of roots) separated(r,path.dirname(q));
  if((await lstat(q)).size!==32)throw Error('Key must contain exactly 32 random bytes.');
  const key=await readFile(q);
  if(key.length!==32)throw Error('Key must contain exactly 32 random bytes.');
  return key;
}
async function inventory(base) {
  const entries=[], seen=new Set();
  let total=0;
  async function walk(prefix=''){
    const dir=prefix?localPath(base,prefix):base;
    for(const name of (await readdir(dir)).sort()){
      const rel=relativeSafe(prefix?prefix+'/'+name:name);
      const target=localPath(base,rel);
      const st=await lstat(target);
      if(st.isSymbolicLink())throw Error('Symbolic links are not allowed.');
      if(st.isDirectory()){await walk(rel);continue;}
      if(!st.isFile()||st.nlink!==1)throw Error('Unsupported filesystem entry or hardlink.');
      if(!within(base,await realpath(target)))throw Error('Source entry escapes export directory.');
      if(!allowedEntry(rel))throw Error('Unexpected file outside explicit export layout.');
      const normalized=rel.normalize('NFC').toLowerCase();
      if(seen.has(normalized))throw Error('Duplicate archive path.');
      seen.add(normalized);
      total+=st.size;
      if(entries.length>=MAX_FILES||total>MAX_BYTES)throw Error('Snapshot exceeds configured limits.');
      entries.push({rel,size:st.size,stamp:[st.dev,st.ino,st.size,st.mtimeMs,st.ctimeMs]});
    }
  }
  await walk();
  const set=new Set(entries.map(e=>e.rel));
  if(REQUIRED.some(n=>!set.has(n)))throw Error('Offline export is incomplete.');
  if(!(await lstat(localPath(base,'storage'))).isDirectory())throw Error('Storage directory required.');
  return {entries,total};
}
async function manifestSource(base,allowOffline){
  const markerPath=localPath(base,MARKER), markerStat=await lstat(markerPath);
  if(!markerStat.isFile()||markerStat.isSymbolicLink()||markerStat.size>4096)throw Error('Invalid export marker.');
  const marker=await readFile(markerPath,'utf8');
  const m=JSON.parse(marker);
  if(m.format!=='dwya-offline-export-v1'||m.liveProduction!==false||
      m.authIncluded!==true||m.storageIncluded!==true||m.deletionsIncluded!==true||
      !['synthetic','owner-approved-offline-export'].includes(m.mode))throw Error('Only an explicit offline export or synthetic fixture is allowed.');
  if(m.mode!=='synthetic'&&!allowOffline)throw Error('Owner-approved offline data requires --approve-offline-export.');
  const readMetadata=async name=>{
    const p=localPath(base,name),s=await lstat(p);
    if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1||s.size>MAX_MANIFEST)throw Error('Invalid export metadata.');
    const value=JSON.parse(await readFile(p,'utf8'));
    if(!value||typeof value!=='object'||Array.isArray(value))throw Error('Invalid export metadata.');
    return value;
  };
  const catalog=await readMetadata('catalog.json'),deletions=await readMetadata('deletions.json');
  if(!Array.isArray(catalog.storage)||catalog.storage.length>MAX_FILES||!Array.isArray(deletions.tombstones)||deletions.tombstones.length>MAX_FILES)
    throw Error('Invalid export metadata: storage and tombstone inventories required.');
  const paths=new Set(),ids=new Set();
  for(const item of catalog.storage){
    if(!item||typeof item!=='object'||!relativeSafe(item.path).startsWith('storage/')||
       !Number.isSafeInteger(item.size)||item.size<0||!/^[a-f0-9]{64}$/.test(item.sha256))
      throw Error('Invalid storage inventory entry.');
    const normalized=item.path.normalize('NFC').toLowerCase();
    if(paths.has(normalized))throw Error('Duplicate storage inventory path.');
    paths.add(normalized);
  }
  for(const item of deletions.tombstones){
    if(!item||typeof item!=='object'||!/^[a-f0-9]{64}$/.test(item.owner_hash)||typeof item.requested_at!=='string'||!Number.isFinite(Date.parse(item.requested_at)))
      throw Error('Invalid deletion tombstone.');
    if(ids.has(item.owner_hash))throw Error('Duplicate deletion tombstone.');
    ids.add(item.owner_hash);
  }
  return {mode:m.mode,storage:catalog.storage};
}
function reconcileStorage(catalog,entries){
  const present=new Map(entries.filter(entry=>entry.rel.startsWith('storage/')).map(entry=>[entry.rel,entry]));
  if(present.size!==catalog.length)throw Error('Storage inventory incomplete or contains unexpected objects.');
  for(const item of catalog){
    const entry=present.get(item.path);
    if(!entry||entry.size!==item.size||entry.sha256!==item.sha256)throw Error('Storage inventory object mismatch.');
  }
}
async function assertUnchanged(base,entry){
  const target=localPath(base,entry.rel),st=await lstat(target);
  const current=[st.dev,st.ino,st.size,st.mtimeMs,st.ctimeMs];
  if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1||!within(base,await realpath(target))||
     JSON.stringify(current)!==JSON.stringify(entry.stamp))throw Error('Source changed during backup.');
}
function cipherFor(key,nonce,aad){
  const cipher=createCipheriv('aes-256-gcm',key,nonce,{authTagLength:TAG});
  cipher.setAAD(Buffer.from(aad));return cipher;
}
function decipherFor(key,nonce,tag,aad){
  const decipher=createDecipheriv('aes-256-gcm',key,nonce,{authTagLength:TAG});
  decipher.setAAD(Buffer.from(aad));decipher.setAuthTag(tag);return decipher;
}
const manifestAad=VERSION+':manifest';
const entryAad=(id,entry)=>VERSION+':'+id+':'+entry.object+':'+entry.rel;
function sealBuffer(data,key,aad){
 const nonce=randomBytes(NONCE), cipher=cipherFor(key,nonce,aad);
 return Buffer.concat([nonce,cipher.update(data),cipher.final(),cipher.getAuthTag()]);
}
function openBuffer(data,key,aad){
 if(data.length<NONCE+TAG)throw Error('Invalid encrypted file.');
 const decipher=decipherFor(key,data.subarray(0,NONCE),data.subarray(-TAG),aad);
 return Buffer.concat([decipher.update(data.subarray(NONCE,-TAG)),decipher.final()]);
}
async function encryptFile(source,target,key,aad,expected){
  const nonce=randomBytes(NONCE), cipher=cipherFor(key,nonce,aad);
  const plainHash=hash(), cHash=hash(); let seen=0;
  cHash.update(nonce);
  await writeFile(target,nonce,{flag:'wx',mode:0o600});
  await pipeline(createReadStream(source),fileMeter(plainHash,n=>{seen+=n;if(seen>expected)throw Error('Source changed during backup.');}),cipher,fileMeter(cHash),createWriteStream(target,{flags:'a',mode:0o600}));
  if(seen!==expected)throw Error('Source changed during backup.');
  const tag=cipher.getAuthTag(), handle=await open(target,'a');
  try{await handle.writeFile(tag);}finally{await handle.close();}
  cHash.update(tag);
  return {sha256:plainHash.digest('hex'),cipherSha256:cHash.digest('hex')};
}
async function checkCipher(p,entry){
  const s=await lstat(p);
  if(!s.isFile()||s.isSymbolicLink()||s.size!==entry.size+NONCE+TAG)throw Error('Encrypted object length mismatch.');
  const h=hash();
  for await(const c of createReadStream(p))h.update(c);
  if(h.digest('hex')!==entry.cipherSha256)throw Error('Encrypted object checksum mismatch.');
}
async function decryptFile(source,target,key,aad,entry){
  await checkCipher(source,entry);
  const handle=await open(source,'r');
  const nonce=Buffer.alloc(NONCE), tag=Buffer.alloc(TAG);
  try{await handle.read(nonce,0,NONCE,0);await handle.read(tag,0,TAG,entry.size+NONCE);}finally{await handle.close();}
  const d=decipherFor(key,nonce,tag,aad), h=hash();
  let bytes=0;
  if(entry.size===0){d.final();await writeFile(target,Buffer.alloc(0),{flag:'wx',mode:0o600});}
  else await pipeline(createReadStream(source,{start:NONCE,end:NONCE+entry.size-1}),d,fileMeter(h,n=>bytes+=n),createWriteStream(target,{flags:'wx',mode:0o600}));
  if(bytes!==entry.size||h.digest('hex')!==entry.sha256)throw Error('Plaintext checksum mismatch.');
}
async function readManifest(archive,key){
  const manifestPath=path.join(archive,'manifest.dwya'), stat=await lstat(manifestPath);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>MAX_MANIFEST+NONCE+TAG)throw Error('Invalid encrypted manifest.');
  let manifest;
  try{manifest=JSON.parse(openBuffer(await readFile(manifestPath),key,manifestAad).toString('utf8'));}catch{throw Error('Failed to authenticate archive manifest.');}
  if(manifest.version!==VERSION||!/^[-a-f0-9]{36}$/.test(manifest.id)||!['synthetic','owner-approved-offline-export'].includes(manifest.mode)||!Array.isArray(manifest.entries)||manifest.entries.length>MAX_FILES)throw Error('Invalid manifest.');
  const names=new Set(), objects=new Set();let total=0;
  for(const entry of manifest.entries){
    relativeSafe(entry.rel);
    const normalized=entry.rel.normalize('NFC').toLowerCase();
    if(!allowedEntry(entry.rel)||names.has(normalized)||!/^\d{5}\.dwya$/.test(entry.object)||objects.has(entry.object)||!Number.isSafeInteger(entry.size)||entry.size<0||!/^[a-f0-9]{64}$/.test(entry.sha256)||!/^[a-f0-9]{64}$/.test(entry.cipherSha256))throw Error('Invalid manifest entry.');
    total+=entry.size;names.add(normalized);objects.add(entry.object);
  }
  if(total>MAX_BYTES||total!==manifest.total||REQUIRED.some(n=>!names.has(n)))throw Error('Incomplete archive manifest.');
  const onDisk=new Set(await readdir(archive));
  const expected=new Set(['manifest.dwya',...objects]);
  if(onDisk.size!==expected.size||[...onDisk].some(v=>!expected.has(v)))throw Error('Unexpected archive file.');
  return manifest;
}
// New directory, local file ops only; never writes to source or database.
export async function createBackup({source,destination,keyFile,allowOffline=false}){
  const src=await directory(source), dest=await directory(destination);
  separated(src,dest);
  const key=await keyAt(keyFile,[src,dest]);
  let stage;
  try{
    const sourceInfo=await manifestSource(src,allowOffline);const mode=sourceInfo.mode;
    const {entries,total}=await inventory(src); const id=randomUUID();
    stage=await mkdtemp(path.join(dest,'.dwya-pending-'));
    const manifest={version:VERSION,id,mode,createdAt:new Date().toISOString(),total,entries:[]};
    for(let i=0;i<entries.length;i++){
      await assertUnchanged(src,entries[i]);
      const {stamp,...bare}=entries[i];
      const entry={...bare,object:String(i).padStart(5,'0')+'.dwya'};
      const encrypted=await encryptFile(localPath(src,entry.rel),path.join(stage,entry.object),key,entryAad(id,entry),entry.size);
      await assertUnchanged(src,entries[i]);
      manifest.entries.push({...entry,...encrypted});
    }
    const after=await inventory(src);
    if(JSON.stringify(after.entries)!==JSON.stringify(entries))throw Error('Source changed during backup.');
    const afterInfo=await manifestSource(src,allowOffline);
    if(JSON.stringify(afterInfo)!==JSON.stringify(sourceInfo))throw Error('Source metadata changed during backup.');
    reconcileStorage(sourceInfo.storage,manifest.entries);
    const serialized=Buffer.from(JSON.stringify(manifest));if(serialized.length>MAX_MANIFEST)throw Error('Manifest exceeds configured limits.');
    await writeFile(path.join(stage,'manifest.dwya'),sealBuffer(serialized,key,manifestAad),{flag:'wx',mode:0o600});
    await readManifest(stage,key);
    for(const entry of manifest.entries)await checkCipher(path.join(stage,entry.object),entry);
    const final=path.join(dest,'dwya-backup-'+id);await rename(stage,final);stage=null;
    return { archive:final,files:manifest.entries.length,bytes:total,id,mode};
  } finally {key.fill(0);if(stage)await rm(stage,{recursive:true,force:true});}
}
export async function copyBackup({archive,destination,keyFile,approved=false}){
  if(approved!==true)throw Error('External copy requires explicit owner destination approval.');
  const src=await directory(archive), dest=await directory(destination);
  separated(src,dest);
  const key=await keyAt(keyFile,[src,dest]);let stage;
  try{
    const m=await readManifest(src,key);
    stage=await mkdtemp(path.join(dest,'.dwya-copy-'));
    for(const entry of m.entries){
      const source=path.join(src,entry.object),target=path.join(stage,entry.object);
      await checkCipher(source,entry);
      await pipeline(createReadStream(source),createWriteStream(target,{flags:'wx',mode:0o600}));
      await checkCipher(target,entry);
    }
    await pipeline(createReadStream(path.join(src,'manifest.dwya')),createWriteStream(path.join(stage,'manifest.dwya'),{flags:'wx',mode:0o600}));
    const copied=await readManifest(stage,key);if(copied.id!==m.id||JSON.stringify(copied)!==JSON.stringify(m))throw Error('Manifest copy mismatch.');
    const final=path.join(dest,'dwya-copy-'+m.id+'-'+randomUUID());await rename(stage,final);stage=null;
    return {archive:final,files:m.entries.length,bytes:m.total,id:m.id};
  }finally{key.fill(0);if(stage)await rm(stage,{recursive:true,force:true});}
}
// Decrypt only to a freshly allocated local rehearsal directory. No SQL execution,
// remote operations or database connections. Return output only after every tag/hash verifies.
export async function restorePreview({archive,destination,keyFile,allowOffline=false}){
  const src=await directory(archive), dest=await directory(destination);separated(src,dest);
  const key=await keyAt(keyFile,[src,dest]);let stage;
  try{
    const m=await readManifest(src,key);
    if(m.mode!=='synthetic'&&!allowOffline)throw Error('Restoring offline account data requires explicit approval.');
    stage=await mkdtemp(path.join(dest,'.dwya-restore-'));
    await mkdir(path.join(stage,'storage'),{mode:0o700});
    for(const entry of m.entries){
      const target=localPath(stage,entry.rel);
      await mkdir(path.dirname(target),{recursive:true,mode:0o700});
      await decryptFile(path.join(src,entry.object),target,key,entryAad(m.id,entry),entry);
    }
    const sourceInfo=await manifestSource(stage,allowOffline); const mode=sourceInfo.mode;
    reconcileStorage(sourceInfo.storage,m.entries);
    if(mode!==m.mode)throw Error('Export mode mismatch.');
    const final=path.join(dest,'dwya-restore-'+m.id+'-'+randomUUID());await rename(stage,final);stage=null;
    return {directory:final,files:m.entries.length,bytes:m.total,id:m.id};
  }finally{key.fill(0);if(stage)await rm(stage,{recursive:true,force:true});}
}
export function cliArgs(argv,allowed,flags=[]){
  const result={};
  for(let index=0;index<argv.length;index++){
    const token=argv[index];if(!token.startsWith('--'))throw Error('Invalid argument.');
    const name=token.slice(2);if(!allowed.includes(name)||Object.hasOwn(result,name))throw Error('Invalid or repeated option.');
    if(flags.includes(name))result[name]=true;
    else {const value=argv[++index];if(!value||value.startsWith('--'))throw Error('Option requires a value.');result[name]=value;}
  }
  return result;
}
export function cliSuccess(result){const output=result.archive||result.directory;console.log(JSON.stringify({ok:true,files:result.files,bytes:result.bytes,id:result.id,folder:output?path.basename(output):undefined},null,2));}
export function cliFailure(){console.error('DWYA backup/restore stopped safely. Verify the approved local paths, key, manifest, integrity and available space. No database connection was made.');process.exitCode=1;}
