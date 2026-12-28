// Explicit maintenance action only: never runs in Vercel, npm install or auth requests.
// Fetches publicly licensed defensive lists pinned by commit and SHA-256. No corpus is persisted.
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {gunzipSync} from 'node:zlib';
const sha=value=>createHash('sha256').update(value).digest('hex');
const source1={url:'https://raw.githubusercontent.com/openwall/passwdqc/c0fd6160a2907014d9933eba59c47f06152f4666/wordlist.c',hash:'8dc2c0f4f275bd91660e66db39613bbf0f9c9ae8cd8d2c9a643bb8eaff8ff39e',max:500000};
const source2={url:'https://raw.githubusercontent.com/django/django/bb4be85f88aa6535bcebf2cf2f7ea5661d8b45b5/django/contrib/auth/common-passwords.txt.gz',hash:'3c1baed62596de36860824eb3f436d5932d37ca8b06e59df78f5a44ec175afe4',max:100000};
async function fetchPinned({url,hash,max}){
 const response=await fetch(url,{redirect:'error',signal:AbortSignal.timeout(20000)});
 if(!response.ok)throw Error('Approved public source unavailable');
 const data=Buffer.from(await response.arrayBuffer());
 if(data.length>max||sha(data)!==hash)throw Error('Public source integrity mismatch');
 return data;
}
const digests=new Set(JSON.parse(readFileSync(new URL('../server/password-blocklist-baseline.json',import.meta.url),'utf8')));
if(digests.size<10||![...digests].every(x=>/^[a-f0-9]{64}$/.test(x)))throw Error('Legacy digest baseline invalid');
function add(value){
 if([...value].length>=15&&Buffer.byteLength(value,'utf8')<=72){digests.add(sha(value.normalize('NFKC').toLowerCase()));return 1;}
 return 0;
}
const openwall=new TextDecoder('utf-8',{fatal:true}).decode(await fetchPinned(source1));
const lines=openwall.split(/\r?\n/),start=lines.indexOf('const char * const _passwdqc_wordlist =');
if(start<0)throw Error('Unexpected defensive corpus format');
let previous='',total1=0,eligible1=0;
for(const raw of lines.slice(start+1)){
 const line=raw.trim();if(!line)continue;
 const tokens=[...line.matchAll(/"((?:[^"\\]|\\(?:[0-7]{1,3}|[\\"]))*)"/g)];
 if(!tokens.length||tokens.map(t=>t[0]).join('')!==line.replace(/;$/,''))throw Error('Unexpected corpus format');
 const decoded=tokens.map(t=>t[1].replace(/\\([0-7]{1,3}|[\\"])/g,(_,m)=>/^[0-7]/.test(m)?String.fromCharCode(parseInt(m,8)):m)).join('');
 const prefix=decoded.charCodeAt(0)-1;
 if(total1&&(prefix<0||prefix>30||prefix>previous.length))throw Error('Unexpected compression');
 const value=total1?previous.slice(0,prefix)+decoded.slice(1):decoded;
 if(!value||value.length>26||previous&&value<=previous||/[^\x20-\x7e]/.test(value))throw Error('Unexpected corpus data shape');
 previous=value;total1++;eligible1+=add(value);
}
if(total1!==50761||eligible1!==89)throw Error('Unexpected source 1 aggregate counts');
const django=new TextDecoder('utf-8',{fatal:true}).decode(gunzipSync(await fetchPinned(source2),{maxOutputLength:1024*1024}));
const entries=django.split(/\r?\n/).filter(Boolean);let eligible2=0;for(const entry of entries)eligible2+=add(entry);
if(entries.length!==19640||eligible2<1||eligible2>48)throw Error('Unexpected source 2 aggregate counts');
const binary=Buffer.concat([...digests].sort().map(x=>Buffer.from(x,'hex')));
const location=new URL('../server/password-blocklist.bin',import.meta.url);
if(process.argv.includes('--write'))writeFileSync(location,binary);
else if(!readFileSync(location).equals(binary))throw Error('Generated asset does not match existing file. Use --write after review.');
console.log(JSON.stringify({source1:total1,eligible1,source2:entries.length,eligible2,uniqueEligible:digests.size,bytes:binary.length,sha256:sha(binary)}));