// Server-only exact comparison. The binary contains public defensive data digests, not user passwords.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
export const PASSWORD_BLOCKLIST_SHA256='6349cb2d935d3dae1e0ec4a0d7eb1751d230709e4a4d26b78cd83990d919d322'; // gitleaks:allow - integrity SHA-256 of public defensive binary; not a credential.
export const PASSWORD_BLOCKLIST_ENTRIES=44545;
const asset=new URL('./password-blocklist.bin',import.meta.url);
const digest=value=>createHash('sha256').update(value).digest();
export function loadPasswordBlocklist({file=asset,expectedSha=PASSWORD_BLOCKLIST_SHA256,expectedEntries=PASSWORD_BLOCKLIST_ENTRIES}={}){
 let data=null;
 try{
  const binary=readFileSync(file);
  if(!Number.isSafeInteger(expectedEntries)||expectedEntries<1||binary.length!==32*expectedEntries||digest(binary).toString('hex')!==expectedSha)throw Error('Invalid defensive blocklist');
  for(let i=32;i<binary.length;i+=32)if(Buffer.compare(binary.subarray(i-32,i),binary.subarray(i,i+32))>=0)throw Error('Unsorted defensive blocklist');
  data=binary;
 }catch{/* unavailable or invalid asset: fail closed for new passwords without breaking existing accounts */}
 return Object.freeze({available:!!data, matches(value){
  if(!data||typeof value!=='string')return true;
  const target=digest(value.normalize('NFKC').toLowerCase());let lo=0,hi=data.length/32-1;
  while(lo<=hi){const i=Math.floor((lo+hi)/2),cmp=Buffer.compare(target,data.subarray(32*i,32*(i+1)));if(cmp===0)return true;if(cmp<0)hi=i-1;else lo=i+1;}
  return false;
 }});
}
export const passwordBlocklist=loadPasswordBlocklist();